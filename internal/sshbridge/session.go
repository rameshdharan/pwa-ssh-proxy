package sshbridge

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/config"
	"golang.org/x/crypto/ssh"
)

// Bridge coordinates SSH WebSocket sessions and enforces optional host/CIDR limits.
type Bridge struct {
	cfg          config.SSHConfig
	blockedCIDRs []*net.IPNet
	allowedHosts []string
	logger       *slog.Logger

	mu             sync.Mutex
	activeSessions map[string]int
}

// NewBridge creates a Bridge from SSHConfig.
func NewBridge(cfg config.SSHConfig, logger *slog.Logger) (*Bridge, error) {
	var blocked []*net.IPNet
	for _, raw := range cfg.BlockedCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid blocked_cidr %q: %w", raw, err)
		}
		blocked = append(blocked, ipNet)
	}
	return &Bridge{
		cfg:            cfg,
		blockedCIDRs:   blocked,
		allowedHosts:   cfg.AllowedHosts,
		logger:         logger,
		activeSessions: make(map[string]int),
	}, nil
}

// ServeWS attaches a WebSocket connection to a new SSH bridge session until completion or disconnect.
func (b *Bridge) ServeWS(ctx context.Context, conn *websocket.Conn, userKey string) {
	if !b.acquireSlot(userKey) {
		w := &wsWriter{conn: conn}
		_ = w.writeJSON(ServerEnvelope{
			Type:    "error",
			Message: fmt.Sprintf("Maximum concurrent SSH sessions (%d) reached", b.cfg.MaxSessionsPerUser),
			Fatal:   true,
		})
		_ = conn.Close()
		return
	}
	defer b.releaseSlot(userKey)

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	s := &bridgeSession{
		bridge:  b,
		conn:    conn,
		writer:  &wsWriter{conn: conn},
		ctx:     sessCtx,
		cancel:  cancel,
		pending: make(map[string]chan ClientEnvelope),
		logger:  b.logger.With("user", userKey),
	}
	defer s.cleanup()

	s.runReadLoop()
}

func (b *Bridge) acquireSlot(userKey string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeSessions[userKey] >= b.cfg.MaxSessionsPerUser {
		return false
	}
	b.activeSessions[userKey]++
	return true
}

func (b *Bridge) releaseSlot(userKey string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.activeSessions[userKey] > 0 {
		b.activeSessions[userKey]--
		if b.activeSessions[userKey] == 0 {
			delete(b.activeSessions, userKey)
		}
	}
}

func (b *Bridge) validateTarget(host string, port int) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errors.New("hostname is required")
	}
	if port <= 0 || port > 65535 {
		return "", fmt.Errorf("invalid port %d", port)
	}
	if len(b.allowedHosts) > 0 && !hostMatchesAllowlist(host, b.allowedHosts) {
		return "", fmt.Errorf("host %q is not in server allowed_hosts", host)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func (b *Bridge) dialTCP(ctx context.Context, host string, port int) (net.Conn, error) {
	addr, err := b.validateTarget(host, port)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{
		Timeout:   b.cfg.DialTimeout.Std(),
		KeepAlive: 30 * time.Second,
	}
	if len(b.blockedCIDRs) > 0 {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		for _, ip := range ips {
			for _, blocked := range b.blockedCIDRs {
				if blocked.Contains(ip.IP) {
					return nil, fmt.Errorf("connection to %q (%s) is blocked by server policy", host, ip.IP.String())
				}
			}
		}
	}
	return dialer.DialContext(ctx, "tcp", addr)
}

func hostMatchesAllowlist(host string, patterns []string) bool {
	h := strings.ToLower(host)
	ip := net.ParseIP(h)
	for _, pat := range patterns {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if pat == "" {
			continue
		}
		if pat == "*" || pat == h {
			return true
		}
		if strings.HasPrefix(pat, "*.") && strings.HasSuffix(h, pat[1:]) {
			return true
		}
		if ip != nil {
			if _, ipNet, err := net.ParseCIDR(pat); err == nil && ipNet.Contains(ip) {
				return true
			}
		}
	}
	return false
}

type bridgeSession struct {
	bridge *Bridge
	conn   *websocket.Conn
	writer *wsWriter
	ctx    context.Context
	cancel context.CancelFunc
	logger *slog.Logger

	pendingMu sync.Mutex
	pending   map[string]chan ClientEnvelope

	sshMu       sync.Mutex
	started     bool
	jumpClients []*ssh.Client
	targetCli   *ssh.Client
	sshSess     *ssh.Session
	stdinPipe   io.WriteCloser
	sftpMgr     *sftpManager
}

func (s *bridgeSession) runReadLoop() {
	s.conn.SetReadLimit(2 * 1024 * 1024) // 2 MiB max frame for SFTP chunks
	_ = s.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	s.conn.SetPongHandler(func(string) error {
		_ = s.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		return nil
	})

	// WebSocket ping ticker to keep Cloudflare Tunnel & iOS cellular NAT warm.
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				if err := s.writer.writePing(); err != nil {
					s.cancel()
					return
				}
			}
		}
	}()

	for {
		msgType, data, err := s.conn.ReadMessage()
		if err != nil {
			return
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(90 * time.Second))

		if msgType == websocket.BinaryMessage {
			if len(data) > 1 && data[0] == ChannelTerminal {
				s.writeStdin(data[1:])
			}
			continue
		}
		if msgType != websocket.TextMessage {
			continue
		}

		var env ClientEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			_ = s.writer.writeJSON(ServerEnvelope{Type: "error", Message: "Malformed JSON message"})
			continue
		}

		switch env.Type {
		case "ping":
			_ = s.writer.writeJSON(ServerEnvelope{Type: "pong", TS: env.TS})

		case "connect":
			s.sshMu.Lock()
			already := s.started
			s.started = true
			s.sshMu.Unlock()
			if already {
				_ = s.writer.writeJSON(ServerEnvelope{Type: "error", Message: "Session already connected"})
				continue
			}
			if env.Connect == nil {
				_ = s.writer.writeJSON(ServerEnvelope{Type: "error", Message: "Missing connect parameters", Fatal: true})
				return
			}
			go s.connectAndStream(env.Connect)

		case "resize":
			s.handleResize(env.Cols, env.Rows)

		case "host_key_response", "sign_response", "auth_prompt_response":
			s.deliverPending(env)

		case "sftp_req":
			go s.handleSFTP(env.RequestID, env.SFTP)

		case "disconnect":
			s.cancel()
			return
		}
	}
}

func (s *bridgeSession) writeStdin(p []byte) {
	s.sshMu.Lock()
	pipe := s.stdinPipe
	s.sshMu.Unlock()
	if pipe != nil {
		_, _ = pipe.Write(p)
	}
}

func (s *bridgeSession) handleResize(cols, rows int) {
	if cols <= 0 || rows <= 0 || cols > 1000 || rows > 1000 {
		return
	}
	s.sshMu.Lock()
	sess := s.sshSess
	s.sshMu.Unlock()
	if sess != nil {
		_ = sess.WindowChange(rows, cols)
	}
}

func (s *bridgeSession) handleSFTP(reqID string, req *SFTPRequest) {
	s.sshMu.Lock()
	mgr := s.sftpMgr
	s.sshMu.Unlock()
	if mgr == nil {
		_ = s.writer.writeJSON(ServerEnvelope{
			Type:      "sftp_res",
			RequestID: reqID,
			SFTP:      &SFTPResponse{OK: false, Error: "SSH session not yet connected"},
		})
		return
	}
	res := mgr.Handle(req)
	_ = s.writer.writeJSON(ServerEnvelope{
		Type:      "sftp_res",
		RequestID: reqID,
		SFTP:      res,
	})
}

func (s *bridgeSession) registerPending(reqID string) chan ClientEnvelope {
	ch := make(chan ClientEnvelope, 1)
	s.pendingMu.Lock()
	s.pending[reqID] = ch
	s.pendingMu.Unlock()
	return ch
}

func (s *bridgeSession) clearPending(reqID string) {
	s.pendingMu.Lock()
	delete(s.pending, reqID)
	s.pendingMu.Unlock()
}

func (s *bridgeSession) deliverPending(env ClientEnvelope) {
	s.pendingMu.Lock()
	ch, ok := s.pending[env.RequestID]
	delete(s.pending, env.RequestID)
	s.pendingMu.Unlock()
	if ok {
		ch <- env
	}
}

func (s *bridgeSession) awaitClient(ctx context.Context, req ServerEnvelope, timeout time.Duration) (ClientEnvelope, error) {
	reqID := newRequestID()
	req.RequestID = reqID
	ch := s.registerPending(reqID)
	defer s.clearPending(reqID)

	if err := s.writer.writeJSON(req); err != nil {
		return ClientEnvelope{}, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case resp := <-ch:
		return resp, nil
	case <-ctx.Done():
		return ClientEnvelope{}, ctx.Err()
	case <-s.ctx.Done():
		return ClientEnvelope{}, errors.New("websocket disconnected")
	case <-timer.C:
		return ClientEnvelope{}, errors.New("timed out waiting for client response")
	}
}

func (s *bridgeSession) buildSSHConfig(
	host string,
	port int,
	username string,
	keys []PublicKeyOffer,
	allowPrompt bool,
	isJump bool,
	hopIndex int,
) (*ssh.ClientConfig, error) {
	var authMethods []ssh.AuthMethod

	// 1. Client-side public key signers (private keys stay on iOS!)
	if len(keys) > 0 {
		var signers []ssh.Signer
		for _, offer := range keys {
			signer, err := NewRemoteSigner(s.ctx, offer, func(ctx context.Context, keyID, alg string, data []byte) (string, []byte, error) {
				resp, err := s.awaitClient(ctx, ServerEnvelope{
					Type:      "sign_request",
					KeyID:     keyID,
					Algorithm: alg,
					DataB64:   base64.StdEncoding.EncodeToString(data),
					Host:      host,
					IsJump:    isJump,
					HopIndex:  hopIndex,
				}, 60*time.Second)
				if err != nil {
					return "", nil, err
				}
				if resp.Error != "" {
					return "", nil, errors.New(resp.Error)
				}
				sigBytes, err := base64.StdEncoding.DecodeString(resp.SignatureB64)
				if err != nil {
					return "", nil, fmt.Errorf("decode signature: %w", err)
				}
				return resp.Format, sigBytes, nil
			})
			if err != nil {
				return nil, err
			}
			signers = append(signers, signer)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signers...))
	}

	// 2. Interactive keyboard-interactive & password fallback if allowed
	if allowPrompt {
		authMethods = append(authMethods, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			if len(questions) == 0 {
				return []string{}, nil
			}
			items := make([]AuthPromptItem, len(questions))
			for i, q := range questions {
				items[i] = AuthPromptItem{Question: q, Echo: echos[i]}
			}
			resp, err := s.awaitClient(s.ctx, ServerEnvelope{
				Type:        "auth_prompt",
				Kind:        "keyboard_interactive",
				Host:        host,
				Port:        port,
				Username:    username,
				Instruction: instruction,
				Prompts:     items,
				IsJump:      isJump,
				HopIndex:    hopIndex,
			}, 120*time.Second)
			if err != nil {
				return nil, err
			}
			if resp.Cancelled {
				return nil, errors.New("authentication cancelled by user")
			}
			if len(resp.Answers) != len(questions) {
				return nil, errors.New("answer count mismatch")
			}
			return resp.Answers, nil
		}))

		authMethods = append(authMethods, ssh.PasswordCallback(func() (string, error) {
			resp, err := s.awaitClient(s.ctx, ServerEnvelope{
				Type:     "auth_prompt",
				Kind:     "password",
				Host:     host,
				Port:     port,
				Username: username,
				Prompts:  []AuthPromptItem{{Question: fmt.Sprintf("Password for %s@%s", username, host), Echo: false}},
				IsJump:   isJump,
				HopIndex: hopIndex,
			}, 120*time.Second)
			if err != nil {
				return "", err
			}
			if resp.Cancelled || len(resp.Answers) == 0 {
				return "", errors.New("password prompt cancelled")
			}
			return resp.Answers[0], nil
		}))
	}

	if len(authMethods) == 0 {
		return nil, errors.New("no authentication method provided (select an SSH key or enable interactive prompt)")
	}

	hostKeyCB := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		resp, err := s.awaitClient(s.ctx, ServerEnvelope{
			Type:              "host_key_check",
			Host:              host,
			Port:              port,
			KeyType:           key.Type(),
			FingerprintSHA256: ssh.FingerprintSHA256(key),
			PublicKeyB64:      base64.StdEncoding.EncodeToString(key.Marshal()),
			IsJump:            isJump,
			HopIndex:          hopIndex,
		}, 120*time.Second)
		if err != nil {
			return fmt.Errorf("host key verification aborted: %w", err)
		}
		if !resp.Accept {
			return errors.New("host key rejected by user")
		}
		return nil
	}

	return &ssh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCB,
		Timeout:         s.bridge.cfg.HandshakeTimeout.Std(),
		ClientVersion:   "SSH-2.0-PWASSHProxy_1.0",
	}, nil
}

func (s *bridgeSession) connectAndStream(req *ConnectRequest) {
	defer s.cancel()

	if req.Port == 0 {
		req.Port = 22
	}
	if req.Username == "" {
		s.fail("Username is required")
		return
	}
	if len(req.JumpHosts) > s.bridge.cfg.MaxJumpHops {
		s.fail(fmt.Sprintf("Too many jump hosts (max %d)", s.bridge.cfg.MaxJumpHops))
		return
	}

	var prevClient *ssh.Client
	var jumpClients []*ssh.Client

	// Step 1: Dial any configured Jump Hosts (ProxyJump chain)
	for i, hop := range req.JumpHosts {
		if hop.Port == 0 {
			hop.Port = 22
		}
		if hop.Username == "" {
			hop.Username = req.Username
		}
		hopLabel := fmt.Sprintf("%s@%s:%d", hop.Username, hop.Host, hop.Port)
		_ = s.writer.writeJSON(ServerEnvelope{
			Type:    "status",
			State:   "jumping",
			Hop:     hopLabel,
			Message: fmt.Sprintf("Connecting via jump host %d/%d (%s)...", i+1, len(req.JumpHosts), hopLabel),
		})

		keys := hop.PublicKeys
		if len(keys) == 0 {
			keys = req.PublicKeys
		}
		hopCfg, err := s.buildSSHConfig(hop.Host, hop.Port, hop.Username, keys, req.AllowPrompt, true, i)
		if err != nil {
			s.fail(fmt.Sprintf("Jump host %s config error: %v", hopLabel, err))
			return
		}

		hopAddr, err := s.bridge.validateTarget(hop.Host, hop.Port)
		if err != nil {
			s.fail(fmt.Sprintf("Jump host %s invalid: %v", hopLabel, err))
			return
		}

		var rawConn net.Conn
		if prevClient == nil {
			rawConn, err = s.bridge.dialTCP(s.ctx, hop.Host, hop.Port)
		} else {
			rawConn, err = prevClient.Dial("tcp", hopAddr)
		}
		if err != nil {
			s.fail(fmt.Sprintf("Failed to reach jump host %s: %v", hopLabel, err))
			return
		}

		c, chans, reqs, err := ssh.NewClientConn(rawConn, hopAddr, hopCfg)
		if err != nil {
			_ = rawConn.Close()
			s.fail(fmt.Sprintf("Jump host %s SSH handshake failed: %v", hopLabel, err))
			return
		}
		client := ssh.NewClient(c, chans, reqs)
		jumpClients = append(jumpClients, client)
		prevClient = client

		s.sshMu.Lock()
		s.jumpClients = append(s.jumpClients, client)
		s.sshMu.Unlock()
	}

	// Step 2: Connect to final target host (direct or tunneled through last jump host)
	targetLabel := fmt.Sprintf("%s@%s:%d", req.Username, req.Host, req.Port)
	_ = s.writer.writeJSON(ServerEnvelope{
		Type:    "status",
		State:   "connecting",
		Hop:     targetLabel,
		Message: fmt.Sprintf("Connecting to %s...", targetLabel),
	})

	targetAddr, err := s.bridge.validateTarget(req.Host, req.Port)
	if err != nil {
		s.fail(err.Error())
		return
	}
	targetCfg, err := s.buildSSHConfig(req.Host, req.Port, req.Username, req.PublicKeys, req.AllowPrompt, false, -1)
	if err != nil {
		s.fail(err.Error())
		return
	}

	var targetRawConn net.Conn
	if prevClient == nil {
		targetRawConn, err = s.bridge.dialTCP(s.ctx, req.Host, req.Port)
	} else {
		targetRawConn, err = prevClient.Dial("tcp", targetAddr)
	}
	if err != nil {
		s.fail(fmt.Sprintf("Failed to dial %s: %v", targetAddr, err))
		return
	}

	c, chans, reqs, err := ssh.NewClientConn(targetRawConn, targetAddr, targetCfg)
	if err != nil {
		_ = targetRawConn.Close()
		s.fail(fmt.Sprintf("SSH authentication/handshake failed for %s: %v", targetLabel, err))
		return
	}
	targetClient := ssh.NewClient(c, chans, reqs)

	sshSess, err := targetClient.NewSession()
	if err != nil {
		_ = targetClient.Close()
		s.fail(fmt.Sprintf("Failed to open SSH session: %v", err))
		return
	}

	term := req.Term
	if term == "" {
		term = "xterm-256color"
	}
	cols, rows := req.Cols, req.Rows
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSess.RequestPty(term, rows, cols, modes); err != nil {
		_ = sshSess.Close()
		_ = targetClient.Close()
		s.fail(fmt.Sprintf("PTY allocation failed: %v", err))
		return
	}

	stdinPipe, err := sshSess.StdinPipe()
	if err != nil {
		_ = sshSess.Close()
		_ = targetClient.Close()
		s.fail(fmt.Sprintf("Stdin pipe error: %v", err))
		return
	}
	stdoutPipe, err := sshSess.StdoutPipe()
	if err != nil {
		_ = sshSess.Close()
		_ = targetClient.Close()
		s.fail(fmt.Sprintf("Stdout pipe error: %v", err))
		return
	}
	stderrPipe, err := sshSess.StderrPipe()
	if err != nil {
		_ = sshSess.Close()
		_ = targetClient.Close()
		s.fail(fmt.Sprintf("Stderr pipe error: %v", err))
		return
	}

	s.sshMu.Lock()
	s.targetCli = targetClient
	s.sshSess = sshSess
	s.stdinPipe = stdinPipe
	s.sftpMgr = newSFTPManager(targetClient)
	s.sshMu.Unlock()

	if err := sshSess.Shell(); err != nil {
		s.fail(fmt.Sprintf("Failed to start remote shell: %v", err))
		return
	}

	s.logger.Info("ssh session established", "target", targetLabel, "jump_hops", len(jumpClients))
	_ = s.writer.writeJSON(ServerEnvelope{
		Type:    "status",
		State:   "connected",
		Hop:     targetLabel,
		Message: "Connected to " + targetLabel,
	})

	// Optional SSH keepalive loop
	keepalive := s.bridge.cfg.KeepaliveInterval.Std()
	if req.KeepaliveSec > 0 {
		keepalive = time.Duration(req.KeepaliveSec) * time.Second
	}
	if keepalive >= 5*time.Second {
		go func() {
			ticker := time.NewTicker(keepalive)
			defer ticker.Stop()
			for {
				select {
				case <-s.ctx.Done():
					return
				case <-ticker.C:
					_, _, err := targetClient.SendRequest("keepalive@openssh.com", true, nil)
					if err != nil {
						s.cancel()
						return
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	streamOutput := func(r io.Reader) {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				if werr := s.writer.writeBinary(ChannelTerminal, buf[:n]); werr != nil {
					s.cancel()
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}

	wg.Add(2)
	go streamOutput(stdoutPipe)
	go streamOutput(stderrPipe)

	waitErr := sshSess.Wait()
	wg.Wait()

	closeMsg := "Remote shell closed"
	if waitErr != nil && !errors.Is(waitErr, io.EOF) {
		closeMsg = fmt.Sprintf("Session ended: %v", waitErr)
	}
	_ = s.writer.writeJSON(ServerEnvelope{
		Type:    "status",
		State:   "closed",
		Message: closeMsg,
	})
}

func (s *bridgeSession) fail(msg string) {
	s.logger.Warn("ssh session error", "err", msg)
	_ = s.writer.writeJSON(ServerEnvelope{
		Type:    "error",
		Message: msg,
		Fatal:   true,
	})
}

func (s *bridgeSession) cleanup() {
	s.cancel()
	s.sshMu.Lock()
	defer s.sshMu.Unlock()

	if s.sftpMgr != nil {
		s.sftpMgr.Close()
		s.sftpMgr = nil
	}
	if s.stdinPipe != nil {
		_ = s.stdinPipe.Close()
		s.stdinPipe = nil
	}
	if s.sshSess != nil {
		_ = s.sshSess.Close()
		s.sshSess = nil
	}
	if s.targetCli != nil {
		_ = s.targetCli.Close()
		s.targetCli = nil
	}
	// Close jump clients in reverse order (innermost to outermost)
	for i := len(s.jumpClients) - 1; i >= 0; i-- {
		_ = s.jumpClients[i].Close()
	}
	s.jumpClients = nil
	_ = s.conn.Close()
}

func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
