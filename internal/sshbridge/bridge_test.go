package sshbridge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/config"
	"golang.org/x/crypto/ssh"
)

type testSSHServer struct {
	addr     string
	host     string
	port     int
	hostKey  ssh.PublicKey
	listener net.Listener
	sftpRoot string
}

func startTestSSHServer(t *testing.T, authorizedKeys []ssh.PublicKey, enableJumpForward bool) *testSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	sftpDir := t.TempDir()
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			for _, allowed := range authorizedKeys {
				if bytes.Equal(allowed.Marshal(), key.Marshal()) {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, fmt.Errorf("unauthorized key %s", ssh.FingerprintSHA256(key))
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go handleTestSSHConn(nc, srvCfg, sftpDir, enableJumpForward)
		}
	}()

	h, pStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return &testSSHServer{
		addr:     ln.Addr().String(),
		host:     h,
		port:     p,
		hostKey:  hostSigner.PublicKey(),
		listener: ln,
		sftpRoot: sftpDir,
	}
}

func handleTestSSHConn(nc net.Conn, cfg *ssh.ServerConfig, sftpDir string, enableJumpForward bool) {
	sconn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		_ = nc.Close()
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		switch newChan.ChannelType() {
		case "direct-tcpip":
			if !enableJumpForward {
				_ = newChan.Reject(ssh.Prohibited, "forwarding disabled")
				continue
			}
			var payload struct {
				DestAddr string
				DestPort uint32
				OrigAddr string
				OrigPort uint32
			}
			if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
				_ = newChan.Reject(ssh.ConnectionFailed, "bad payload")
				continue
			}
			dest := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
			remote, err := net.DialTimeout("tcp", dest, 5*time.Second)
			if err != nil {
				_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, chReqs, err := newChan.Accept()
			if err != nil {
				_ = remote.Close()
				continue
			}
			go ssh.DiscardRequests(chReqs)
			go func() {
				defer ch.Close()
				defer remote.Close()
				go io.Copy(remote, ch)
				_, _ = io.Copy(ch, remote)
			}()

		case "session":
			ch, chReqs, err := newChan.Accept()
			if err != nil {
				continue
			}
			go func() {
				defer ch.Close()
				for req := range chReqs {
					switch req.Type {
					case "pty-req", "window-change":
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					case "shell":
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
						_, _ = ch.Write([]byte("READY\n"))
						buf := make([]byte, 1024)
						for {
							n, rerr := ch.Read(buf)
							if n > 0 {
								line := string(buf[:n])
								_, _ = ch.Write([]byte("ECHO:" + line))
								if strings.Contains(line, "exit") {
									_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
									return
								}
							}
							if rerr != nil {
								return
							}
						}
					case "subsystem":
						if len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(sftpDir))
							if err == nil {
								_ = srv.Serve()
								_ = srv.Close()
							}
							return
						}
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
					default:
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
					}
				}
			}()

		default:
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}

func startBridgeTestWS(t *testing.T) (*websocket.Conn, func()) {
	t.Helper()
	bridge, err := NewBridge(config.Default().SSH, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		bridge.ServeWS(r.Context(), conn, "test-user")
	}))
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		ts.Close()
		t.Fatal(err)
	}
	return ws, func() {
		_ = ws.Close()
		ts.Close()
	}
}

func TestEndToEndRemoteSignerJumpHostAndSFTP(t *testing.T) {
	// Client holds an Ed25519 key for the jump host and an RSA-2048 key (rsa-sha2-256) for the target host!
	_, jumpPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jumpSigner, err := ssh.NewSignerFromKey(jumpPriv)
	if err != nil {
		t.Fatal(err)
	}

	targetRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	targetSigner, err := ssh.NewSignerFromKey(targetRSA)
	if err != nil {
		t.Fatal(err)
	}
	targetAlgSigner := targetSigner.(ssh.AlgorithmSigner)

	jumpSrv := startTestSSHServer(t, []ssh.PublicKey{jumpSigner.PublicKey()}, true)
	targetSrv := startTestSSHServer(t, []ssh.PublicKey{targetSigner.PublicKey()}, false)

	ws, cleanup := startBridgeTestWS(t)
	defer cleanup()

	connect := ClientEnvelope{
		Type: "connect",
		Connect: &ConnectRequest{
			Host:     targetSrv.host,
			Port:     targetSrv.port,
			Username: "alice",
			Cols:     100,
			Rows:     30,
			PublicKeys: []PublicKeyOffer{{
				ID:           "target-rsa",
				KeyType:      targetSigner.PublicKey().Type(),
				PublicKeyB64: base64.StdEncoding.EncodeToString(targetSigner.PublicKey().Marshal()),
			}},
			JumpHosts: []JumpHopSpec{{
				Host:     jumpSrv.host,
				Port:     jumpSrv.port,
				Username: "bastion",
				PublicKeys: []PublicKeyOffer{{
					ID:           "jump-ed25519",
					KeyType:      jumpSigner.PublicKey().Type(),
					PublicKeyB64: base64.StdEncoding.EncodeToString(jumpSigner.PublicKey().Marshal()),
				}},
			}},
		},
	}
	if err := ws.WriteJSON(connect); err != nil {
		t.Fatal(err)
	}

	var sawJumpHostKey, sawTargetHostKey, sawJumpSign, sawTargetSign, connected bool
	var termOut bytes.Buffer

	deadline := time.Now().Add(15 * time.Second)
	_ = ws.SetReadDeadline(deadline)

	for !connected {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("ws read before connected: %v", err)
		}
		if mt == websocket.BinaryMessage {
			termOut.Write(data[1:])
			continue
		}
		var env ServerEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			t.Fatal(err)
		}
		switch env.Type {
		case "host_key_check":
			if env.IsJump {
				sawJumpHostKey = true
			} else {
				sawTargetHostKey = true
			}
			_ = ws.WriteJSON(ClientEnvelope{
				Type:      "host_key_response",
				RequestID: env.RequestID,
				Accept:    true,
			})
		case "sign_request":
			payload, _ := base64.StdEncoding.DecodeString(env.DataB64)
			var sig *ssh.Signature
			if env.KeyID == "jump-ed25519" {
				sawJumpSign = true
				sig, err = jumpSigner.Sign(rand.Reader, payload)
			} else if env.KeyID == "target-rsa" {
				sawTargetSign = true
				sig, err = targetAlgSigner.SignWithAlgorithm(rand.Reader, payload, env.Algorithm)
			} else {
				t.Fatalf("unexpected key_id %q", env.KeyID)
			}
			if err != nil {
				t.Fatalf("client-side sign error: %v", err)
			}
			_ = ws.WriteJSON(ClientEnvelope{
				Type:         "sign_response",
				RequestID:    env.RequestID,
				Format:       sig.Format,
				SignatureB64: base64.StdEncoding.EncodeToString(sig.Blob),
			})
		case "status":
			if env.State == "connected" {
				connected = true
			}
		case "error":
			t.Fatalf("unexpected bridge error: %s", env.Message)
		}
	}

	if !sawJumpHostKey || !sawTargetHostKey || !sawJumpSign || !sawTargetSign {
		t.Fatalf("missing expected handshake events: jumpHK=%v targetHK=%v jumpSign=%v targetSign=%v",
			sawJumpHostKey, sawTargetHostKey, sawJumpSign, sawTargetSign)
	}

	// Send terminal input over binary channel 0x00 and verify echoed response
	if err := ws.WriteMessage(websocket.BinaryMessage, append([]byte{ChannelTerminal}, []byte("hello-ios")...)); err != nil {
		t.Fatal(err)
	}
	for !strings.Contains(termOut.String(), "ECHO:hello-ios") {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("waiting for terminal echo: %v (got %q)", err, termOut.String())
		}
		if mt == websocket.BinaryMessage && len(data) > 1 && data[0] == ChannelTerminal {
			termOut.Write(data[1:])
		}
	}

	// Helper to invoke SFTP RPC over the same live WebSocket
	callSFTP := func(reqID string, req *SFTPRequest) *SFTPResponse {
		if err := ws.WriteJSON(ClientEnvelope{Type: "sftp_req", RequestID: reqID, SFTP: req}); err != nil {
			t.Fatal(err)
		}
		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				t.Fatalf("sftp %s read err: %v", reqID, err)
			}
			if mt != websocket.TextMessage {
				continue
			}
			var env ServerEnvelope
			if err := json.Unmarshal(data, &env); err == nil && env.Type == "sftp_res" && env.RequestID == reqID {
				return env.SFTP
			}
		}
	}

	// SFTP: mkdir, upload, list, download, rename, delete!
	subDir := filepath.Join(targetSrv.sftpRoot, "uploads")
	if res := callSFTP("r1", &SFTPRequest{Op: "mkdir", Path: subDir}); !res.OK {
		t.Fatalf("sftp mkdir failed: %s", res.Error)
	}
	filePath := filepath.Join(subDir, "note.txt")
	initRes := callSFTP("r2", &SFTPRequest{Op: "write_init", Path: filePath})
	if !initRes.OK || initRes.UploadID == "" {
		t.Fatalf("sftp write_init failed: %+v", initRes)
	}
	fileContent := []byte("Hello from iOS PWA SFTP via Jump Host!")
	if res := callSFTP("r3", &SFTPRequest{
		Op:       "write_chunk",
		UploadID: initRes.UploadID,
		DataB64:  base64.StdEncoding.EncodeToString(fileContent),
	}); !res.OK {
		t.Fatalf("sftp write_chunk failed: %s", res.Error)
	}
	if res := callSFTP("r4", &SFTPRequest{Op: "write_finish", UploadID: initRes.UploadID}); !res.OK {
		t.Fatalf("sftp write_finish failed: %s", res.Error)
	}

	listRes := callSFTP("r5", &SFTPRequest{Op: "list", Path: subDir})
	if !listRes.OK || len(listRes.Entries) != 1 || listRes.Entries[0].Name != "note.txt" {
		t.Fatalf("unexpected sftp list: %+v", listRes)
	}

	readRes := callSFTP("r6", &SFTPRequest{Op: "read", Path: filePath, Offset: 0, Length: 4096})
	if !readRes.OK || !readRes.EOF {
		t.Fatalf("sftp read failed: %+v", readRes)
	}
	gotBytes, _ := base64.StdEncoding.DecodeString(readRes.DataB64)
	if !bytes.Equal(gotBytes, fileContent) {
		t.Fatalf("sftp content mismatch: got %q want %q", string(gotBytes), string(fileContent))
	}

	renamedPath := filepath.Join(subDir, "renamed.txt")
	if res := callSFTP("r7", &SFTPRequest{Op: "rename", Path: filePath, NewPath: renamedPath}); !res.OK {
		t.Fatalf("sftp rename failed: %s", res.Error)
	}
	if res := callSFTP("r8", &SFTPRequest{Op: "delete", Path: renamedPath}); !res.OK {
		t.Fatalf("sftp delete failed: %s", res.Error)
	}
	if _, err := os.Stat(renamedPath); !os.IsNotExist(err) {
		t.Fatalf("expected deleted file to not exist")
	}
}

func TestHostKeyRejectionAbortsConnection(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	srv := startTestSSHServer(t, []ssh.PublicKey{signer.PublicKey()}, false)

	ws, cleanup := startBridgeTestWS(t)
	defer cleanup()

	_ = ws.WriteJSON(ClientEnvelope{
		Type: "connect",
		Connect: &ConnectRequest{
			Host:     srv.host,
			Port:     srv.port,
			Username: "alice",
			PublicKeys: []PublicKeyOffer{{
				ID:           "k1",
				KeyType:      signer.PublicKey().Type(),
				PublicKeyB64: base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal()),
			}},
		},
	})

	_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("unexpected ws err: %v", err)
		}
		if mt != websocket.TextMessage {
			continue
		}
		var env ServerEnvelope
		_ = json.Unmarshal(data, &env)
		if env.Type == "host_key_check" {
			_ = ws.WriteJSON(ClientEnvelope{
				Type:      "host_key_response",
				RequestID: env.RequestID,
				Accept:    false,
			})
		} else if env.Type == "error" && env.Fatal {
			if !strings.Contains(env.Message, "rejected") {
				t.Fatalf("expected host key rejected error, got %q", env.Message)
			}
			return
		}
	}
}

func TestRemoteSignerAlgorithmDefault(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromKey(rsaKey)
	var seenAlg string
	rs, err := NewRemoteSigner(context.Background(), PublicKeyOffer{
		ID:           "rsa1",
		KeyType:      "ssh-rsa",
		PublicKeyB64: base64.StdEncoding.EncodeToString(s.PublicKey().Marshal()),
	}, func(_ context.Context, keyID, alg string, data []byte) (string, []byte, error) {
		seenAlg = alg
		return alg, []byte("sig"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Sign(rand.Reader, []byte("payload")); err != nil {
		t.Fatal(err)
	}
	if seenAlg != ssh.KeyAlgoRSASHA256 {
		t.Fatalf("expected default RSA algorithm %q, got %q", ssh.KeyAlgoRSASHA256, seenAlg)
	}
}
