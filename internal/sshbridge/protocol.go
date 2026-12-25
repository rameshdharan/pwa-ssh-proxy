package sshbridge

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// Binary channel prefixes for low-overhead streaming over WebSocket.
	ChannelTerminal byte = 0x00

	wsWriteWait = 15 * time.Second
)

// PublicKeyOffer describes a public key held locally on the PWA for client-side signing.
type PublicKeyOffer struct {
	ID           string `json:"id"`
	KeyType      string `json:"key_type"`
	PublicKeyB64 string `json:"public_key_b64"`
}

// JumpHopSpec defines one intermediate bastion/ProxyJump hop.
type JumpHopSpec struct {
	Host       string           `json:"host"`
	Port       int              `json:"port"`
	Username   string           `json:"username"`
	PublicKeys []PublicKeyOffer `json:"public_keys,omitempty"`
}

// ConnectRequest is sent by the PWA over WebSocket to start an SSH session.
type ConnectRequest struct {
	Host         string           `json:"host"`
	Port         int              `json:"port"`
	Username     string           `json:"username"`
	Cols         int              `json:"cols"`
	Rows         int              `json:"rows"`
	Term         string           `json:"term,omitempty"`
	PublicKeys   []PublicKeyOffer `json:"public_keys,omitempty"`
	JumpHosts    []JumpHopSpec    `json:"jump_hosts,omitempty"`
	KeepaliveSec int              `json:"keepalive_sec,omitempty"`
	AllowPrompt  bool             `json:"allow_prompt"`
}

// ClientEnvelope is a JSON control frame sent from the PWA to the Go proxy.
type ClientEnvelope struct {
	Type string `json:"type"`

	// connect
	Connect *ConnectRequest `json:"connect,omitempty"`

	// resize
	Cols int `json:"cols,omitempty"`
	Rows int `json:"rows,omitempty"`

	// Correlated responses (host_key_response, sign_response, auth_prompt_response)
	RequestID    string   `json:"request_id,omitempty"`
	Accept       bool     `json:"accept,omitempty"`
	Format       string   `json:"format,omitempty"`
	SignatureB64 string   `json:"signature_b64,omitempty"`
	Error        string   `json:"error,omitempty"`
	Answers      []string `json:"answers,omitempty"`
	Cancelled    bool     `json:"cancelled,omitempty"`

	// sftp_req
	SFTP *SFTPRequest `json:"sftp,omitempty"`

	// ping
	TS int64 `json:"ts,omitempty"`
}

// ServerEnvelope is a JSON control frame sent from the Go proxy to the PWA.
type ServerEnvelope struct {
	Type      string `json:"type"`
	RequestID string `json:"request_id,omitempty"`

	// status / error
	State   string `json:"state,omitempty"`
	Message string `json:"message,omitempty"`
	Hop     string `json:"hop,omitempty"`
	Fatal   bool   `json:"fatal,omitempty"`

	// host_key_check
	Host              string `json:"host,omitempty"`
	Port              int    `json:"port,omitempty"`
	KeyType           string `json:"key_type,omitempty"`
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
	PublicKeyB64      string `json:"public_key_b64,omitempty"`
	IsJump            bool   `json:"is_jump,omitempty"`
	HopIndex          int    `json:"hop_index,omitempty"`

	// sign_request
	KeyID     string `json:"key_id,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	DataB64   string `json:"data_b64,omitempty"`

	// auth_prompt
	Kind        string           `json:"kind,omitempty"` // "password" or "keyboard_interactive"
	Username    string           `json:"username,omitempty"`
	Instruction string           `json:"instruction,omitempty"`
	Prompts     []AuthPromptItem `json:"prompts,omitempty"`

	// sftp_res
	SFTP *SFTPResponse `json:"sftp,omitempty"`

	// pong
	TS int64 `json:"ts,omitempty"`
}

// AuthPromptItem represents a single prompt question in keyboard-interactive or password auth.
type AuthPromptItem struct {
	Question string `json:"question"`
	Echo     bool   `json:"echo"`
}

// SFTPRequest represents a client SFTP operation.
type SFTPRequest struct {
	Op        string `json:"op"` // "realpath", "list", "stat", "mkdir", "rename", "delete", "read", "write_init", "write_chunk", "write_finish", "write_abort"
	Path      string `json:"path,omitempty"`
	NewPath   string `json:"new_path,omitempty"`
	UploadID  string `json:"upload_id,omitempty"`
	Offset    int64  `json:"offset,omitempty"`
	Length    int    `json:"length,omitempty"`
	DataB64   string `json:"data_b64,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}

// SFTPEntry describes one file or directory returned by SFTP list/stat.
type SFTPEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	IsDir   bool   `json:"is_dir"`
	IsLink  bool   `json:"is_link"`
	ModTime int64  `json:"mod_time"`
}

// SFTPResponse represents the result of an SFTP operation.
type SFTPResponse struct {
	OK       bool        `json:"ok"`
	Error    string      `json:"error,omitempty"`
	Path     string      `json:"path,omitempty"`
	UploadID string      `json:"upload_id,omitempty"`
	Entries  []SFTPEntry `json:"entries,omitempty"`
	Entry    *SFTPEntry  `json:"entry,omitempty"`
	DataB64  string      `json:"data_b64,omitempty"`
	EOF      bool        `json:"eof,omitempty"`
	Size     int64       `json:"size,omitempty"`
}

// wsWriter serializes all writes to a gorilla/websocket connection.
type wsWriter struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (w *wsWriter) writeJSON(env ServerEnvelope) error {
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	return w.conn.WriteMessage(websocket.TextMessage, b)
}

func (w *wsWriter) writeBinary(channel byte, data []byte) error {
	frame := make([]byte, 1+len(data))
	frame[0] = channel
	copy(frame[1:], data)
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	return w.conn.WriteMessage(websocket.BinaryMessage, frame)
}

func (w *wsWriter) writePing() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	return w.conn.WriteMessage(websocket.PingMessage, nil)
}
