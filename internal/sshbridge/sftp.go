package sshbridge

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"sync"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	maxSFTPReadChunk  = 256 * 1024 // 256 KiB per WS frame
	maxSFTPWriteChunk = 512 * 1024 // 512 KiB per WS frame
)

type sftpManager struct {
	mu      sync.Mutex
	sshConn *ssh.Client
	client  *sftp.Client
	uploads map[string]*sftp.File
}

func newSFTPManager(sshConn *ssh.Client) *sftpManager {
	return &sftpManager{
		sshConn: sshConn,
		uploads: make(map[string]*sftp.File),
	}
}

func (m *sftpManager) ensureClient() (*sftp.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil {
		return m.client, nil
	}
	if m.sshConn == nil {
		return nil, errors.New("SSH connection is not active")
	}
	c, err := sftp.NewClient(m.sshConn)
	if err != nil {
		return nil, fmt.Errorf("open SFTP subsystem: %w", err)
	}
	m.client = c
	return c, nil
}

func (m *sftpManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, f := range m.uploads {
		_ = f.Close()
		delete(m.uploads, id)
	}
	if m.client != nil {
		_ = m.client.Close()
		m.client = nil
	}
}

func (m *sftpManager) Handle(req *SFTPRequest) *SFTPResponse {
	if req == nil {
		return &SFTPResponse{OK: false, Error: "missing sftp request payload"}
	}
	c, err := m.ensureClient()
	if err != nil {
		return &SFTPResponse{OK: false, Error: err.Error()}
	}

	switch req.Op {
	case "realpath":
		p := req.Path
		if p == "" {
			p = "."
		}
		resolved, err := c.RealPath(p)
		if err != nil {
			return &SFTPResponse{OK: false, Error: err.Error()}
		}
		return &SFTPResponse{OK: true, Path: resolved}

	case "list":
		target := req.Path
		if target == "" {
			wd, err := c.Getwd()
			if err != nil {
				target = "/"
			} else {
				target = wd
			}
		} else if resolved, err := c.RealPath(target); err == nil {
			target = resolved
		}
		infos, err := c.ReadDir(target)
		if err != nil {
			return &SFTPResponse{OK: false, Error: err.Error()}
		}
		entries := make([]SFTPEntry, 0, len(infos))
		for _, info := range infos {
			isLink := info.Mode()&os.ModeSymlink != 0
			isDir := info.IsDir()
			fullPath := path.Join(target, info.Name())
			if isLink && !isDir {
				if st, serr := c.Stat(fullPath); serr == nil && st.IsDir() {
					isDir = true
				}
			}
			entries = append(entries, SFTPEntry{
				Name:    info.Name(),
				Path:    fullPath,
				Size:    info.Size(),
				Mode:    info.Mode().String(),
				IsDir:   isDir,
				IsLink:  isLink,
				ModTime: info.ModTime().Unix(),
			})
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].IsDir != entries[j].IsDir {
				return entries[i].IsDir
			}
			return entries[i].Name < entries[j].Name
		})
		return &SFTPResponse{OK: true, Path: target, Entries: entries}

	case "stat":
		info, err := c.Stat(req.Path)
		if err != nil {
			return &SFTPResponse{OK: false, Error: err.Error()}
		}
		return &SFTPResponse{
			OK: true,
			Entry: &SFTPEntry{
				Name:    info.Name(),
				Path:    req.Path,
				Size:    info.Size(),
				Mode:    info.Mode().String(),
				IsDir:   info.IsDir(),
				IsLink:  info.Mode()&os.ModeSymlink != 0,
				ModTime: info.ModTime().Unix(),
			},
		}

	case "mkdir":
		if req.Path == "" {
			return &SFTPResponse{OK: false, Error: "path is required"}
		}
		if err := c.MkdirAll(req.Path); err != nil {
			return &SFTPResponse{OK: false, Error: err.Error()}
		}
		return &SFTPResponse{OK: true, Path: req.Path}

	case "rename":
		if req.Path == "" || req.NewPath == "" {
			return &SFTPResponse{OK: false, Error: "path and new_path are required"}
		}
		if err := c.Rename(req.Path, req.NewPath); err != nil {
			return &SFTPResponse{OK: false, Error: err.Error()}
		}
		return &SFTPResponse{OK: true, Path: req.NewPath}

	case "delete":
		if req.Path == "" {
			return &SFTPResponse{OK: false, Error: "path is required"}
		}
		if req.Recursive {
			if err := c.RemoveAll(req.Path); err != nil {
				return &SFTPResponse{OK: false, Error: err.Error()}
			}
		} else {
			if err := c.Remove(req.Path); err != nil {
				return &SFTPResponse{OK: false, Error: err.Error()}
			}
		}
		return &SFTPResponse{OK: true, Path: req.Path}

	case "read":
		return m.handleRead(c, req)

	case "write_init":
		return m.handleWriteInit(c, req)

	case "write_chunk":
		return m.handleWriteChunk(req)

	case "write_finish":
		return m.handleWriteFinish(req)

	case "write_abort":
		return m.handleWriteAbort(req)

	default:
		return &SFTPResponse{OK: false, Error: fmt.Sprintf("unsupported sftp op %q", req.Op)}
	}
}

func (m *sftpManager) handleRead(c *sftp.Client, req *SFTPRequest) *SFTPResponse {
	if req.Path == "" {
		return &SFTPResponse{OK: false, Error: "path is required"}
	}
	f, err := c.Open(req.Path)
	if err != nil {
		return &SFTPResponse{OK: false, Error: err.Error()}
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return &SFTPResponse{OK: false, Error: err.Error()}
	}
	length := req.Length
	if length <= 0 || length > maxSFTPReadChunk {
		length = maxSFTPReadChunk
	}
	if req.Offset > 0 {
		if _, err := f.Seek(req.Offset, io.SeekStart); err != nil {
			return &SFTPResponse{OK: false, Error: err.Error()}
		}
	}
	buf := make([]byte, length)
	n, rerr := io.ReadFull(f, buf)
	eof := false
	if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
		eof = true
	} else if rerr != nil {
		return &SFTPResponse{OK: false, Error: rerr.Error()}
	}
	if req.Offset+int64(n) >= st.Size() {
		eof = true
	}
	return &SFTPResponse{
		OK:      true,
		Path:    req.Path,
		Size:    st.Size(),
		EOF:     eof,
		DataB64: base64.StdEncoding.EncodeToString(buf[:n]),
	}
}

func (m *sftpManager) handleWriteInit(c *sftp.Client, req *SFTPRequest) *SFTPResponse {
	if req.Path == "" {
		return &SFTPResponse{OK: false, Error: "path is required"}
	}
	f, err := c.OpenFile(req.Path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return &SFTPResponse{OK: false, Error: err.Error()}
	}
	idBytes := make([]byte, 12)
	_, _ = rand.Read(idBytes)
	uploadID := hex.EncodeToString(idBytes)

	m.mu.Lock()
	m.uploads[uploadID] = f
	m.mu.Unlock()

	return &SFTPResponse{OK: true, Path: req.Path, UploadID: uploadID}
}

func (m *sftpManager) handleWriteChunk(req *SFTPRequest) *SFTPResponse {
	m.mu.Lock()
	f, ok := m.uploads[req.UploadID]
	m.mu.Unlock()
	if !ok {
		return &SFTPResponse{OK: false, Error: "unknown upload_id"}
	}
	raw, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		return &SFTPResponse{OK: false, Error: "invalid base64 chunk"}
	}
	if len(raw) > maxSFTPWriteChunk {
		return &SFTPResponse{OK: false, Error: "chunk exceeds maximum allowed size"}
	}
	if _, err := f.Write(raw); err != nil {
		return &SFTPResponse{OK: false, Error: err.Error()}
	}
	return &SFTPResponse{OK: true, UploadID: req.UploadID}
}

func (m *sftpManager) handleWriteFinish(req *SFTPRequest) *SFTPResponse {
	m.mu.Lock()
	f, ok := m.uploads[req.UploadID]
	delete(m.uploads, req.UploadID)
	m.mu.Unlock()
	if !ok {
		return &SFTPResponse{OK: false, Error: "unknown upload_id"}
	}
	if err := f.Close(); err != nil {
		return &SFTPResponse{OK: false, Error: err.Error()}
	}
	return &SFTPResponse{OK: true, UploadID: req.UploadID}
}

func (m *sftpManager) handleWriteAbort(req *SFTPRequest) *SFTPResponse {
	m.mu.Lock()
	f, ok := m.uploads[req.UploadID]
	delete(m.uploads, req.UploadID)
	m.mu.Unlock()
	if ok {
		_ = f.Close()
	}
	return &SFTPResponse{OK: true, UploadID: req.UploadID}
}
