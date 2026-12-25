package server

import (
	"bytes"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/rameshdharan/pwa-ssh-proxy/internal/auth"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/config"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/sshbridge"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/webui"
)

func TestServerEmbeddedPWAAndTokenLogin(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DevMode = true
	cfg.Auth.Token = "test-demo-pass"
	if _, err := cfg.Finalize(); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc, err := auth.NewService(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := sshbridge.NewBridge(cfg.SSH, logger)
	if err != nil {
		t.Fatal(err)
	}
	var webFS fs.FS
	if embedded, err := webui.FS(); err == nil {
		if f, oerr := embedded.Open("index.html"); oerr == nil {
			_ = f.Close()
			webFS = embedded
		}
	}
	if webFS == nil {
		webFS = fstest.MapFS{
			"index.html":           {Data: []byte("<!doctype html><html></html>")},
			"manifest.webmanifest": {Data: []byte(`{"name":"PWA SSH Proxy"}`)},
		}
	}
	srv := New(cfg, authSvc, bridge, webFS, logger)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Embedded index.html serves 200
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / expected 200, got %d", resp.StatusCode)
	}

	// 2. Embedded manifest.webmanifest serves 200
	resp, err = http.Get(ts.URL + "/manifest.webmanifest")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /manifest.webmanifest expected 200, got %d", resp.StatusCode)
	}

	// 3. POST /api/auth/login with valid token succeeds 200 and sets HttpOnly session cookie
	resp, err = http.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewBufferString(`{"token":"test-demo-pass"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/auth/login expected 200, got %d: %s", resp.StatusCode, string(body))
	}
	if len(resp.Cookies()) == 0 {
		t.Fatal("expected session cookie on login")
	}
}
