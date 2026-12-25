package server

import (
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/gorilla/websocket"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/auth"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/config"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/sshbridge"
)

// Server wires the HTTP routes, Auth/OIDC endpoints, WebSocket SSH bridge, and embedded PWA static assets.
type Server struct {
	cfg      *config.Config
	authSvc  *auth.Service
	bridge   *sshbridge.Bridge
	webFS    fs.FS
	logger   *slog.Logger
	upgrader websocket.Upgrader
	handler  http.Handler
}

// New constructs a Server ready to mount into an http.Server.
func New(cfg *config.Config, authSvc *auth.Service, bridge *sshbridge.Bridge, webFS fs.FS, logger *slog.Logger) *Server {
	s := &Server{
		cfg:     cfg,
		authSvc: authSvc,
		bridge:  bridge,
		webFS:   webFS,
		logger:  logger,
	}
	s.upgrader = websocket.Upgrader{
		ReadBufferSize:  32 * 1024,
		WriteBufferSize: 32 * 1024,
		CheckOrigin:     s.checkOrigin,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	authSvc.RegisterRoutes(mux)

	mux.Handle("GET /ws/ssh", authSvc.RequireAuth(http.HandlerFunc(s.handleSSHWS)))

	if webFS != nil {
		mux.Handle("/", s.spaHandler(webFS))
	}

	s.handler = s.withSecurityHeaders(mux)
	return s
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) handleSSHWS(w http.ResponseWriter, r *http.Request) {
	id, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.logger.Warn("websocket upgrade failed", "err", err)
		return
	}
	userKey := id.Provider + ":" + id.Subject
	if id.Email != "" {
		userKey = id.Provider + ":" + id.Email
	}
	s.bridge.ServeWS(r.Context(), conn, userKey)
}

func (s *Server) checkOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}

	// 1. Check explicitly configured AllowedOrigins
	for _, allowed := range s.cfg.Server.AllowedOrigins {
		if strings.EqualFold(strings.TrimRight(allowed, "/"), strings.TrimRight(origin, "/")) {
			return true
		}
	}

	// 2. Check configured PublicURL
	if s.cfg.Server.PublicURL != "" {
		if pu, err := url.Parse(s.cfg.Server.PublicURL); err == nil {
			if strings.EqualFold(u.Scheme, pu.Scheme) && strings.EqualFold(u.Host, pu.Host) {
				return true
			}
		}
	}

	// 3. Check configured Hostname
	if s.cfg.Server.Hostname != "" {
		if strings.EqualFold(u.Host, s.cfg.Server.Hostname) {
			return true
		}
	}

	// 4. Same-host match (works cleanly behind Cloudflare Tunnel preserving Host header or local dev)
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}

	// 5. DevMode localhost convenience
	if s.cfg.Server.DevMode {
		h := strings.ToLower(u.Hostname())
		if h == "localhost" || h == "127.0.0.1" {
			return true
		}
	}

	s.logger.Warn("blocked websocket origin", "origin", origin, "host", r.Host, "configured_hostname", s.cfg.Server.Hostname)
	return false
}

func (s *Server) spaHandler(staticFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(staticFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ws/") {
			http.NotFound(w, r)
			return
		}
		clean := path.Clean(strings.TrimPrefix(r.URL.Path, "/"))
		if clean == "." || clean == "" {
			clean = "index.html"
		}

		// Set appropriate cache control for PWA shell vs immutable Vite hashed assets
		if strings.HasPrefix(clean, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else if clean == "sw.js" || clean == "index.html" || clean == "manifest.webmanifest" {
			w.Header().Set("Cache-Control", "no-cache")
		}

		if f, err := staticFS.Open(clean); err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}

		// SPA fallback to index.html for client-side routes
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		w.Header().Set("Cache-Control", "no-cache")
		fileServer.ServeHTTP(w, r2)
	})
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		// Allow WebAuthn / Passkeys in same-origin context
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}
