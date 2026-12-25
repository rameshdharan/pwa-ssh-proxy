package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rameshdharan/pwa-ssh-proxy/internal/config"
)

type contextKey string

const identityContextKey contextKey = "pwa_ssh_identity"

// IdentityFromContext retrieves the authenticated user Identity from a request context.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityContextKey).(Identity)
	return id, ok
}

// Service bundles session cookies, built-in token login, Google/Apple OIDC, and server-side ACLs.
type Service struct {
	cfg       *config.Config
	sessions  *SessionManager
	acl       *ACL
	providers map[string]*OIDCProvider
	logger    *slog.Logger
}

// NewService constructs the authentication Service from config.
func NewService(cfg *config.Config, logger *slog.Logger) (*Service, error) {
	acl, err := NewACL(cfg.Auth.ACLFile)
	if err != nil {
		return nil, err
	}
	sm := NewSessionManager(
		cfg.Auth.SessionSecret,
		cfg.Auth.SessionTTL.Std(),
		cfg.IsSecurePublic(),
		cfg.Auth.Token,
		cfg.Auth.TokenBcrypt,
	)

	providers := make(map[string]*OIDCProvider)
	if cfg.Auth.Google.Enabled {
		p, err := NewGoogleProvider(cfg.Auth.Google)
		if err != nil {
			return nil, fmt.Errorf("init google oidc: %w", err)
		}
		providers["google"] = p
	}
	if cfg.Auth.Apple.Enabled {
		p, err := NewAppleProvider(cfg.Auth.Apple)
		if err != nil {
			return nil, fmt.Errorf("init apple oidc: %w", err)
		}
		providers["apple"] = p
	}

	return &Service{
		cfg:       cfg,
		sessions:  sm,
		acl:       acl,
		providers: providers,
		logger:    logger,
	}, nil
}

// RegisterRoutes attaches all /api/auth/* endpoints to mux.
func (s *Service) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth/status", s.handleStatus)
	mux.HandleFunc("POST /api/auth/login", s.handleTokenLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/oidc/{provider}/start", s.handleOIDCStart)
	mux.HandleFunc("GET /api/auth/oidc/{provider}/callback", s.handleOIDCCallback)
	mux.HandleFunc("POST /api/auth/oidc/{provider}/callback", s.handleOIDCCallback) // Apple form_post
}

// AuthenticateRequest checks the session cookie or Bearer token and verifies the ACL.
func (s *Service) AuthenticateRequest(r *http.Request) (Identity, bool, string) {
	if !s.cfg.HasAnyAuth() && s.cfg.Auth.AllowUnauthenticated {
		return Identity{
			Provider:    "anonymous",
			Subject:     "anonymous",
			DisplayName: "Local User",
		}, true, ""
	}

	// 1. Check Authorization: Bearer <token>
	if s.cfg.HasTokenAuth() {
		authz := r.Header.Get("Authorization")
		if strings.HasPrefix(authz, "Bearer ") {
			cand := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
			if s.sessions.VerifyToken(cand) {
				id := Identity{Provider: "token", Subject: "token", DisplayName: "Access Token"}
				allowed, err := s.acl.Allowed(id)
				if err != nil {
					s.logger.Error("acl check failed", "err", err)
					return Identity{}, false, "ACL validation error"
				}
				if !allowed {
					return Identity{}, false, "Token identity not permitted by server ACL"
				}
				return id, true, ""
			}
		}
	}

	// 2. Check signed session cookie
	sess, err := s.sessions.ReadSession(r)
	if err != nil {
		return Identity{}, false, "Authentication required"
	}
	allowed, err := s.acl.Allowed(sess.Identity)
	if err != nil {
		s.logger.Error("acl check failed", "err", err)
		return Identity{}, false, "ACL validation error"
	}
	if !allowed {
		return Identity{}, false, "Identity is not authorized by server ACL"
	}
	return sess.Identity, true, ""
}

// RequireAuth is an HTTP middleware protecting API and WebSocket endpoints.
func (s *Service) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok, reason := s.AuthenticateRequest(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": reason,
			})
			return
		}
		ctx := context.WithValue(r.Context(), identityContextKey, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Service) handleStatus(w http.ResponseWriter, r *http.Request) {
	id, authenticated, _ := s.AuthenticateRequest(r)
	var oidcList []string
	if _, ok := s.providers["google"]; ok {
		oidcList = append(oidcList, "google")
	}
	if _, ok := s.providers["apple"]; ok {
		oidcList = append(oidcList, "apple")
	}
	resp := map[string]any{
		"authenticated": authenticated,
		"auth_required": s.cfg.HasAnyAuth(),
		"token_enabled": s.cfg.HasTokenAuth(),
		"oidc":          oidcList,
		"acl_enabled":   s.acl.Enabled(),
		"hostname":      s.cfg.Server.Hostname,
	}
	if authenticated {
		resp["identity"] = id
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Service) handleTokenLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.HasTokenAuth() {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "Token authentication is not enabled"})
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON body"})
		return
	}
	if !s.sessions.VerifyToken(req.Token) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid access token or passphrase"})
		return
	}
	id := Identity{
		Provider:    "token",
		Subject:     "token",
		DisplayName: "Access Token",
	}
	allowed, err := s.acl.Allowed(id)
	if err != nil {
		s.logger.Error("acl check failed on token login", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "ACL check failed"})
		return
	}
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "Token login is blocked by the server ACL file"})
		return
	}
	if err := s.sessions.IssueSession(w, r, id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Failed to issue session"})
		return
	}
	s.logger.Info("user logged in", "provider", id.Provider)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"identity":      id,
	})
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.sessions.ClearSession(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	provName := strings.ToLower(r.PathValue("provider"))
	prov, ok := s.providers[provName]
	if !ok {
		http.Error(w, "OIDC provider not enabled", http.StatusNotFound)
		return
	}

	state, err := randomURLSafe(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomURLSafe(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier, err := randomURLSafe(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	redirectURI := s.callbackURL(r, provName)
	authURL, err := prov.AuthURL(r.Context(), redirectURI, state, nonce, verifier)
	if err != nil {
		s.logger.Error("build oidc auth url failed", "provider", provName, "err", err)
		s.redirectWithAuthError(w, r, "Failed to initialize "+provName+" login")
		return
	}

	st := OIDCStatePayload{
		Provider:     provName,
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		ExpiresAt:    time.Now().Add(10 * time.Minute).Unix(),
	}
	if err := s.sessions.SetOIDCState(w, r, st, prov.UseFormPost); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Service) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	provName := strings.ToLower(r.PathValue("provider"))
	prov, ok := s.providers[provName]
	if !ok {
		http.Error(w, "OIDC provider not enabled", http.StatusNotFound)
		return
	}

	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			s.redirectWithAuthError(w, r, "Malformed callback payload")
			return
		}
	}
	if errParam := r.FormValue("error"); errParam != "" {
		desc := r.FormValue("error_description")
		if desc == "" {
			desc = errParam
		}
		s.redirectWithAuthError(w, r, desc)
		return
	}

	savedState, err := s.sessions.PopOIDCState(w, r)
	if err != nil {
		s.logger.Warn("missing or invalid oidc state cookie", "provider", provName, "err", err)
		s.redirectWithAuthError(w, r, "Login session expired or cookies blocked; please try again")
		return
	}
	if savedState.Provider != provName || savedState.State != r.FormValue("state") {
		s.redirectWithAuthError(w, r, "OAuth state mismatch; please try again")
		return
	}

	code := r.FormValue("code")
	if code == "" {
		s.redirectWithAuthError(w, r, "Authorization code missing")
		return
	}

	redirectURI := s.callbackURL(r, provName)
	id, err := prov.ExchangeAndVerify(r.Context(), code, redirectURI, savedState.CodeVerifier, savedState.Nonce)
	if err != nil {
		s.logger.Warn("oidc verification failed", "provider", provName, "err", err)
		s.redirectWithAuthError(w, r, "Identity verification failed")
		return
	}

	// Apple sends the user's name only on the very first login inside form field "user"
	if provName == "apple" && r.FormValue("user") != "" {
		var appleUser struct {
			Name struct {
				FirstName string `json:"firstName"`
				LastName  string `json:"lastName"`
			} `json:"name"`
		}
		if json.Unmarshal([]byte(r.FormValue("user")), &appleUser) == nil {
			full := strings.TrimSpace(appleUser.Name.FirstName + " " + appleUser.Name.LastName)
			if full != "" {
				id.DisplayName = full
			}
		}
	}

	allowed, err := s.acl.Allowed(*id)
	if err != nil {
		s.logger.Error("acl check failed", "provider", provName, "err", err)
		s.redirectWithAuthError(w, r, "Server ACL verification error")
		return
	}
	if !allowed {
		s.logger.Warn("oidc login rejected by ACL", "provider", id.Provider, "email", id.Email, "sub", id.Subject)
		s.redirectWithAuthError(w, r, "Account is not authorized by the server ACL")
		return
	}

	if err := s.sessions.IssueSession(w, r, *id); err != nil {
		s.redirectWithAuthError(w, r, "Failed to create session")
		return
	}
	s.logger.Info("user logged in via OIDC", "provider", id.Provider, "email", id.Email, "sub", id.Subject)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Service) callbackURL(r *http.Request, provider string) string {
	scheme := "http"
	if r.TLS != nil || (s.cfg.Server.TrustProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")) {
		scheme = "https"
	}
	base := s.cfg.EffectivePublicURL(scheme, r.Host)
	return base + "/api/auth/oidc/" + provider + "/callback"
}

func (s *Service) redirectWithAuthError(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/?auth_error="+url.QueryEscape(msg), http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
