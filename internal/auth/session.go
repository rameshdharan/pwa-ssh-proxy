package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	sessionCookieName   = "pwa_ssh_session"
	oidcStateCookieName = "pwa_ssh_oidc_state"
)

// SessionPayload is serialized and HMAC-signed inside the HttpOnly session cookie.
type SessionPayload struct {
	Identity  Identity `json:"id"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
}

// OIDCStatePayload is stored in a short-lived signed cookie during the OAuth redirect dance.
type OIDCStatePayload struct {
	Provider     string `json:"p"`
	State        string `json:"s"`
	Nonce        string `json:"n"`
	CodeVerifier string `json:"v"`
	ExpiresAt    int64  `json:"exp"`
}

// SessionManager signs and verifies stateless HMAC-SHA256 session cookies and tokens.
type SessionManager struct {
	secret      []byte
	ttl         time.Duration
	secure      bool
	plainToken  string
	bcryptToken string
}

// NewSessionManager constructs a SessionManager.
func NewSessionManager(secret string, ttl time.Duration, secure bool, plainToken, bcryptToken string) *SessionManager {
	key := sha256.Sum256([]byte(secret))
	return &SessionManager{
		secret:      key[:],
		ttl:         ttl,
		secure:      secure,
		plainToken:  plainToken,
		bcryptToken: bcryptToken,
	}
}

func (sm *SessionManager) sign(payload []byte) string {
	b64 := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, sm.secret)
	mac.Write([]byte(b64))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return b64 + "." + sig
}

func (sm *SessionManager) verify(token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed signed token")
	}
	mac := hmac.New(sha256.New, sm.secret)
	mac.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expectedSig)) != 1 {
		return nil, errors.New("invalid token signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode token payload: %w", err)
	}
	return raw, nil
}

// IssueSession writes a signed HttpOnly session cookie for id.
func (sm *SessionManager) IssueSession(w http.ResponseWriter, r *http.Request, id Identity) error {
	now := time.Now()
	p := SessionPayload{
		Identity:  id,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(sm.ttl).Unix(),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	secure := sm.isRequestSecure(r)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sm.sign(raw),
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sm.ttl.Seconds()),
	})
	return nil
}

// ClearSession removes the session cookie.
func (sm *SessionManager) ClearSession(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   sm.isRequestSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// ReadSession extracts and validates the session cookie from r.
func (sm *SessionManager) ReadSession(r *http.Request) (*SessionPayload, error) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, err
	}
	raw, err := sm.verify(c.Value)
	if err != nil {
		return nil, err
	}
	var p SessionPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if time.Now().Unix() > p.ExpiresAt {
		return nil, errors.New("session expired")
	}
	return &p, nil
}

// SetOIDCState stores the transient OAuth state/nonce/PKCE verifier cookie.
// Apple Sign In uses cross-site form_post callbacks, which require SameSite=None; Secure over HTTPS.
func (sm *SessionManager) SetOIDCState(w http.ResponseWriter, r *http.Request, st OIDCStatePayload, crossSitePost bool) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	secure := sm.isRequestSecure(r)
	sameSite := http.SameSiteLaxMode
	if crossSitePost && secure {
		sameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    sm.sign(raw),
		Path:     "/api/auth/oidc/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: sameSite,
		MaxAge:   600, // 10 minutes
	})
	return nil
}

// PopOIDCState reads, verifies, and clears the transient OAuth state cookie.
func (sm *SessionManager) PopOIDCState(w http.ResponseWriter, r *http.Request) (*OIDCStatePayload, error) {
	c, err := r.Cookie(oidcStateCookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/api/auth/oidc/",
		HttpOnly: true,
		Secure:   sm.isRequestSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	if err != nil {
		return nil, err
	}
	raw, err := sm.verify(c.Value)
	if err != nil {
		return nil, err
	}
	var st OIDCStatePayload
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if time.Now().Unix() > st.ExpiresAt {
		return nil, errors.New("oidc state expired")
	}
	return &st, nil
}

// VerifyToken checks a candidate token/passphrase against configured plaintext or bcrypt hash.
func (sm *SessionManager) VerifyToken(candidate string) bool {
	if candidate == "" {
		return false
	}
	if sm.plainToken != "" {
		a := sha256.Sum256([]byte(candidate))
		b := sha256.Sum256([]byte(sm.plainToken))
		if subtle.ConstantTimeCompare(a[:], b[:]) == 1 {
			return true
		}
	}
	if sm.bcryptToken != "" {
		if err := bcrypt.CompareHashAndPassword([]byte(sm.bcryptToken), []byte(candidate)); err == nil {
			return true
		}
	}
	return false
}

func (sm *SessionManager) isRequestSecure(r *http.Request) bool {
	if sm.secure {
		return true
	}
	if r != nil {
		if r.TLS != nil {
			return true
		}
		if strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			return true
		}
	}
	return false
}

func randomURLSafe(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
