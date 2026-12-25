package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rameshdharan/pwa-ssh-proxy/internal/config"
	"golang.org/x/crypto/bcrypt"
)

func TestACLMatchingAndHotReload(t *testing.T) {
	dir := t.TempDir()
	aclPath := filepath.Join(dir, "acl.txt")
	initial := strings.Join([]string{
		"# comment line",
		"",
		"google:alice@example.com # inline comment",
		"apple:sub:001234.abcdef.9999",
		"*@trusted.org",
		"token",
	}, "\n")
	if err := os.WriteFile(aclPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}

	acl, err := NewACL(aclPath)
	if err != nil {
		t.Fatalf("NewACL failed: %v", err)
	}
	if acl.RuleCount() != 4 {
		t.Fatalf("expected 4 rules, got %d", acl.RuleCount())
	}

	cases := []struct {
		name string
		id   Identity
		want bool
	}{
		{"google verified email match", Identity{Provider: "google", Email: "Alice@Example.com", EmailVerified: true}, true},
		{"google unverified email denied", Identity{Provider: "google", Email: "alice@example.com", EmailVerified: false}, false},
		{"wrong provider for google rule", Identity{Provider: "apple", Email: "alice@example.com", EmailVerified: true}, false},
		{"apple sub match", Identity{Provider: "apple", Subject: "001234.abcdef.9999"}, true},
		{"domain wildcard match", Identity{Provider: "apple", Email: "bob@trusted.org", EmailVerified: true}, true},
		{"token allowed", Identity{Provider: "token", Subject: "token"}, true},
		{"unknown denied", Identity{Provider: "google", Email: "mallory@evil.com", EmailVerified: true}, false},
	}

	for _, tc := range cases {
		got, err := acl.Allowed(tc.id)
		if err != nil {
			t.Fatalf("%s: unexpected err: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	// Update ACL file on disk and verify automatic mtime hot-reload revokes alice and adds dave
	time.Sleep(15 * time.Millisecond)
	updated := "google:dave@example.com\n"
	if err := os.WriteFile(aclPath, []byte(updated), 0600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(aclPath, future, future)

	if ok, err := acl.Allowed(Identity{Provider: "google", Email: "alice@example.com", EmailVerified: true}); err != nil || ok {
		t.Fatalf("expected alice to be revoked after ACL reload, got ok=%v err=%v", ok, err)
	}
	if ok, err := acl.Allowed(Identity{Provider: "google", Email: "dave@example.com", EmailVerified: true}); err != nil || !ok {
		t.Fatalf("expected dave to be allowed after ACL reload, got ok=%v err=%v", ok, err)
	}
}

func TestTokenBcryptLoginAndMiddleware(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("super-secret-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.DevMode = true
	cfg.Auth.TokenBcrypt = string(hash)
	if _, err := cfg.Finalize(); err != nil {
		t.Fatal(err)
	}

	svc, err := NewService(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)
	mux.Handle("GET /protected", svc.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	// Unauthenticated request blocked
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/protected", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Bearer token allowed
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer super-secret-pass")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with bearer token, got %d", rec.Code)
	}

	// Cookie login flow
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"token":"super-secret-pass"}`))
	loginRec := httptest.NewRecorder()
	mux.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on login, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	req2 := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req2.AddCookie(cookies[0])
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got %d", rec2.Code)
	}
}

func TestGoogleAndAppleOIDCFlows(t *testing.T) {
	// Generate RSA signing key for mock OIDC IdP JWKS
	idpRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// Generate Apple .p8 ECDSA P-256 key for Apple client_secret JWT generation
	appleKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	appleDER, err := x509.MarshalPKCS8PrivateKey(appleKey)
	if err != nil {
		t.Fatal(err)
	}
	applePEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: appleDER}))

	var capturedNonce string
	var capturedAppleClientSecret string
	var mockServerURL string

	signRS256JWT := func(claims map[string]any) string {
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "test-rsa-1", "typ": "JWT"})
		pl, _ := json.Marshal(claims)
		inp := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pl)
		h := sha256.Sum256([]byte(inp))
		sig, err := rsa.SignPKCS1v15(rand.Reader, idpRSA, crypto.SHA256, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return inp + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	mockIdP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 mockServerURL,
				"authorization_endpoint": mockServerURL + "/authorize",
				"token_endpoint":         mockServerURL + "/token",
				"jwks_uri":               mockServerURL + "/jwks",
			})
		case "/jwks":
			eBytes := big.NewInt(int64(idpRSA.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA",
					"kid": "test-rsa-1",
					"alg": "RS256",
					"use": "sig",
					"n":   base64.RawURLEncoding.EncodeToString(idpRSA.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		case "/token":
			_ = r.ParseForm()
			cid := r.FormValue("client_id")
			if cid == "com.example.apple" {
				capturedAppleClientSecret = r.FormValue("client_secret")
				// Apple sends email_verified as string "true"
				tok := signRS256JWT(map[string]any{
					"iss":            mockServerURL,
					"sub":            "000999.appleuser.1234",
					"aud":            cid,
					"exp":            time.Now().Add(5 * time.Minute).Unix(),
					"nonce":          capturedNonce,
					"email":          "ramesh@icloud.com",
					"email_verified": "true",
				})
				_ = json.NewEncoder(w).Encode(map[string]string{"id_token": tok})
				return
			}
			tok := signRS256JWT(map[string]any{
				"iss":            mockServerURL,
				"sub":            "google-sub-42",
				"aud":            cid,
				"exp":            time.Now().Add(5 * time.Minute).Unix(),
				"nonce":          capturedNonce,
				"email":          "ramesh@gmail.com",
				"email_verified": true,
				"name":           "Ramesh",
			})
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": tok})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockIdP.Close()
	mockServerURL = mockIdP.URL

	// Write ACL permitting both Google & Apple test identities
	aclPath := filepath.Join(t.TempDir(), "acl.txt")
	if err := os.WriteFile(aclPath, []byte("google:ramesh@gmail.com\napple:ramesh@icloud.com\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Server.DevMode = true
	cfg.Server.PublicURL = "http://localhost:8080"
	cfg.Auth.ACLFile = aclPath
	cfg.Auth.Google = config.OIDCGoogleConfig{
		Enabled:      true,
		ClientID:     "google-client-id",
		ClientSecret: "google-secret",
		IssuerURL:    mockServerURL,
	}
	cfg.Auth.Apple = config.OIDCAppleConfig{
		Enabled:       true,
		ClientID:      "com.example.apple",
		TeamID:        "TEAM123456",
		KeyID:         "KEY1234567",
		PrivateKeyPEM: applePEM,
		IssuerURL:     mockServerURL,
	}
	if _, err := cfg.Finalize(); err != nil {
		t.Fatal(err)
	}

	svc, err := NewService(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	svc.RegisterRoutes(mux)

	// 1. Test Google OIDC start -> callback
	startRec := httptest.NewRecorder()
	mux.ServeHTTP(startRec, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/google/start", nil))
	if startRec.Code != http.StatusFound {
		t.Fatalf("google start expected 302, got %d", startRec.Code)
	}
	loc, _ := url.Parse(startRec.Header().Get("Location"))
	capturedNonce = loc.Query().Get("nonce")
	state := loc.Query().Get("state")

	cbReq := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/google/callback?code=authcode1&state="+url.QueryEscape(state), nil)
	for _, c := range startRec.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	mux.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusSeeOther || cbRec.Header().Get("Location") != "/" {
		t.Fatalf("google callback failed: code=%d loc=%s", cbRec.Code, cbRec.Header().Get("Location"))
	}

	// Verify authenticated status with issued cookie
	statusReq := httptest.NewRequest(http.MethodGet, "/api/auth/status", nil)
	for _, c := range cbRec.Result().Cookies() {
		statusReq.AddCookie(c)
	}
	statusRec := httptest.NewRecorder()
	mux.ServeHTTP(statusRec, statusReq)
	var st map[string]any
	_ = json.Unmarshal(statusRec.Body.Bytes(), &st)
	if st["authenticated"] != true {
		t.Fatalf("expected authenticated=true after google login, got %v", st)
	}

	// 2. Test Apple OIDC start -> POST form_post callback + verify ES256 client_secret JWT
	appleStartRec := httptest.NewRecorder()
	mux.ServeHTTP(appleStartRec, httptest.NewRequest(http.MethodGet, "/api/auth/oidc/apple/start", nil))
	if appleStartRec.Code != http.StatusFound {
		t.Fatalf("apple start expected 302, got %d", appleStartRec.Code)
	}
	aloc, _ := url.Parse(appleStartRec.Header().Get("Location"))
	if aloc.Query().Get("response_mode") != "form_post" {
		t.Fatalf("expected apple response_mode=form_post, got %q", aloc.Query().Get("response_mode"))
	}
	capturedNonce = aloc.Query().Get("nonce")
	appleState := aloc.Query().Get("state")

	form := url.Values{}
	form.Set("code", "applecode1")
	form.Set("state", appleState)
	form.Set("user", `{"name":{"firstName":"Ramesh","lastName":"Dharan"}}`)
	appleCBReq := httptest.NewRequest(http.MethodPost, "/api/auth/oidc/apple/callback", strings.NewReader(form.Encode()))
	appleCBReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range appleStartRec.Result().Cookies() {
		appleCBReq.AddCookie(c)
	}
	appleCBRec := httptest.NewRecorder()
	mux.ServeHTTP(appleCBRec, appleCBReq)
	if appleCBRec.Code != http.StatusSeeOther || appleCBRec.Header().Get("Location") != "/" {
		t.Fatalf("apple callback failed: code=%d loc=%s", appleCBRec.Code, appleCBRec.Header().Get("Location"))
	}

	// Verify Apple ES256 client_secret JWT signature using appleKey.PublicKey!
	parts := strings.Split(capturedAppleClientSecret, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3-part Apple client_secret JWT, got %q", capturedAppleClientSecret)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyJWSSignature("ES256", &appleKey.PublicKey, []byte(parts[0]+"."+parts[1]), sigBytes); err != nil {
		t.Fatalf("apple ES256 client_secret verification failed: %v", err)
	}

	// Verify VerifyIDToken rejects wrong nonce
	if _, err := svc.providers["google"].VerifyIDToken(context.Background(), signRS256JWT(map[string]any{
		"iss":   mockServerURL,
		"sub":   "google-sub-42",
		"aud":   "google-client-id",
		"exp":   time.Now().Add(time.Minute).Unix(),
		"nonce": "wrong",
	}), "expected"); err == nil {
		t.Fatal("expected nonce mismatch error")
	}
}
