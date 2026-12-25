package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/rameshdharan/pwa-ssh-proxy/internal/config"
)

// OIDCProvider encapsulates Google or Apple OpenID Connect authentication.
type OIDCProvider struct {
	Name       string // "google" or "apple"
	IssuerURL  string
	ClientID   string
	HTTPClient *http.Client

	// Google / static client secret
	ClientSecret string

	// Apple dynamic ES256 client secret parameters
	TeamID        string
	KeyID         string
	ApplePrivKey  *ecdsa.PrivateKey
	UseFormPost   bool
	Scopes        string
	FallbackDisc  oidcDiscovery

	mu          sync.RWMutex
	discovery   *oidcDiscovery
	discFetched time.Time
	jwks        map[string]crypto.PublicKey
	jwksFetched time.Time
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	// RSA
	N string `json:"n"`
	E string `json:"e"`
	// EC
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// NewGoogleProvider builds an OIDCProvider configured for Google Sign-In.
func NewGoogleProvider(cfg config.OIDCGoogleConfig) (*OIDCProvider, error) {
	issuer := strings.TrimRight(cfg.IssuerURL, "/")
	if issuer == "" {
		issuer = "https://accounts.google.com"
	}
	return &OIDCProvider{
		Name:         "google",
		IssuerURL:    issuer,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		HTTPClient:   &http.Client{Timeout: 10 * time.Second},
		Scopes:       "openid email profile",
		FallbackDisc: oidcDiscovery{
			Issuer:                issuer,
			AuthorizationEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
			TokenEndpoint:         "https://oauth2.googleapis.com/token",
			JWKSURI:               "https://www.googleapis.com/oauth2/v3/certs",
		},
	}, nil
}

// NewAppleProvider builds an OIDCProvider configured for Sign in with Apple.
func NewAppleProvider(cfg config.OIDCAppleConfig) (*OIDCProvider, error) {
	issuer := strings.TrimRight(cfg.IssuerURL, "/")
	if issuer == "" {
		issuer = "https://appleid.apple.com"
	}
	var privKey *ecdsa.PrivateKey
	pemData := strings.TrimSpace(cfg.PrivateKeyPEM)
	if pemData == "" && cfg.PrivateKeyFile != "" {
		b, err := os.ReadFile(cfg.PrivateKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read apple private key %q: %w", cfg.PrivateKeyFile, err)
		}
		pemData = string(b)
	}
	if pemData != "" {
		k, err := parseAppleP8Key([]byte(pemData))
		if err != nil {
			return nil, fmt.Errorf("parse apple private key: %w", err)
		}
		privKey = k
	}
	return &OIDCProvider{
		Name:         "apple",
		IssuerURL:    issuer,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		TeamID:       cfg.TeamID,
		KeyID:        cfg.KeyID,
		ApplePrivKey: privKey,
		UseFormPost:  true,
		HTTPClient:   &http.Client{Timeout: 10 * time.Second},
		Scopes:       "openid email name",
		FallbackDisc: oidcDiscovery{
			Issuer:                issuer,
			AuthorizationEndpoint: "https://appleid.apple.com/auth/authorize",
			TokenEndpoint:         "https://appleid.apple.com/auth/token",
			JWKSURI:               "https://appleid.apple.com/auth/keys",
		},
	}, nil
}

func parseAppleP8Key(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		ec, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("apple key is not ECDSA")
		}
		return ec, nil
	}
	if ec, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return ec, nil
	}
	return nil, errors.New("unsupported apple private key format (expected PKCS#8 or SEC1 ECDSA P-256)")
}

// GenerateAppleClientSecret creates a short-lived ES256 client_secret JWT per Apple's specification.
func (p *OIDCProvider) GenerateAppleClientSecret(now time.Time) (string, error) {
	if p.ClientSecret != "" && p.ApplePrivKey == nil {
		return p.ClientSecret, nil
	}
	if p.ApplePrivKey == nil {
		return "", errors.New("apple client secret and private key both unset")
	}
	header, _ := json.Marshal(map[string]string{
		"alg": "ES256",
		"kid": p.KeyID,
		"typ": "JWT",
	})
	claims, _ := json.Marshal(map[string]any{
		"iss": p.TeamID,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"aud": "https://appleid.apple.com",
		"sub": p.ClientID,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, p.ApplePrivKey, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign apple client secret: %w", err)
	}
	// JWS ES256 requires fixed 64-byte IEEE P1363 format (32-byte r || 32-byte s)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (p *OIDCProvider) getDiscovery(ctx context.Context) (*oidcDiscovery, error) {
	p.mu.RLock()
	if p.discovery != nil && time.Since(p.discFetched) < time.Hour {
		d := *p.discovery
		p.mu.RUnlock()
		return &d, nil
	}
	p.mu.RUnlock()

	discURL := p.IssuerURL + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		// Fall back to known static endpoints if discovery transiently fails
		if p.FallbackDisc.AuthorizationEndpoint != "" {
			d := p.FallbackDisc
			return &d, nil
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if p.FallbackDisc.AuthorizationEndpoint != "" {
			d := p.FallbackDisc
			return &d, nil
		}
		return nil, fmt.Errorf("oidc discovery %s returned %d", discURL, resp.StatusCode)
	}
	var d oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.discovery = &d
	p.discFetched = time.Now()
	p.mu.Unlock()
	return &d, nil
}

// AuthURL builds the OAuth2 / OIDC authorization URL with PKCE S256, state, and nonce.
func (p *OIDCProvider) AuthURL(ctx context.Context, redirectURI, state, nonce, codeVerifier string) (string, error) {
	disc, err := p.getDiscovery(ctx)
	if err != nil {
		return "", err
	}
	challengeSum := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

	q := url.Values{}
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", p.Scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	if p.UseFormPost {
		q.Set("response_mode", "form_post")
	} else {
		q.Set("prompt", "select_account")
	}
	return disc.AuthorizationEndpoint + "?" + q.Encode(), nil
}

// ExchangeAndVerify exchanges an authorization code for tokens and cryptographically verifies the ID token.
func (p *OIDCProvider) ExchangeAndVerify(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (*Identity, error) {
	disc, err := p.getDiscovery(ctx)
	if err != nil {
		return nil, err
	}
	clientSecret := p.ClientSecret
	if p.Name == "apple" {
		clientSecret, err = p.GenerateAppleClientSecret(time.Now())
		if err != nil {
			return nil, err
		}
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", p.ClientID)
	form.Set("client_secret", clientSecret)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token exchange request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var tokenResp struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	if tokenResp.IDToken == "" {
		return nil, fmt.Errorf("token response missing id_token (error=%q)", tokenResp.Error)
	}

	return p.VerifyIDToken(ctx, tokenResp.IDToken, expectedNonce)
}

// VerifyIDToken validates a raw OIDC JWT ID token against the provider's JWKS and standard claims.
func (p *OIDCProvider) VerifyIDToken(ctx context.Context, rawJWT, expectedNonce string) (*Identity, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid id_token format")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode jwt header: %w", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode jwt payload: %w", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode jwt signature: %w", err)
	}

	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("parse jwt header: %w", err)
	}
	if hdr.Alg == "" || hdr.Alg == "none" {
		return nil, errors.New("disallowed jwt algorithm")
	}

	pubKey, err := p.getJWK(ctx, hdr.Kid)
	if err != nil {
		return nil, fmt.Errorf("fetch jwk kid=%q: %w", hdr.Kid, err)
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWSSignature(hdr.Alg, pubKey, signingInput, sigBytes); err != nil {
		return nil, fmt.Errorf("id_token signature invalid: %w", err)
	}

	var claims struct {
		Iss           string `json:"iss"`
		Sub           string `json:"sub"`
		Aud           any    `json:"aud"`
		Exp           int64  `json:"exp"`
		Nbf           int64  `json:"nbf"`
		Nonce         string `json:"nonce"`
		Email         string `json:"email"`
		EmailVerified any    `json:"email_verified"` // bool or "true" (Apple sends string or bool)
		Name          string `json:"name"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("parse id_token claims: %w", err)
	}

	disc, err := p.getDiscovery(ctx)
	if err != nil {
		return nil, err
	}
	expectedIssuer := strings.TrimRight(disc.Issuer, "/")
	if expectedIssuer == "" {
		expectedIssuer = p.IssuerURL
	}
	actualIssuer := strings.TrimRight(claims.Iss, "/")
	if actualIssuer != expectedIssuer {
		return nil, fmt.Errorf("id_token issuer mismatch: got %q want %q", actualIssuer, expectedIssuer)
	}
	if !audienceMatches(claims.Aud, p.ClientID) {
		return nil, errors.New("id_token audience mismatch")
	}
	now := time.Now().Unix()
	const clockSkew = 60
	if claims.Exp == 0 || now > claims.Exp+clockSkew {
		return nil, errors.New("id_token expired")
	}
	if claims.Nbf != 0 && now+clockSkew < claims.Nbf {
		return nil, errors.New("id_token not yet valid")
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return nil, errors.New("id_token nonce mismatch")
	}
	if claims.Sub == "" {
		return nil, errors.New("id_token missing sub")
	}

	emailVerified := parseFlexibleBool(claims.EmailVerified)
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	display := strings.TrimSpace(claims.Name)
	if display == "" {
		display = email
	}
	if display == "" {
		display = claims.Sub
	}

	return &Identity{
		Provider:      p.Name,
		Subject:       claims.Sub,
		Email:         email,
		EmailVerified: emailVerified,
		DisplayName:   display,
	}, nil
}

func (p *OIDCProvider) getJWK(ctx context.Context, kid string) (crypto.PublicKey, error) {
	p.mu.RLock()
	if p.jwks != nil && time.Since(p.jwksFetched) < 30*time.Minute {
		if k, ok := p.jwks[kid]; ok {
			p.mu.RUnlock()
			return k, nil
		}
	}
	p.mu.RUnlock()

	if err := p.refreshJWKS(ctx); err != nil {
		return nil, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if k, ok := p.jwks[kid]; ok {
		return k, nil
	}
	if kid == "" && len(p.jwks) == 1 {
		for _, k := range p.jwks {
			return k, nil
		}
	}
	return nil, fmt.Errorf("jwk kid %q not found", kid)
}

func (p *OIDCProvider) refreshJWKS(ctx context.Context) error {
	disc, err := p.getDiscovery(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, disc.JWKSURI, nil)
	if err != nil {
		return err
	}
	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks %s returned %d", disc.JWKSURI, resp.StatusCode)
	}
	var set jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return err
	}
	keys := make(map[string]crypto.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		pub, err := parseJWKPublicKey(k)
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	p.mu.Lock()
	p.jwks = keys
	p.jwksFetched = time.Now()
	p.mu.Unlock()
	return nil
}

func parseJWKPublicKey(k jwkKey) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		n := new(big.Int).SetBytes(nb)
		e := int(new(big.Int).SetBytes(eb).Int64())
		if e <= 0 {
			return nil, errors.New("invalid rsa exponent")
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported ec curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("ec jwk point not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	default:
		return nil, fmt.Errorf("unsupported jwk kty %q", k.Kty)
	}
}

func verifyJWSSignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("expected RSA public key")
		}
		var h crypto.Hash
		var hasher hash.Hash
		switch alg {
		case "RS256":
			h, hasher = crypto.SHA256, sha256.New()
		case "RS384":
			h, hasher = crypto.SHA384, sha512.New384()
		case "RS512":
			h, hasher = crypto.SHA512, sha512.New()
		}
		hasher.Write(signingInput)
		return rsa.VerifyPKCS1v15(rsaPub, h, hasher.Sum(nil), sig)

	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("expected ECDSA public key")
		}
		var coordLen int
		var hasher hash.Hash
		switch alg {
		case "ES256":
			coordLen, hasher = 32, sha256.New()
		case "ES384":
			coordLen, hasher = 48, sha512.New384()
		case "ES512":
			coordLen, hasher = 66, sha512.New()
		}
		if len(sig) != 2*coordLen {
			return errors.New("invalid ECDSA signature length")
		}
		hasher.Write(signingInput)
		r := new(big.Int).SetBytes(sig[:coordLen])
		s := new(big.Int).SetBytes(sig[coordLen:])
		if !ecdsa.Verify(ecPub, hasher.Sum(nil), r, s) {
			return errors.New("ecdsa signature verification failed")
		}
		return nil

	default:
		return fmt.Errorf("unsupported jws algorithm %q", alg)
	}
}

func audienceMatches(aud any, expected string) bool {
	switch v := aud.(type) {
	case string:
		return v == expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}

func parseFlexibleBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(strings.TrimSpace(t), "true")
	}
	return false
}
