package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds all configuration for the pwa-ssh-proxy daemon.
type Config struct {
	Server ServerConfig `yaml:"server"`
	Auth   AuthConfig   `yaml:"auth"`
	SSH    SSHConfig    `yaml:"ssh"`
}

// ServerConfig controls HTTP listener, public hostname (e.g. Cloudflare Tunnel), and origin checks.
type ServerConfig struct {
	Listen         string   `yaml:"listen"`
	Hostname       string   `yaml:"hostname"`
	PublicURL      string   `yaml:"public_url"`
	TrustProxy     bool     `yaml:"trust_proxy"`
	AllowedOrigins []string `yaml:"allowed_origins"`
	DevMode        bool     `yaml:"dev_mode"`
}

// AuthConfig controls built-in token/passphrase auth, Google/Apple OIDC, and server-side ACLs.
type AuthConfig struct {
	SessionSecret        string           `yaml:"session_secret"`
	SessionTTL           Duration         `yaml:"session_ttl"`
	Token                string           `yaml:"token"`
	TokenBcrypt          string           `yaml:"token_bcrypt"`
	ACLFile              string           `yaml:"acl_file"`
	AllowUnauthenticated bool             `yaml:"allow_unauthenticated"`
	Google               OIDCGoogleConfig `yaml:"google"`
	Apple                OIDCAppleConfig  `yaml:"apple"`
}

// OIDCGoogleConfig configures Google OpenID Connect authentication.
type OIDCGoogleConfig struct {
	Enabled      bool   `yaml:"enabled"`
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	IssuerURL    string `yaml:"issuer_url"`
}

// OIDCAppleConfig configures Sign in with Apple (OIDC + ES256 client secret JWT).
type OIDCAppleConfig struct {
	Enabled        bool   `yaml:"enabled"`
	ClientID       string `yaml:"client_id"`
	TeamID         string `yaml:"team_id"`
	KeyID          string `yaml:"key_id"`
	PrivateKeyFile string `yaml:"private_key_file"`
	PrivateKeyPEM  string `yaml:"private_key_pem"`
	ClientSecret   string `yaml:"client_secret"`
	IssuerURL      string `yaml:"issuer_url"`
}

// SSHConfig controls SSH dialer timeouts, keepalives, and optional network restrictions.
type SSHConfig struct {
	DialTimeout        Duration `yaml:"dial_timeout"`
	HandshakeTimeout   Duration `yaml:"handshake_timeout"`
	KeepaliveInterval  Duration `yaml:"keepalive_interval"`
	MaxSessionsPerUser int      `yaml:"max_sessions_per_user"`
	MaxJumpHops        int      `yaml:"max_jump_hops"`
	BlockedCIDRs       []string `yaml:"blocked_cidrs"`
	AllowedHosts       []string `yaml:"allowed_hosts"`
}

// Duration wraps time.Duration for clean YAML unmarshaling (e.g. "24h", "30s").
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// Default returns a safe default configuration ready for local/Cloudflare Tunnel use.
func Default() *Config {
	return &Config{
		Server: ServerConfig{
			Listen:     "127.0.0.1:8080",
			TrustProxy: true,
		},
		Auth: AuthConfig{
			SessionTTL: Duration(24 * time.Hour),
			Google: OIDCGoogleConfig{
				IssuerURL: "https://accounts.google.com",
			},
			Apple: OIDCAppleConfig{
				IssuerURL: "https://appleid.apple.com",
			},
		},
		SSH: SSHConfig{
			DialTimeout:        Duration(15 * time.Second),
			HandshakeTimeout:   Duration(20 * time.Second),
			KeepaliveInterval:  Duration(30 * time.Second),
			MaxSessionsPerUser: 16,
			MaxJumpHops:        5,
		},
	}
}

// Load reads an optional YAML config file and overlays environment variables.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("parse config %q: %w", path, err)
		}
	}
	cfg.ApplyEnv()
	return cfg, nil
}

// ApplyEnv overlays standard PWA_SSH_* environment variables onto cfg.
func (c *Config) ApplyEnv() {
	if v := os.Getenv("PWA_SSH_LISTEN"); v != "" {
		c.Server.Listen = v
	}
	if v := os.Getenv("PWA_SSH_HOSTNAME"); v != "" {
		c.Server.Hostname = v
	}
	if v := os.Getenv("PWA_SSH_PUBLIC_URL"); v != "" {
		c.Server.PublicURL = v
	}
	if v := os.Getenv("PWA_SSH_DEV_MODE"); v == "1" || strings.EqualFold(v, "true") {
		c.Server.DevMode = true
	}
	if v := os.Getenv("PWA_SSH_SESSION_SECRET"); v != "" {
		c.Auth.SessionSecret = v
	}
	if v := os.Getenv("PWA_SSH_AUTH_TOKEN"); v != "" {
		c.Auth.Token = v
	}
	if v := os.Getenv("PWA_SSH_AUTH_TOKEN_BCRYPT"); v != "" {
		c.Auth.TokenBcrypt = v
	}
	if v := os.Getenv("PWA_SSH_ACL_FILE"); v != "" {
		c.Auth.ACLFile = v
	}
	if v := os.Getenv("PWA_SSH_ALLOW_UNAUTHENTICATED"); v == "1" || strings.EqualFold(v, "true") {
		c.Auth.AllowUnauthenticated = true
	}
	if v := os.Getenv("PWA_SSH_GOOGLE_CLIENT_ID"); v != "" {
		c.Auth.Google.ClientID = v
		c.Auth.Google.Enabled = true
	}
	if v := os.Getenv("PWA_SSH_GOOGLE_CLIENT_SECRET"); v != "" {
		c.Auth.Google.ClientSecret = v
	}
	if v := os.Getenv("PWA_SSH_APPLE_CLIENT_ID"); v != "" {
		c.Auth.Apple.ClientID = v
		c.Auth.Apple.Enabled = true
	}
	if v := os.Getenv("PWA_SSH_APPLE_TEAM_ID"); v != "" {
		c.Auth.Apple.TeamID = v
	}
	if v := os.Getenv("PWA_SSH_APPLE_KEY_ID"); v != "" {
		c.Auth.Apple.KeyID = v
	}
	if v := os.Getenv("PWA_SSH_APPLE_PRIVATE_KEY_FILE"); v != "" {
		c.Auth.Apple.PrivateKeyFile = v
	}
	if v := os.Getenv("PWA_SSH_APPLE_PRIVATE_KEY_PEM"); v != "" {
		c.Auth.Apple.PrivateKeyPEM = v
	}
	if v := os.Getenv("PWA_SSH_APPLE_CLIENT_SECRET"); v != "" {
		c.Auth.Apple.ClientSecret = v
	}
}

// Finalize fills derived fields, generates an ephemeral session secret if absent, and validates settings.
func (c *Config) Finalize() (ephemeralSecret bool, err error) {
	if c.Server.Listen == "" {
		c.Server.Listen = "127.0.0.1:8080"
	}
	if c.Auth.SessionTTL.Std() <= 0 {
		c.Auth.SessionTTL = Duration(24 * time.Hour)
	}
	if c.SSH.DialTimeout.Std() <= 0 {
		c.SSH.DialTimeout = Duration(15 * time.Second)
	}
	if c.SSH.HandshakeTimeout.Std() <= 0 {
		c.SSH.HandshakeTimeout = Duration(20 * time.Second)
	}
	if c.SSH.KeepaliveInterval.Std() <= 0 {
		c.SSH.KeepaliveInterval = Duration(30 * time.Second)
	}
	if c.SSH.MaxSessionsPerUser <= 0 {
		c.SSH.MaxSessionsPerUser = 16
	}
	if c.SSH.MaxJumpHops <= 0 {
		c.SSH.MaxJumpHops = 5
	}
	if c.Auth.Google.IssuerURL == "" {
		c.Auth.Google.IssuerURL = "https://accounts.google.com"
	}
	if c.Auth.Apple.IssuerURL == "" {
		c.Auth.Apple.IssuerURL = "https://appleid.apple.com"
	}

	c.Server.Hostname = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(c.Server.Hostname, "https://"), "http://"))
	c.Server.Hostname = strings.TrimRight(c.Server.Hostname, "/")
	c.Server.PublicURL = strings.TrimRight(strings.TrimSpace(c.Server.PublicURL), "/")

	if c.Server.PublicURL == "" && c.Server.Hostname != "" {
		scheme := "https"
		if c.Server.DevMode && (strings.HasPrefix(c.Server.Hostname, "localhost") || strings.HasPrefix(c.Server.Hostname, "127.0.0.1")) {
			scheme = "http"
		}
		c.Server.PublicURL = scheme + "://" + c.Server.Hostname
	}
	if c.Server.PublicURL != "" {
		u, parseErr := url.Parse(c.Server.PublicURL)
		if parseErr != nil || u.Scheme == "" || u.Host == "" {
			return false, fmt.Errorf("invalid public_url %q", c.Server.PublicURL)
		}
		if c.Server.Hostname == "" {
			c.Server.Hostname = u.Host
		}
	}

	if c.Auth.SessionSecret == "" {
		buf := make([]byte, 32)
		if _, rerr := rand.Read(buf); rerr != nil {
			return false, fmt.Errorf("generate session secret: %w", rerr)
		}
		c.Auth.SessionSecret = hex.EncodeToString(buf)
		ephemeralSecret = true
	}

	if c.Auth.Google.Enabled {
		if c.Auth.Google.ClientID == "" || c.Auth.Google.ClientSecret == "" {
			return ephemeralSecret, errors.New("google OIDC enabled but client_id or client_secret is missing")
		}
	}
	if c.Auth.Apple.Enabled {
		if c.Auth.Apple.ClientID == "" {
			return ephemeralSecret, errors.New("apple OIDC enabled but client_id is missing")
		}
		hasKey := c.Auth.Apple.PrivateKeyFile != "" || c.Auth.Apple.PrivateKeyPEM != ""
		if c.Auth.Apple.ClientSecret == "" && (!hasKey || c.Auth.Apple.TeamID == "" || c.Auth.Apple.KeyID == "") {
			return ephemeralSecret, errors.New("apple OIDC enabled but requires either client_secret or (team_id + key_id + private_key_file/pem)")
		}
	}

	if !c.HasAnyAuth() && !c.Auth.AllowUnauthenticated {
		return ephemeralSecret, errors.New("no authentication method configured (set auth.token, auth.token_bcrypt, google/apple OIDC, or explicitly enable auth.allow_unauthenticated)")
	}
	return ephemeralSecret, nil
}

// HasTokenAuth returns true if built-in token/passphrase login is configured.
func (c *Config) HasTokenAuth() bool {
	return c.Auth.Token != "" || c.Auth.TokenBcrypt != ""
}

// HasAnyAuth returns true if at least one authentication mechanism is enabled.
func (c *Config) HasAnyAuth() bool {
	return c.HasTokenAuth() || c.Auth.Google.Enabled || c.Auth.Apple.Enabled
}

// EffectivePublicURL returns the configured public URL or derives one from a request fallback.
func (c *Config) EffectivePublicURL(fallbackScheme, fallbackHost string) string {
	if c.Server.PublicURL != "" {
		return c.Server.PublicURL
	}
	if fallbackScheme == "" {
		fallbackScheme = "http"
	}
	return fallbackScheme + "://" + fallbackHost
}

// IsSecurePublic returns true when cookies should be marked Secure.
func (c *Config) IsSecurePublic() bool {
	if c.Server.DevMode {
		return strings.HasPrefix(c.Server.PublicURL, "https://")
	}
	if c.Server.PublicURL != "" {
		return strings.HasPrefix(c.Server.PublicURL, "https://")
	}
	return !strings.HasPrefix(c.Server.Listen, "127.0.0.1:") && !strings.HasPrefix(c.Server.Listen, "localhost:")
}
