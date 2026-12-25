package auth

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// Identity represents an authenticated user returned by OIDC or built-in token login.
type Identity struct {
	Provider      string `json:"provider"`                 // "google", "apple", "token", "anonymous"
	Subject       string `json:"subject"`                  // OIDC sub claim or "token"
	Email         string `json:"email,omitempty"`          // normalized lowercase email if available
	EmailVerified bool   `json:"email_verified,omitempty"` // true when provider verified email
	DisplayName   string `json:"display_name,omitempty"`
}

// aclRule represents one parsed line in the plain-text ACL file.
type aclRule struct {
	raw      string
	provider string // "", "google", "apple", "token"
	kind     string // "email", "sub", "domain", "token", "any"
	value    string // normalized lowercase value (except sub which is exact)
}

// ACL manages a server-side allowlist of identities loaded from a plain-text file.
// It automatically reloads when the file's modification time changes.
type ACL struct {
	path string

	mu      sync.RWMutex
	modTime time.Time
	loaded  bool
	rules   []aclRule
}

// NewACL creates an ACL backed by path. If path is empty, ACL allows any authenticated identity.
func NewACL(path string) (*ACL, error) {
	a := &ACL{path: strings.TrimSpace(path)}
	if a.path != "" {
		if err := a.Reload(); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// Enabled reports whether an ACL file is configured.
func (a *ACL) Enabled() bool {
	return a != nil && a.path != ""
}

// Reload forces re-reading and parsing the ACL file from disk.
func (a *ACL) Reload() error {
	if a.path == "" {
		return nil
	}
	info, err := os.Stat(a.path)
	if err != nil {
		return fmt.Errorf("stat acl file %q: %w", a.path, err)
	}
	f, err := os.Open(a.path)
	if err != nil {
		return fmt.Errorf("open acl file %q: %w", a.path, err)
	}
	defer f.Close()

	var rules []aclRule
	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		// Strip inline comments preceded by whitespace or whole-line comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		rule, parseErr := parseACLRule(line)
		if parseErr != nil {
			return fmt.Errorf("acl %s:%d: %w", a.path, lineNo, parseErr)
		}
		rules = append(rules, rule)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read acl file %q: %w", a.path, err)
	}

	a.mu.Lock()
	a.rules = rules
	a.modTime = info.ModTime()
	a.loaded = true
	a.mu.Unlock()
	return nil
}

func (a *ACL) reloadIfChanged() error {
	if a.path == "" {
		return nil
	}
	info, err := os.Stat(a.path)
	if err != nil {
		return err
	}
	a.mu.RLock()
	changed := !a.loaded || !info.ModTime().Equal(a.modTime)
	a.mu.RUnlock()
	if changed {
		return a.Reload()
	}
	return nil
}

// Allowed returns true if the given Identity is authorized by the ACL.
// When no ACL file is configured, all authenticated identities are allowed.
// When an ACL file is configured, matching is fail-closed (default deny).
func (a *ACL) Allowed(id Identity) (bool, error) {
	if !a.Enabled() {
		return true, nil
	}
	if err := a.reloadIfChanged(); err != nil {
		return false, fmt.Errorf("reload acl: %w", err)
	}

	provider := strings.ToLower(strings.TrimSpace(id.Provider))
	email := strings.ToLower(strings.TrimSpace(id.Email))
	sub := strings.TrimSpace(id.Subject)

	a.mu.RLock()
	rules := a.rules
	a.mu.RUnlock()

	for _, r := range rules {
		if r.provider != "" && r.provider != provider {
			continue
		}
		switch r.kind {
		case "any":
			return true, nil
		case "token":
			if provider == "token" {
				return true, nil
			}
		case "sub":
			if sub != "" && sub == r.value {
				return true, nil
			}
		case "email":
			if email != "" && id.EmailVerified && email == r.value {
				return true, nil
			}
		case "domain":
			if email != "" && id.EmailVerified {
				at := strings.LastIndex(email, "@")
				if at > 0 && email[at+1:] == r.value {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// RuleCount returns the number of active rules currently loaded.
func (a *ACL) RuleCount() int {
	if a == nil {
		return 0
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.rules)
}

// parseACLRule parses supported ACL entries:
//   - "token"                          -> allows built-in token/passphrase login
//   - "google:alice@example.com"       -> Google account with verified email
//   - "apple:alice@icloud.com"         -> Apple account with verified email
//   - "google:sub:10829..."            -> Google account by exact OIDC sub
//   - "apple:sub:001234.abcd..."       -> Apple account by exact OIDC sub
//   - "email:alice@example.com"        -> Any OIDC provider with verified email
//   - "alice@example.com"              -> Shorthand for email:alice@example.com
//   - "google:*@example.com"           -> Any verified Google user on example.com
//   - "*@example.com"                  -> Any verified OIDC user on example.com
//   - "google:*" / "apple:*"           -> Any user authenticated by that provider
func parseACLRule(line string) (aclRule, error) {
	raw := line
	lower := strings.ToLower(line)

	if lower == "token" || lower == "local:token" {
		return aclRule{raw: raw, provider: "token", kind: "token"}, nil
	}

	if strings.HasPrefix(lower, "email:") {
		val := strings.TrimSpace(lower[len("email:"):])
		return parseEmailOrDomainRule(raw, "", val)
	}

	for _, prov := range []string{"google", "apple"} {
		prefix := prov + ":"
		if strings.HasPrefix(lower, prefix) {
			rest := strings.TrimSpace(line[len(prefix):])
			restLower := strings.ToLower(rest)
			if rest == "" {
				return aclRule{}, fmt.Errorf("empty identity after %q", prefix)
			}
			if rest == "*" {
				return aclRule{raw: raw, provider: prov, kind: "any"}, nil
			}
			if strings.HasPrefix(restLower, "sub:") {
				sub := strings.TrimSpace(rest[len("sub:"):])
				if sub == "" {
					return aclRule{}, fmt.Errorf("empty subject in %q", raw)
				}
				return aclRule{raw: raw, provider: prov, kind: "sub", value: sub}, nil
			}
			return parseEmailOrDomainRule(raw, prov, restLower)
		}
	}

	// Bare email or *@domain
	if strings.Contains(lower, "@") {
		return parseEmailOrDomainRule(raw, "", lower)
	}

	return aclRule{}, fmt.Errorf("unrecognized ACL entry %q (expected email, *@domain, google:..., apple:..., or token)", raw)
}

func parseEmailOrDomainRule(raw, provider, val string) (aclRule, error) {
	if strings.HasPrefix(val, "*@") {
		domain := strings.TrimSpace(val[2:])
		if domain == "" || strings.Contains(domain, "@") || strings.Contains(domain, " ") {
			return aclRule{}, fmt.Errorf("invalid domain wildcard %q", raw)
		}
		return aclRule{raw: raw, provider: provider, kind: "domain", value: domain}, nil
	}
	at := strings.Index(val, "@")
	if at <= 0 || at == len(val)-1 || strings.Contains(val, " ") {
		return aclRule{}, fmt.Errorf("invalid email address %q", raw)
	}
	return aclRule{raw: raw, provider: provider, kind: "email", value: val}, nil
}
