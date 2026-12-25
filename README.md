# pwa-ssh-proxy

A full-featured mobile-first SSH terminal & SFTP client designed to run as an **iOS Progressive Web App (PWA)**, backed by a single self-contained Go daemon built on `golang.org/x/crypto/ssh` and ready to be exposed via a **Cloudflare Tunnel** on your own hostname.

## Architecture & Security Model

- **Zero-Knowledge Client-Side SSH Signing**: Private keys are stored encrypted at rest in IndexedDB on your iOS device and **never leave the browser**. The Go proxy implements a custom `ssh.AlgorithmSigner` that forwards only the SSH authentication signing challenge over WebSocket to the PWA, which signs locally using Ed25519, ECDSA (P-256/P-384/P-521), or RSA (`rsa-sha2-256` / `rsa-sha2-512`).
- **iOS Keychain / Face ID Integration**:
  - **Passkey (WebAuthn PRF, iOS 18+)**: Enroll a platform Passkey stored in iOS Keychain / iCloud Keychain to unwrap the AES-GCM-256 Master Vault Key with Face ID / Touch ID.
  - **Keychain-Autofilled Passphrase**: PBKDF2-SHA256 (600,000 iterations) fallback with standard HTML credential fields so iOS Passwords / Keychain seamlessly saves and autofills your vault passphrase.
- **Full Private Key Support**: Load keys directly from the iOS Files app / iCloud Drive, paste PEM text, or generate fresh Ed25519 / ECDSA P-256 keys in-app. Supports OpenSSH (`BEGIN OPENSSH PRIVATE KEY`, both unencrypted and bcrypt/AES-CTR/CBC/GCM passphrase-encrypted), PKCS#8, PKCS#1 RSA, and SEC1 EC keys.
- **Proxy Authentication & Reloadable Server-Side ACL**:
  - Built-in access token / bcrypt passphrase login (`POST /api/auth/login` or `Authorization: Bearer`)
  - **Google OIDC** (Authorization Code + PKCE + JWKS verification)
  - **Sign in with Apple OIDC** (dynamic ES256 client-secret JWT from `.p8` key + `form_post` callback + JWKS verification)
  - Plain-text identity **ACL file** (`acl.txt`) automatically reloaded when edited (no daemon restart required)
- **Full SSH & SFTP Feature Set**:
  - Arbitrary target hostnames + saved host profiles + multi-tab terminals (`xterm.js`)
  - **Jump Host (`ProxyJump` / bastion)** chains tunneled through `golang.org/x/crypto/ssh`
  - **TOFU (`known_hosts`)** host key verification with SHA-256 fingerprint, Drunken Bishop randomart, and key-change warnings (applied to every jump hop and target host)
  - **SFTP File Browser** over the active SSH connection (directory listing, chunked upload/download with progress bar, mkdir, rename, delete, text preview)
  - **iOS Terminal Ergonomics**: Visual Viewport API keyboard resize, safe-area insets, and tactile extra-keys accessory bar (sticky `Ctrl`/`Alt`, `Esc`, `Tab`, arrows, `^C`/`^D`/`^Z`/`^L`, symbols, Paste, font zoom)

## Quick Start

### 1. Build the Single Binary

```bash
make build
```

This compiles the Vite + TypeScript PWA into `internal/webui/dist/` and embeds it directly into `bin/pwa-ssh-proxy`.

### 2. Configure & Run

```bash
# Optional: hash a passphrase for config.yaml
./bin/pwa-ssh-proxy -hash-passphrase 'your-strong-passphrase'

# Quick local test with a built-in token
./bin/pwa-ssh-proxy -listen 127.0.0.1:8080 -token 'dev-secret' -dev

# Production daemon with YAML config + ACL file
./bin/pwa-ssh-proxy -config /etc/pwa-ssh-proxy/config.yaml
```

### 3. Expose via Cloudflare Tunnel & Install on iOS

1. Copy [`deploy/config.yaml.example`](deploy/config.yaml.example) to `/etc/pwa-ssh-proxy/config.yaml` and set `server.hostname: "ssh.example.com"`.
2. Copy [`deploy/acl.txt.example`](deploy/acl.txt.example) to `/etc/pwa-ssh-proxy/acl.txt` and add your allowed identities (e.g. `google:you@gmail.com`, `apple:you@icloud.com`, `token`).
3. Configure `cloudflared` using [`deploy/cloudflared/config.yml.example`](deploy/cloudflared/config.yml.example) to route `ssh.example.com` to `http://127.0.0.1:8080`.
4. Install the daemon using [`deploy/systemd/pwa-ssh-proxy.service`](deploy/systemd/pwa-ssh-proxy.service) (Linux) or [`deploy/launchd/com.pwa-ssh-proxy.plist`](deploy/launchd/com.pwa-ssh-proxy.plist) (macOS).
5. On iOS Safari, open `https://ssh.example.com`, tap **Share → Add to Home Screen**, launch the PWA, and set up your Key Vault with Face ID / iOS Keychain Passkey.

## Running Tests

```bash
make test
```

Runs both the Go test suite (`go test -v -race ./...`, including live in-process SSH, ProxyJump, client-side remote signer, SFTP, OIDC, and ACL integration tests) and the frontend Vitest suite (`cd web && npm test`).
