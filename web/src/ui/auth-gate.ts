import { escapeHTML } from "./modals";

export interface AuthStatus {
  authenticated: boolean;
  auth_required: boolean;
  token_enabled: boolean;
  oidc: string[];
  acl_enabled: boolean;
  hostname?: string;
  identity?: {
    provider: string;
    subject: string;
    email?: string;
    display_name?: string;
  };
}

export async function fetchAuthStatus(): Promise<AuthStatus> {
  const res = await fetch("/api/auth/status", { credentials: "same-origin" });
  if (!res.ok) {
    throw new Error(`Auth status HTTP ${res.status}`);
  }
  return res.json();
}

export function renderAuthGate(
  root: HTMLElement,
  status: AuthStatus,
  onAuthenticated: () => void,
): void {
  const params = new URLSearchParams(window.location.search);
  const authError = params.get("auth_error");
  if (authError) {
    window.history.replaceState({}, "", window.location.pathname);
  }

  const hasGoogle = status.oidc?.includes("google");
  const hasApple = status.oidc?.includes("apple");
  const hasOIDC = hasGoogle || hasApple;

  root.innerHTML = `
    <main class="auth-screen">
      <section class="auth-card">
        <div class="auth-brand">
          <img src="/icons/icon.svg" alt="PWA SSH Proxy" />
          <div>
            <h1>SSH Proxy</h1>
            <p>${escapeHTML(status.hostname || window.location.host)}</p>
          </div>
        </div>

        ${
          authError
            ? `<div class="alert alert-danger" id="auth-gate-error">${escapeHTML(authError)}</div>`
            : `<div class="alert alert-danger" id="auth-gate-error" style="display:none;"></div>`
        }

        ${
          hasOIDC
            ? `<div class="oidc-stack">
                 ${
                   hasApple
                     ? `<a href="/api/auth/oidc/apple/start" class="btn btn-apple" id="btn-oidc-apple" style="text-decoration:none;">
                          <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                            <path d="M17.05 20.28c-.98.95-2.05.88-3.08.4-1.09-.5-2.08-.48-3.24 0-1.44.62-2.2.44-3.06-.4C2.79 15.25 3.51 7.59 9.05 7.31c1.35.07 2.29.74 3.08.8 1.18-.24 2.31-.93 3.57-.84 1.51.12 2.65.72 3.4 1.8-3.12 1.87-2.38 5.98.48 7.13-.57 1.5-1.31 2.99-2.54 4.09zM12.03 7.25c-.15-2.23 1.66-4.07 3.74-4.25.29 2.58-2.34 4.5-3.74 4.25z"/>
                          </svg>
                          Sign in with Apple
                        </a>`
                     : ""
                 }
                 ${
                   hasGoogle
                     ? `<a href="/api/auth/oidc/google/start" class="btn btn-google" id="btn-oidc-google" style="text-decoration:none;">
                          <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
                            <path fill="#EA4335" d="M12 5.04c1.9 0 3.53.66 4.84 1.9l3.6-3.6C18.26 1.32 15.4 0 12 0 7.31 0 3.26 2.69 1.28 6.6l4.2 3.26C6.48 6.96 9.01 5.04 12 5.04z"/>
                            <path fill="#4285F4" d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58l3.71 2.88c2.16-2 3.71-4.95 3.71-8.7z"/>
                            <path fill="#FBBC05" d="M5.48 14.14a7.17 7.17 0 0 1 0-4.28L1.28 6.6a12 12 0 0 0 0 10.8l4.2-3.26z"/>
                            <path fill="#34A853" d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.71-2.88c-1.08.72-2.45 1.16-4.22 1.16-2.99 0-5.52-1.92-6.52-4.63l-4.2 3.26C3.26 21.31 7.31 24 12 24z"/>
                          </svg>
                          Sign in with Google
                        </a>`
                     : ""
                 }
               </div>`
            : ""
        }

        ${hasOIDC && status.token_enabled ? `<div class="auth-divider">or proxy passphrase</div>` : ""}

        ${
          status.token_enabled
            ? `<form id="token-login-form" autocomplete="on" style="display:flex;flex-direction:column;gap:12px;">
                 <input type="text" name="username" value="ssh-proxy" autocomplete="username" style="position:absolute;opacity:0;pointer-events:none;height:0;width:0;" tabindex="-1" />
                 <div class="field">
                   <label class="field-label" for="proxy-token-input">Proxy Access Token / Passphrase</label>
                   <input
                     id="proxy-token-input"
                     name="password"
                     type="password"
                     class="input"
                     autocomplete="current-password"
                     placeholder="Enter proxy passphrase or token"
                     required
                   />
                 </div>
                 <button type="submit" class="btn btn-primary" id="btn-token-login" style="min-height:42px;">
                   Sign In
                 </button>
               </form>`
            : ""
        }

        ${
          status.acl_enabled
            ? `<p style="margin:0;font-size:12px;color:var(--text-muted);text-align:center;">
                 Access is restricted by the server-side identity ACL.
               </p>`
            : ""
        }
      </section>
    </main>
  `;

  const form = root.querySelector("#token-login-form") as HTMLFormElement | null;
  const errEl = root.querySelector("#auth-gate-error") as HTMLDivElement;

  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    errEl.style.display = "none";
    const input = root.querySelector("#proxy-token-input") as HTMLInputElement;
    const btn = root.querySelector("#btn-token-login") as HTMLButtonElement;
    btn.disabled = true;
    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ token: input.value }),
      });
      const body = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        errEl.textContent = body.error || "Sign in failed";
        errEl.style.display = "block";
        btn.disabled = false;
        return;
      }
      onAuthenticated();
    } catch {
      errEl.textContent = "Network error communicating with proxy";
      errEl.style.display = "block";
      btn.disabled = false;
    }
  });
}
