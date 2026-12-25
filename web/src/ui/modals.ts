import { base64ToBytes, renderRandomart } from "../crypto/ssh-wire";
import { KeyVault, vault } from "../crypto/vault";
import type { AuthPromptEvent, HostKeyCheckEvent } from "../ssh/ws-client";

let toastStack: HTMLDivElement | null = null;

export function showToast(message: string, kind: "info" | "success" | "error" = "info"): void {
  if (!toastStack) {
    toastStack = document.createElement("div");
    toastStack.className = "toast-stack";
    document.body.appendChild(toastStack);
  }
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = message;
  toastStack.appendChild(el);
  window.setTimeout(() => {
    el.remove();
  }, 3400);
}

export function openModal(
  render: (close: () => void, card: HTMLDivElement) => void,
  options?: { dismissible?: boolean; onDismiss?: () => void },
): () => void {
  const backdrop = document.createElement("div");
  backdrop.className = "modal-backdrop";
  const card = document.createElement("div");
  card.className = "modal-card";
  backdrop.appendChild(card);
  document.body.appendChild(backdrop);

  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    backdrop.remove();
  };

  if (options?.dismissible !== false) {
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) {
        close();
        options?.onDismiss?.();
      }
    });
  }

  render(close, card);
  return close;
}

/**
 * Displays the TOFU Host Key Verification dialog (or red MISMATCH warning if key changed).
 */
export async function showHostKeyModal(
  ev: HostKeyCheckEvent,
  existingFingerprint?: string,
): Promise<"trust-save" | "trust-once" | "reject"> {
  const isMismatch = !!existingFingerprint && existingFingerprint !== ev.fingerprintSha256;
  const art = await renderRandomart(base64ToBytes(ev.publicKeyB64), ev.keyType.replace("ssh-", "").toUpperCase());

  return new Promise((resolve) => {
    openModal(
      (close, card) => {
        const title = isMismatch
          ? "WARNING: Remote Host Key Changed!"
          : ev.isJump
            ? "Verify Jump Host Identity"
            : "Verify Host Identity";

        card.innerHTML = `
          <div class="modal-header">
            <h2>${escapeHTML(title)}</h2>
            ${ev.isJump ? '<span class="badge badge-warn">Jump Host</span>' : '<span class="badge">TOFU</span>'}
          </div>
          ${
            isMismatch
              ? `<div class="alert alert-danger">
                   <strong>Possible MITM or rebuilt server.</strong> The host key for
                   <span class="mono">${escapeHTML(ev.host)}:${ev.port}</span> does not match your saved known_hosts entry.
                 </div>`
              : `<div class="alert">
                   The authenticity of host <span class="mono">${escapeHTML(ev.host)}:${ev.port}</span> can't be established yet.
                 </div>`
          }
          <div class="field">
            <span class="field-label">Algorithm</span>
            <div class="mono">${escapeHTML(ev.keyType)}</div>
          </div>
          <div class="field">
            <span class="field-label">Received SHA-256 Fingerprint</span>
            <div class="key-fingerprint">${escapeHTML(ev.fingerprintSha256)}</div>
          </div>
          ${
            isMismatch
              ? `<div class="field">
                   <span class="field-label">Previously Trusted Fingerprint</span>
                   <div class="key-fingerprint" style="color: #fca5a5">${escapeHTML(existingFingerprint!)}</div>
                 </div>`
              : ""
          }
          <pre class="randomart">${escapeHTML(art)}</pre>
          <div class="modal-footer">
            <button type="button" class="btn" id="hk-reject">Reject</button>
            <button type="button" class="btn" id="hk-once">Trust Once</button>
            <button type="button" class="btn ${isMismatch ? "btn-danger" : "btn-primary"}" id="hk-save">
              ${isMismatch ? "Replace & Trust" : "Trust & Save"}
            </button>
          </div>
        `;

        card.querySelector("#hk-reject")!.addEventListener("click", () => {
          close();
          resolve("reject");
        });
        card.querySelector("#hk-once")!.addEventListener("click", () => {
          close();
          resolve("trust-once");
        });
        card.querySelector("#hk-save")!.addEventListener("click", () => {
          close();
          resolve("trust-save");
        });
      },
      {
        dismissible: false,
      },
    );
  });
}

/**
 * Prompts the user for SSH password or keyboard-interactive (e.g. PAM/2FA) responses.
 */
export function showAuthPromptModal(
  ev: AuthPromptEvent,
): Promise<{ answers: string[]; cancelled?: boolean }> {
  return new Promise((resolve) => {
    openModal(
      (close, card) => {
        const heading = ev.isJump
          ? `Jump Host Auth: ${ev.username}@${ev.host}`
          : `SSH Auth: ${ev.username}@${ev.host}`;

        const fieldsHTML = ev.prompts
          .map(
            (p, idx) => `
            <div class="field">
              <label class="field-label" for="auth-prompt-${idx}">${escapeHTML(p.question || "Password")}</label>
              <input
                id="auth-prompt-${idx}"
                class="input"
                type="${p.echo ? "text" : "password"}"
                autocomplete="off"
                autocapitalize="off"
                autocorrect="off"
                spellcheck="false"
                required
              />
            </div>`,
          )
          .join("");

        card.innerHTML = `
          <div class="modal-header">
            <h2>${escapeHTML(heading)}</h2>
          </div>
          ${ev.instruction ? `<div class="alert">${escapeHTML(ev.instruction)}</div>` : ""}
          <form id="ssh-auth-prompt-form" style="display:flex;flex-direction:column;gap:12px;">
            ${fieldsHTML}
            <div class="modal-footer">
              <button type="button" class="btn" id="ap-cancel">Cancel</button>
              <button type="submit" class="btn btn-primary">Authenticate</button>
            </div>
          </form>
        `;

        const form = card.querySelector("#ssh-auth-prompt-form") as HTMLFormElement;
        const firstInput = card.querySelector("input") as HTMLInputElement | null;
        requestAnimationFrame(() => firstInput?.focus());

        card.querySelector("#ap-cancel")!.addEventListener("click", () => {
          close();
          resolve({ answers: [], cancelled: true });
        });

        form.addEventListener("submit", (e) => {
          e.preventDefault();
          const answers = ev.prompts.map((_, idx) => {
            const inp = card.querySelector(`#auth-prompt-${idx}`) as HTMLInputElement;
            return inp.value;
          });
          close();
          resolve({ answers });
        });
      },
      {
        dismissible: false,
      },
    );
  });
}

/**
 * Prompts the user to create or unlock their encrypted local SSH Key Vault
 * via iOS Keychain Passkey (Face ID / WebAuthn PRF) or Keychain-autofilled Passphrase.
 */
export async function showVaultUnlockModal(reason?: string): Promise<boolean> {
  const status = await vault.getStatus();
  if (status.unlocked) return true;

  return new Promise((resolve) => {
    openModal(
      (close, card) => {
        const isInit = status.initialized;
        const canPasskey = status.passkeySupported;

        card.innerHTML = `
          <div class="modal-header">
            <h2>${isInit ? "Unlock SSH Key Vault" : "Create Local SSH Key Vault"}</h2>
            <span class="badge badge-accent">On-Device Only</span>
          </div>
          <p style="margin:0;color:var(--text-secondary);font-size:13px;">
            ${escapeHTML(
              reason ||
                (isInit
                  ? "Private keys remain encrypted in IndexedDB and are never sent to the proxy server."
                  : "Protect imported SSH keys with an iOS Keychain Passkey (Face ID) and/or a Vault Passphrase stored in iOS Passwords."),
            )}
          </p>
          <div id="vault-error" class="alert alert-danger" style="display:none;"></div>

          ${
            isInit && status.hasPasskey
              ? `<button type="button" class="btn btn-primary" id="vault-passkey-btn" style="min-height:44px;">
                   Unlock with Face ID / iOS Passkey
                 </button>`
              : ""
          }

          ${
            !isInit && canPasskey
              ? `<button type="button" class="btn btn-primary" id="vault-init-passkey-btn" style="min-height:44px;">
                   Setup with Face ID / iOS Keychain Passkey
                 </button>
                 <div class="auth-divider">or use a vault passphrase</div>`
              : ""
          }

          ${
            !isInit || status.hasPassphrase
              ? `<form id="vault-pass-form" autocomplete="on" style="display:flex;flex-direction:column;gap:12px;">
                   <input type="text" name="username" value="ssh-key-vault" autocomplete="username" style="position:absolute;opacity:0;pointer-events:none;height:0;width:0;" tabindex="-1" />
                   <div class="field">
                     <label class="field-label" for="vault-pass-input">
                       ${isInit ? "Vault Passphrase (iOS Keychain Autofill)" : "Create Vault Passphrase (min 6 chars)"}
                     </label>
                     <input
                       id="vault-pass-input"
                       name="password"
                       type="password"
                       class="input"
                       autocomplete="${isInit ? "current-password" : "new-password"}"
                       placeholder="Enter vault passphrase"
                       minlength="6"
                       required
                     />
                   </div>
                   ${
                     !isInit
                       ? `<div class="field">
                            <label class="field-label" for="vault-pass-confirm">Confirm Passphrase</label>
                            <input id="vault-pass-confirm" type="password" class="input" autocomplete="new-password" placeholder="Repeat passphrase" minlength="6" required />
                          </div>`
                       : ""
                   }
                   <div class="modal-footer">
                     <button type="button" class="btn" id="vault-cancel">Cancel</button>
                     <button type="submit" class="btn ${isInit && status.hasPasskey ? "" : "btn-primary"}" id="vault-submit">
                       ${isInit ? "Unlock Vault" : "Create Vault"}
                     </button>
                   </div>
                 </form>`
              : `<div class="modal-footer">
                   <button type="button" class="btn" id="vault-cancel">Cancel</button>
                 </div>`
          }
        `;

        const errEl = card.querySelector("#vault-error") as HTMLDivElement;
        const showErr = (msg: string) => {
          errEl.textContent = msg;
          errEl.style.display = "block";
        };

        card.querySelector("#vault-cancel")?.addEventListener("click", () => {
          close();
          resolve(false);
        });

        card.querySelector("#vault-passkey-btn")?.addEventListener("click", async () => {
          errEl.style.display = "none";
          try {
            await vault.unlockWithPasskey();
            showToast("Vault unlocked via Passkey", "success");
            close();
            resolve(true);
          } catch (err) {
            showErr(err instanceof Error ? err.message : "Passkey unlock failed");
          }
        });

        card.querySelector("#vault-init-passkey-btn")?.addEventListener("click", async () => {
          errEl.style.display = "none";
          try {
            await vault.initWithPasskey();
            showToast("Vault initialized with iOS Passkey", "success");
            close();
            resolve(true);
          } catch (err) {
            showErr(err instanceof Error ? err.message : "Passkey setup failed");
          }
        });

        const form = card.querySelector("#vault-pass-form") as HTMLFormElement | null;
        form?.addEventListener("submit", async (e) => {
          e.preventDefault();
          errEl.style.display = "none";
          const pass = (card.querySelector("#vault-pass-input") as HTMLInputElement).value;
          const submitBtn = card.querySelector("#vault-submit") as HTMLButtonElement;
          submitBtn.disabled = true;
          try {
            if (isInit) {
              await vault.unlockWithPassphrase(pass);
              showToast("Key Vault unlocked", "success");
            } else {
              const confirm = (card.querySelector("#vault-pass-confirm") as HTMLInputElement).value;
              if (pass !== confirm) {
                showErr("Passphrases do not match");
                submitBtn.disabled = false;
                return;
              }
              await vault.initWithPassphrase(pass);
              showToast("Key Vault created", "success");
            }
            close();
            resolve(true);
          } catch (err) {
            showErr(err instanceof Error ? err.message : "Failed to unlock vault");
            submitBtn.disabled = false;
          }
        });
      },
      {
        dismissible: true,
        onDismiss: () => resolve(false),
      },
    );
  });
}

export function showKeyPassphraseModal(fileName: string): Promise<string | null> {
  return new Promise((resolve) => {
    openModal(
      (close, card) => {
        card.innerHTML = `
          <div class="modal-header">
            <h2>Encrypted SSH Key</h2>
          </div>
          <p style="margin:0;color:var(--text-secondary);font-size:13px;">
            Enter the passphrase to decrypt <span class="mono">${escapeHTML(fileName)}</span> locally on your device.
          </p>
          <form id="key-pass-form" style="display:flex;flex-direction:column;gap:12px;">
            <div class="field">
              <label class="field-label" for="kp-input">Private Key Passphrase</label>
              <input id="kp-input" type="password" class="input" autocomplete="off" required />
            </div>
            <div class="modal-footer">
              <button type="button" class="btn" id="kp-cancel">Cancel</button>
              <button type="submit" class="btn btn-primary">Decrypt & Import</button>
            </div>
          </form>
        `;
        requestAnimationFrame(() => (card.querySelector("#kp-input") as HTMLInputElement)?.focus());
        card.querySelector("#kp-cancel")!.addEventListener("click", () => {
          close();
          resolve(null);
        });
        card.querySelector("#key-pass-form")!.addEventListener("submit", (e) => {
          e.preventDefault();
          const v = (card.querySelector("#kp-input") as HTMLInputElement).value;
          close();
          resolve(v);
        });
      },
      { dismissible: true, onDismiss: () => resolve(null) },
    );
  });
}

export function escapeHTML(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export { KeyVault };
