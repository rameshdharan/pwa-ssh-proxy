import {
  InvalidPassphraseError,
  PassphraseRequiredError,
  generateSSHKey,
  parsePrivateKeyPEM,
} from "../crypto/key-parser";
import { vault } from "../crypto/vault";
import {
  escapeHTML,
  openModal,
  showKeyPassphraseModal,
  showToast,
  showVaultUnlockModal,
} from "./modals";

export async function renderKeysView(container: HTMLElement): Promise<void> {
  const [status, keys] = await Promise.all([vault.getStatus(), vault.listKeys()]);

  container.innerHTML = `
    <div class="view-scroll">
      <div class="view-container">
        <div class="page-header">
          <div>
            <h1>SSH Key Vault</h1>
            <p>Keys stay encrypted on your device. SSH signatures are computed locally—private keys never leave iOS.</p>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            ${
              status.unlocked
                ? `<button type="button" class="btn" id="btn-lock-vault">Lock Vault</button>`
                : `<button type="button" class="btn btn-primary" id="btn-unlock-vault">${status.initialized ? "Unlock Vault" : "Setup Key Vault"}</button>`
            }
          </div>
        </div>

        <section class="panel">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">
            <div style="display:flex;flex-direction:column;gap:4px;">
              <div style="display:flex;align-items:center;gap:8px;">
                <span class="status-dot ${status.unlocked ? "connected" : "connecting"}"></span>
                <strong>${
                  !status.initialized
                    ? "Vault Not Initialized"
                    : status.unlocked
                      ? "Vault Unlocked (Ready for Signing)"
                      : "Vault Locked"
                }</strong>
                ${status.hasPasskey ? `<span class="badge badge-accent">iOS Passkey / Face ID Enabled</span>` : ""}
                ${status.hasPassphrase ? `<span class="badge">Passphrase Backup</span>` : ""}
              </div>
              <span style="font-size:12.5px;color:var(--text-secondary);">
                ${
                  status.passkeySupported
                    ? "Enroll an iOS Keychain Passkey (Face ID / Touch ID via WebAuthn PRF) for one-tap biometric unlock."
                    : "WebAuthn PRF Passkeys require HTTPS (e.g. your Cloudflare Tunnel hostname). Use a Vault Passphrase stored in iOS Keychain Passwords."
                }
              </span>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              ${
                status.unlocked && status.passkeySupported && !status.hasPasskey
                  ? `<button type="button" class="btn btn-primary btn-sm" id="btn-enroll-passkey">Enable Face ID / iOS Passkey</button>`
                  : ""
              }
              ${
                status.unlocked && !status.hasPassphrase
                  ? `<button type="button" class="btn btn-sm" id="btn-add-backup-pass">Add Backup Passphrase</button>`
                  : ""
              }
            </div>
          </div>
        </section>

        <section class="panel">
          <h2 class="panel-title">Import or Generate SSH Keys</h2>
          <div style="display:flex;gap:10px;flex-wrap:wrap;">
            <label class="btn btn-primary" style="cursor:pointer;">
              Import Key File (iOS Files)
              <input type="file" id="key-file-input" style="display:none;" />
            </label>
            <button type="button" class="btn" id="btn-paste-key">Paste PEM Key</button>
            <button type="button" class="btn" id="btn-gen-ed25519">Generate Ed25519</button>
            <button type="button" class="btn" id="btn-gen-ecdsa">Generate ECDSA P-256</button>
          </div>
        </section>

        <section style="display:flex;flex-direction:column;gap:10px;">
          <h2 class="panel-title">Stored Private Keys (${keys.length})</h2>
          ${
            keys.length === 0
              ? `<div class="empty-state">
                   <div style="font-size:15px;font-weight:600;color:var(--text-primary);">No SSH Keys Stored</div>
                   <div style="font-size:13px;">Import an OpenSSH / PEM key from local files or generate a fresh Ed25519 keypair.</div>
                 </div>`
              : keys
                  .map(
                    (k) => `
                  <article class="key-row" data-key-id="${escapeHTML(k.id)}">
                    <div class="key-row-top">
                      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                        <strong>${escapeHTML(k.name)}</strong>
                        <span class="badge badge-accent mono">${escapeHTML(k.keyType)}</span>
                      </div>
                      <div style="display:flex;gap:6px;">
                        <button type="button" class="btn btn-sm" data-act="copy-pub">Copy Public Key</button>
                        <button type="button" class="btn btn-sm btn-danger" data-act="delete">Delete</button>
                      </div>
                    </div>
                    <div class="key-fingerprint">${escapeHTML(k.fingerprint)}</div>
                    <div class="mono" style="font-size:11.5px;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">
                      ${escapeHTML(k.authorizedKey)}
                    </div>
                  </article>`,
                  )
                  .join("")
          }
        </section>
      </div>
    </div>
  `;

  const ensureUnlocked = async (reason: string): Promise<boolean> => {
    if (vault.isUnlocked()) return true;
    const ok = await showVaultUnlockModal(reason);
    if (ok) await renderKeysView(container);
    return ok;
  };

  container.querySelector("#btn-unlock-vault")?.addEventListener("click", async () => {
    await showVaultUnlockModal();
    await renderKeysView(container);
  });

  container.querySelector("#btn-lock-vault")?.addEventListener("click", async () => {
    vault.lock();
    showToast("Key Vault locked", "info");
    await renderKeysView(container);
  });

  container.querySelector("#btn-enroll-passkey")?.addEventListener("click", async () => {
    try {
      await vault.enrollPasskey("iOS Keychain Passkey");
      showToast("iOS Keychain Passkey enrolled!", "success");
      await renderKeysView(container);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Passkey enrollment failed", "error");
    }
  });

  container.querySelector("#btn-add-backup-pass")?.addEventListener("click", () => {
    openModal((close, card) => {
      card.innerHTML = `
        <div class="modal-header"><h2>Add Backup Vault Passphrase</h2></div>
        <form id="bp-form" style="display:flex;flex-direction:column;gap:12px;">
          <div class="field">
            <label class="field-label" for="bp-pass">Passphrase (min 6 chars)</label>
            <input id="bp-pass" type="password" class="input" minlength="6" autocomplete="new-password" required />
          </div>
          <div class="modal-footer">
            <button type="button" class="btn" id="bp-cancel">Cancel</button>
            <button type="submit" class="btn btn-primary">Save Backup Passphrase</button>
          </div>
        </form>
      `;
      card.querySelector("#bp-cancel")!.addEventListener("click", close);
      card.querySelector("#bp-form")!.addEventListener("submit", async (e) => {
        e.preventDefault();
        const pass = (card.querySelector("#bp-pass") as HTMLInputElement).value;
        try {
          await vault.setPassphrase(pass);
          showToast("Backup passphrase saved", "success");
          close();
          await renderKeysView(container);
        } catch (err) {
          showToast(err instanceof Error ? err.message : "Failed", "error");
        }
      });
    });
  });

  const importPEM = async (pem: string, defaultName: string) => {
    if (!(await ensureUnlocked("Unlock or create your local Key Vault to store this SSH key"))) return;
    let passphrase: string | undefined;
    while (true) {
      try {
        const parsed = await parsePrivateKeyPEM(pem, passphrase);
        const rec = await vault.saveKey(defaultName || parsed.comment || parsed.keyType, parsed);
        showToast(`Imported "${rec.name}" (${rec.keyType})`, "success");
        await renderKeysView(container);
        return;
      } catch (err) {
        if (err instanceof PassphraseRequiredError || err instanceof InvalidPassphraseError) {
          if (err instanceof InvalidPassphraseError) {
            showToast("Incorrect key passphrase — try again", "error");
          }
          const entered = await showKeyPassphraseModal(defaultName || "private key");
          if (entered === null) return;
          passphrase = entered;
        } else {
          showToast(err instanceof Error ? err.message : "Failed to parse private key", "error");
          return;
        }
      }
    }
  };

  container.querySelector("#key-file-input")?.addEventListener("change", async (e) => {
    const input = e.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    const text = await file.text();
    await importPEM(text, file.name.replace(/\.(pem|key)$/i, ""));
  });

  container.querySelector("#btn-paste-key")?.addEventListener("click", () => {
    openModal((close, card) => {
      card.innerHTML = `
        <div class="modal-header"><h2>Paste SSH Private Key</h2></div>
        <form id="paste-key-form" style="display:flex;flex-direction:column;gap:12px;">
          <div class="field">
            <label class="field-label" for="pk-name">Key Name</label>
            <input id="pk-name" class="input" placeholder="e.g. id_ed25519_work" required />
          </div>
          <div class="field">
            <label class="field-label" for="pk-pem">Private Key (OpenSSH / PKCS#8 / PEM)</label>
            <textarea id="pk-pem" class="textarea" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" required></textarea>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn" id="pk-cancel">Cancel</button>
            <button type="submit" class="btn btn-primary">Import Key</button>
          </div>
        </form>
      `;
      card.querySelector("#pk-cancel")!.addEventListener("click", close);
      card.querySelector("#paste-key-form")!.addEventListener("submit", async (e) => {
        e.preventDefault();
        const name = (card.querySelector("#pk-name") as HTMLInputElement).value.trim();
        const pem = (card.querySelector("#pk-pem") as HTMLTextAreaElement).value;
        close();
        await importPEM(pem, name);
      });
    });
  });

  const generateFlow = async (kind: "ed25519" | "ecdsa-p256") => {
    if (!(await ensureUnlocked("Unlock or create your local Key Vault to save the generated key"))) return;
    openModal((close, card) => {
      card.innerHTML = `
        <div class="modal-header"><h2>Generate ${kind === "ed25519" ? "Ed25519" : "ECDSA P-256"} Key</h2></div>
        <form id="gen-key-form" style="display:flex;flex-direction:column;gap:12px;">
          <div class="field">
            <label class="field-label" for="gk-name">Key Label</label>
            <input id="gk-name" class="input" value="${kind === "ed25519" ? "iPhone Ed25519" : "iPhone ECDSA"}" required />
          </div>
          <div class="field">
            <label class="field-label" for="gk-comment">Public Key Comment</label>
            <input id="gk-comment" class="input mono" value="ios-pwa@ssh-proxy" />
          </div>
          <div class="modal-footer">
            <button type="button" class="btn" id="gk-cancel">Cancel</button>
            <button type="submit" class="btn btn-primary">Generate &amp; Save</button>
          </div>
        </form>
      `;
      card.querySelector("#gk-cancel")!.addEventListener("click", close);
      card.querySelector("#gen-key-form")!.addEventListener("submit", async (e) => {
        e.preventDefault();
        const name = (card.querySelector("#gk-name") as HTMLInputElement).value.trim();
        const comment = (card.querySelector("#gk-comment") as HTMLInputElement).value.trim();
        try {
          const parsed = await generateSSHKey(kind, comment);
          await vault.saveKey(name, parsed);
          showToast(`Generated ${kind.toUpperCase()} key "${name}"`, "success");
          close();
          await renderKeysView(container);
        } catch (err) {
          showToast(err instanceof Error ? err.message : "Key generation failed", "error");
        }
      });
    });
  };

  container.querySelector("#btn-gen-ed25519")?.addEventListener("click", () => void generateFlow("ed25519"));
  container.querySelector("#btn-gen-ecdsa")?.addEventListener("click", () => void generateFlow("ecdsa-p256"));

  const keyById = new Map(keys.map((k) => [k.id, k]));
  container.querySelectorAll<HTMLElement>(".key-row").forEach((row) => {
    const rec = keyById.get(row.dataset.keyId!);
    if (!rec) return;
    row.querySelector('[data-act="copy-pub"]')?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(rec.authorizedKey);
        showToast("Copied authorized_keys public key", "success");
      } catch {
        showToast("Clipboard blocked — select key text manually", "error");
      }
    });
    row.querySelector('[data-act="delete"]')?.addEventListener("click", async () => {
      await vault.deleteKey(rec.id);
      showToast(`Deleted key "${rec.name}"`, "info");
      await renderKeysView(container);
    });
  });
}
