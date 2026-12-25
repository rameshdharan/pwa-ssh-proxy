import { vault } from "../crypto/vault";
import type { SessionManager } from "../ssh/session-manager";
import { getSettings, listHosts, saveHost, saveSettings, type AppSettings, type HostProfile } from "../storage/db";
import type { AuthStatus } from "./auth-gate";
import { escapeHTML, openModal, showToast } from "./modals";

export async function renderSettingsView(
  container: HTMLElement,
  authStatus: AuthStatus,
  sessionManager: SessionManager,
  onSignedOut: () => void,
): Promise<void> {
  const [settings, vaultStatus] = await Promise.all([getSettings(), vault.getStatus()]);

  container.innerHTML = `
    <div class="view-scroll">
      <div class="view-container">
        <div class="page-header">
          <div>
            <h1>Settings</h1>
            <p>Terminal appearance, vault security, profile backups, and proxy session.</p>
          </div>
        </div>

        <section class="panel">
          <h2 class="panel-title">Terminal Preferences</h2>
          <div class="field-row">
            <div class="field">
              <label class="field-label" for="set-theme">Color Theme</label>
              <select id="set-theme" class="select">
                <option value="obsidian" ${settings.theme === "obsidian" ? "selected" : ""}>Obsidian (Emerald)</option>
                <option value="slate" ${settings.theme === "slate" ? "selected" : ""}>Slate (Sky)</option>
                <option value="nordic" ${settings.theme === "nordic" ? "selected" : ""}>Nordic (Frost)</option>
                <option value="amber" ${settings.theme === "amber" ? "selected" : ""}>Amber Phosphor</option>
              </select>
            </div>
            <div class="field">
              <label class="field-label" for="set-fontsize">Font Size (${settings.fontSize}px)</label>
              <input id="set-fontsize" type="range" min="10" max="22" value="${settings.fontSize}" />
            </div>
          </div>
          <div class="field-row">
            <div class="field">
              <label class="field-label" for="set-keepalive">SSH Keepalive Interval (seconds)</label>
              <input id="set-keepalive" type="number" min="0" max="300" class="input mono" value="${settings.keepaliveSec}" />
            </div>
            <div class="field">
              <label class="field-label" for="set-autolock">Vault Auto-Lock (minutes, 0 = manual)</label>
              <input id="set-autolock" type="number" min="0" max="1440" class="input mono" value="${settings.autoLockMinutes}" />
            </div>
          </div>
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;">
            <input id="set-blink" type="checkbox" ${settings.cursorBlink ? "checked" : ""} />
            <span>Blinking terminal cursor</span>
          </label>
        </section>

        <section class="panel">
          <h2 class="panel-title">Host Profiles Backup</h2>
          <p style="margin:0;font-size:13px;color:var(--text-secondary);">
            Export or import saved host profiles as JSON. Private keys are never exported.
          </p>
          <div style="display:flex;gap:10px;flex-wrap:wrap;">
            <button type="button" class="btn" id="btn-export-hosts">Export Profiles JSON</button>
            <label class="btn" style="cursor:pointer;">
              Import Profiles JSON
              <input type="file" id="import-hosts-file" accept=".json,application/json" style="display:none;" />
            </label>
          </div>
        </section>

        <section class="panel">
          <h2 class="panel-title">Proxy Connection &amp; Identity</h2>
          <div style="display:flex;flex-direction:column;gap:6px;font-size:13px;color:var(--text-secondary);">
            <div><strong>Proxy Host:</strong> <span class="mono">${escapeHTML(authStatus.hostname || window.location.host)}</span></div>
            <div><strong>Signed in as:</strong> <span class="mono">${escapeHTML(authStatus.identity?.email || authStatus.identity?.display_name || authStatus.identity?.provider || "Local")}</span></div>
            <div><strong>Server ACL:</strong> ${authStatus.acl_enabled ? "Enforced" : "Not configured"}</div>
          </div>
          <div style="display:flex;gap:10px;flex-wrap:wrap;">
            ${
              authStatus.auth_required
                ? `<button type="button" class="btn btn-danger" id="btn-signout">Sign Out of Proxy</button>`
                : ""
            }
            ${
              vaultStatus.initialized
                ? `<button type="button" class="btn btn-danger" id="btn-reset-vault">Wipe Local Key Vault</button>`
                : ""
            }
          </div>
        </section>
      </div>
    </div>
  `;

  const applyChange = async (patch: Partial<AppSettings>) => {
    const updated = await saveSettings(patch);
    sessionManager.applySettingsToAll(updated);
    vault.scheduleAutoLock(updated.autoLockMinutes);
  };

  container.querySelector("#set-theme")?.addEventListener("change", (e) => {
    void applyChange({ theme: (e.target as HTMLSelectElement).value as AppSettings["theme"] });
  });

  const sizeSlider = container.querySelector("#set-fontsize") as HTMLInputElement;
  sizeSlider?.addEventListener("input", () => {
    const val = parseInt(sizeSlider.value, 10);
    const lbl = container.querySelector('label[for="set-fontsize"]');
    if (lbl) lbl.textContent = `Font Size (${val}px)`;
    void applyChange({ fontSize: val });
  });

  container.querySelector("#set-keepalive")?.addEventListener("change", (e) => {
    const val = Math.max(0, parseInt((e.target as HTMLInputElement).value, 10) || 0);
    void applyChange({ keepaliveSec: val });
  });

  container.querySelector("#set-autolock")?.addEventListener("change", (e) => {
    const val = Math.max(0, parseInt((e.target as HTMLInputElement).value, 10) || 0);
    void applyChange({ autoLockMinutes: val });
  });

  container.querySelector("#set-blink")?.addEventListener("change", (e) => {
    void applyChange({ cursorBlink: (e.target as HTMLInputElement).checked });
  });

  container.querySelector("#btn-export-hosts")?.addEventListener("click", async () => {
    const hosts = await listHosts();
    const blob = new Blob([JSON.stringify(hosts, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "pwa-ssh-hosts.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast(`Exported ${hosts.length} host profiles`, "success");
  });

  container.querySelector("#import-hosts-file")?.addEventListener("change", async (e) => {
    const file = (e.target as HTMLInputElement).files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text()) as HostProfile[];
      if (!Array.isArray(parsed)) throw new Error("Expected JSON array of host profiles");
      let count = 0;
      for (const item of parsed) {
        if (item && typeof item.host === "string" && typeof item.username === "string") {
          await saveHost({
            id: item.id || `host_${Date.now().toString(36)}_${count}`,
            label: item.label || item.host,
            host: item.host,
            port: item.port || 22,
            username: item.username,
            keyId: item.keyId,
            jumpProfileId: item.jumpProfileId,
            jumpInline: item.jumpInline,
            keepaliveSec: item.keepaliveSec,
            createdAt: item.createdAt || Date.now(),
          });
          count++;
        }
      }
      showToast(`Imported ${count} host profiles`, "success");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Invalid profiles JSON", "error");
    }
  });

  container.querySelector("#btn-signout")?.addEventListener("click", async () => {
    await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
    vault.lock();
    onSignedOut();
  });

  container.querySelector("#btn-reset-vault")?.addEventListener("click", () => {
    openModal((close, card) => {
      card.innerHTML = `
        <div class="modal-header"><h2>Wipe Local Key Vault?</h2></div>
        <div class="alert alert-danger">
          This permanently deletes all SSH private keys stored in this browser's IndexedDB vault. Saved host profiles will not be deleted.
        </div>
        <div class="modal-footer">
          <button type="button" class="btn" id="rw-cancel">Cancel</button>
          <button type="button" class="btn btn-danger" id="rw-confirm">Wipe All Keys</button>
        </div>
      `;
      card.querySelector("#rw-cancel")!.addEventListener("click", close);
      card.querySelector("#rw-confirm")!.addEventListener("click", async () => {
        await vault.resetVault();
        showToast("Local Key Vault wiped", "info");
        close();
        await renderSettingsView(container, authStatus, sessionManager, onSignedOut);
      });
    });
  });
}
