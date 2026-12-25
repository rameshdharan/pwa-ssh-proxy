import { vault } from "../crypto/vault";
import type { SessionLaunchSpec } from "../ssh/session-manager";
import { deleteHost, listHosts, saveHost, type HostProfile, type StoredKeyRecord } from "../storage/db";
import { escapeHTML, openModal, showToast } from "./modals";

export function parseQuickTarget(raw: string): { username: string; host: string; port: number } | null {
  const s = raw.trim();
  if (!s) return null;
  let username = "root";
  let rest = s;
  const atIdx = s.lastIndexOf("@");
  if (atIdx > 0) {
    username = s.slice(0, atIdx).trim();
    rest = s.slice(atIdx + 1).trim();
  }
  let host = rest;
  let port = 22;
  // Support [ipv6]:port or host:port
  if (rest.startsWith("[")) {
    const close = rest.indexOf("]");
    if (close > 1) {
      host = rest.slice(1, close);
      const after = rest.slice(close + 1);
      if (after.startsWith(":")) {
        const p = parseInt(after.slice(1), 10);
        if (p > 0 && p <= 65535) port = p;
      }
    }
  } else {
    const colon = rest.lastIndexOf(":");
    if (colon > 0 && rest.indexOf(":") === colon) {
      const p = parseInt(rest.slice(colon + 1), 10);
      if (p > 0 && p <= 65535) {
        host = rest.slice(0, colon);
        port = p;
      }
    }
  }
  if (!host) return null;
  return { username, host, port };
}

export async function renderHostsView(
  container: HTMLElement,
  onConnect: (spec: SessionLaunchSpec) => void,
): Promise<void> {
  const [hosts, keys] = await Promise.all([listHosts(), vault.listKeys()]);
  const keyMap = new Map<string, StoredKeyRecord>(keys.map((k) => [k.id, k]));
  const hostMap = new Map<string, HostProfile>(hosts.map((h) => [h.id, h]));

  const keyOptions = [
    `<option value="">All vault keys / Password</option>`,
    ...keys.map((k) => `<option value="${escapeHTML(k.id)}">${escapeHTML(k.name)} (${escapeHTML(k.keyType.replace("ssh-", ""))})</option>`),
  ].join("");

  const jumpOptions = [
    `<option value="">Direct (no jump host)</option>`,
    ...hosts.map((h) => `<option value="${escapeHTML(h.id)}">Via ${escapeHTML(h.label)} (${escapeHTML(h.host)})</option>`),
  ].join("");

  container.innerHTML = `
    <div class="view-scroll">
      <div class="view-container">
        <div class="page-header">
          <div>
            <h1>Hosts &amp; Quick Connect</h1>
            <p>Connect to arbitrary hostnames directly or via a ProxyJump bastion host.</p>
          </div>
          <button type="button" class="btn btn-primary" id="btn-add-host">+ New Host Profile</button>
        </div>

        <section class="panel">
          <h2 class="panel-title">Quick Connect</h2>
          <form id="quick-connect-form" class="quick-connect-bar">
            <input
              id="qc-target"
              class="input mono"
              placeholder="user@hostname:22"
              autocomplete="off"
              autocapitalize="off"
              autocorrect="off"
              spellcheck="false"
              required
            />
            <select id="qc-key" class="select" aria-label="SSH Key">${keyOptions}</select>
            <select id="qc-jump" class="select" aria-label="Jump Host">${jumpOptions}</select>
            <button type="submit" class="btn btn-primary" id="btn-quick-connect">Connect</button>
          </form>
        </section>

        <section style="display:flex;flex-direction:column;gap:12px;">
          <div style="display:flex;align-items:center;justify-content:space-between;">
            <h2 class="panel-title">Saved Host Profiles (${hosts.length})</h2>
          </div>
          ${
            hosts.length === 0
              ? `<div class="empty-state">
                   <div style="font-size:15px;font-weight:600;color:var(--text-primary);">No Saved Hosts Yet</div>
                   <div style="font-size:13px;">Save frequent servers and bastion hosts here for one-tap mobile SSH.</div>
                   <button type="button" class="btn" id="btn-add-host-empty">+ Add Host Profile</button>
                 </div>`
              : `<div class="cards-grid">
                   ${hosts
                     .map((h) => {
                       const k = h.keyId ? keyMap.get(h.keyId) : undefined;
                       const jumpProf = h.jumpProfileId ? hostMap.get(h.jumpProfileId) : undefined;
                       const jumpLabel = jumpProf
                         ? `Jump: ${jumpProf.label}`
                         : h.jumpInline?.host
                           ? `Jump: ${h.jumpInline.username}@${h.jumpInline.host}`
                           : "";
                       return `
                         <article class="host-card" data-host-id="${escapeHTML(h.id)}">
                           <div class="host-card-top">
                             <div>
                               <div class="host-card-name">${escapeHTML(h.label)}</div>
                               <div class="host-card-addr">${escapeHTML(h.username)}@${escapeHTML(h.host)}:${h.port}</div>
                             </div>
                           </div>
                           <div class="host-card-meta">
                             ${k ? `<span class="badge badge-accent">Key: ${escapeHTML(k.name)}</span>` : `<span class="badge">Auto / Prompt</span>`}
                             ${jumpLabel ? `<span class="badge badge-warn">${escapeHTML(jumpLabel)}</span>` : ""}
                           </div>
                           <div class="host-card-actions">
                             <button type="button" class="btn btn-primary btn-sm" data-act="connect" style="flex:1;">Connect</button>
                             <button type="button" class="btn btn-sm" data-act="edit">Edit</button>
                             <button type="button" class="btn btn-sm btn-danger" data-act="delete" title="Delete">✕</button>
                           </div>
                         </article>`;
                     })
                     .join("")}
                 </div>`
          }
        </section>
      </div>
    </div>
  `;

  const openEditor = (existing?: HostProfile) => {
    showHostProfileModal(existing, hosts, keys, async () => {
      await renderHostsView(container, onConnect);
    });
  };

  container.querySelector("#btn-add-host")?.addEventListener("click", () => openEditor());
  container.querySelector("#btn-add-host-empty")?.addEventListener("click", () => openEditor());

  container.querySelector("#quick-connect-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const raw = (container.querySelector("#qc-target") as HTMLInputElement).value;
    const parsed = parseQuickTarget(raw);
    if (!parsed) {
      showToast("Enter a target like user@host or user@host:2222", "error");
      return;
    }
    const keyId = (container.querySelector("#qc-key") as HTMLSelectElement).value || undefined;
    const jumpProfileId = (container.querySelector("#qc-jump") as HTMLSelectElement).value || undefined;
    onConnect({
      title: `${parsed.username}@${parsed.host}`,
      host: parsed.host,
      port: parsed.port,
      username: parsed.username,
      keyId,
      jumpProfileId,
    });
  });

  container.querySelectorAll<HTMLElement>(".host-card").forEach((card) => {
    const profile = hostMap.get(card.dataset.hostId!);
    if (!profile) return;
    card.querySelector('[data-act="connect"]')?.addEventListener("click", () => {
      onConnect({
        title: profile.label,
        host: profile.host,
        port: profile.port,
        username: profile.username,
        keyId: profile.keyId,
        profileId: profile.id,
        jumpProfileId: profile.jumpProfileId,
        jumpInline: profile.jumpInline,
        keepaliveSec: profile.keepaliveSec,
      });
    });
    card.querySelector('[data-act="edit"]')?.addEventListener("click", () => openEditor(profile));
    card.querySelector('[data-act="delete"]')?.addEventListener("click", async () => {
      await deleteHost(profile.id);
      showToast(`Deleted host "${profile.label}"`, "info");
      await renderHostsView(container, onConnect);
    });
  });
}

function showHostProfileModal(
  existing: HostProfile | undefined,
  allHosts: HostProfile[],
  keys: StoredKeyRecord[],
  onSaved: () => Promise<void>,
): void {
  openModal((close, card) => {
    const otherHosts = allHosts.filter((h) => h.id !== existing?.id);
    const keyOpts = [
      `<option value="">All vault keys / Password fallback</option>`,
      ...keys.map(
        (k) =>
          `<option value="${escapeHTML(k.id)}" ${existing?.keyId === k.id ? "selected" : ""}>${escapeHTML(k.name)} (${escapeHTML(k.keyType)})</option>`,
      ),
    ].join("");

    const jumpOpts = [
      `<option value="">None (Direct TCP from proxy)</option>`,
      `<option value="__inline__" ${existing?.jumpInline?.host ? "selected" : ""}>Custom inline bastion host...</option>`,
      ...otherHosts.map(
        (h) =>
          `<option value="${escapeHTML(h.id)}" ${existing?.jumpProfileId === h.id ? "selected" : ""}>Profile: ${escapeHTML(h.label)} (${escapeHTML(h.username)}@${escapeHTML(h.host)})</option>`,
      ),
    ].join("");

    card.innerHTML = `
      <div class="modal-header">
        <h2>${existing ? "Edit Host Profile" : "New Host Profile"}</h2>
      </div>
      <form id="host-edit-form" style="display:flex;flex-direction:column;gap:12px;">
        <div class="field">
          <label class="field-label" for="hf-label">Profile Label</label>
          <input id="hf-label" class="input" value="${escapeHTML(existing?.label ?? "")}" placeholder="e.g. Prod API Server" required />
        </div>
        <div class="field-row">
          <div class="field">
            <label class="field-label" for="hf-host">Hostname or IP</label>
            <input id="hf-host" class="input mono" value="${escapeHTML(existing?.host ?? "")}" placeholder="10.0.1.25 or box.internal" autocapitalize="off" autocorrect="off" required />
          </div>
          <div class="field">
            <label class="field-label" for="hf-port">Port</label>
            <input id="hf-port" type="number" min="1" max="65535" class="input mono" value="${existing?.port ?? 22}" required />
          </div>
        </div>
        <div class="field-row">
          <div class="field">
            <label class="field-label" for="hf-user">Username</label>
            <input id="hf-user" class="input mono" value="${escapeHTML(existing?.username ?? "")}" placeholder="ubuntu" autocapitalize="off" autocorrect="off" required />
          </div>
          <div class="field">
            <label class="field-label" for="hf-key">SSH Key</label>
            <select id="hf-key" class="select">${keyOpts}</select>
          </div>
        </div>

        <div class="field">
          <label class="field-label" for="hf-jump">ProxyJump / Bastion Host</label>
          <select id="hf-jump" class="select">${jumpOpts}</select>
        </div>

        <div id="hf-inline-jump" style="display:${existing?.jumpInline?.host ? "flex" : "none"};flex-direction:column;gap:10px;padding:12px;border-radius:8px;background:var(--bg-base);border:1px solid var(--border-subtle);">
          <div class="field-label" style="color:var(--accent-bright);">Inline Jump Host Details</div>
          <div class="field-row">
            <div class="field">
              <label class="field-label" for="hf-jhost">Bastion Host</label>
              <input id="hf-jhost" class="input mono" value="${escapeHTML(existing?.jumpInline?.host ?? "")}" placeholder="bastion.example.com" autocapitalize="off" />
            </div>
            <div class="field">
              <label class="field-label" for="hf-jport">Bastion Port</label>
              <input id="hf-jport" type="number" min="1" max="65535" class="input mono" value="${existing?.jumpInline?.port ?? 22}" />
            </div>
          </div>
          <div class="field">
            <label class="field-label" for="hf-juser">Bastion Username</label>
            <input id="hf-juser" class="input mono" value="${escapeHTML(existing?.jumpInline?.username ?? "")}" placeholder="ec2-user" autocapitalize="off" />
          </div>
        </div>

        <div class="modal-footer">
          <button type="button" class="btn" id="hf-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary">Save Profile</button>
        </div>
      </form>
    `;

    const jumpSel = card.querySelector("#hf-jump") as HTMLSelectElement;
    const inlineBox = card.querySelector("#hf-inline-jump") as HTMLDivElement;
    jumpSel.addEventListener("change", () => {
      inlineBox.style.display = jumpSel.value === "__inline__" ? "flex" : "none";
    });

    card.querySelector("#hf-cancel")!.addEventListener("click", close);
    card.querySelector("#host-edit-form")!.addEventListener("submit", async (e) => {
      e.preventDefault();
      const label = (card.querySelector("#hf-label") as HTMLInputElement).value.trim();
      const host = (card.querySelector("#hf-host") as HTMLInputElement).value.trim();
      const port = parseInt((card.querySelector("#hf-port") as HTMLInputElement).value, 10) || 22;
      const username = (card.querySelector("#hf-user") as HTMLInputElement).value.trim();
      const keyId = (card.querySelector("#hf-key") as HTMLSelectElement).value || undefined;
      const jumpVal = jumpSel.value;

      let jumpProfileId: string | undefined;
      let jumpInline: HostProfile["jumpInline"];
      if (jumpVal === "__inline__") {
        const jh = (card.querySelector("#hf-jhost") as HTMLInputElement).value.trim();
        const jp = parseInt((card.querySelector("#hf-jport") as HTMLInputElement).value, 10) || 22;
        const ju = (card.querySelector("#hf-juser") as HTMLInputElement).value.trim() || username;
        if (jh) {
          jumpInline = { host: jh, port: jp, username: ju };
        }
      } else if (jumpVal) {
        jumpProfileId = jumpVal;
      }

      const profile: HostProfile = {
        id: existing?.id ?? `host_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
        label,
        host,
        port,
        username,
        keyId,
        jumpProfileId,
        jumpInline,
        createdAt: existing?.createdAt ?? Date.now(),
        lastUsedAt: existing?.lastUsedAt,
      };
      await saveHost(profile);
      showToast(`Saved host "${label}"`, "success");
      close();
      await onSaved();
    });
  });
}
