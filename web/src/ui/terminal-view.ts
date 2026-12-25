import type { SessionManager, TerminalSession } from "../ssh/session-manager";
import { getSettings, saveSettings } from "../storage/db";
import { escapeHTML, showToast } from "./modals";
import { SFTPDrawer } from "./sftp-drawer";

export class TerminalView {
  private root: HTMLDivElement;
  private tabStrip: HTMLDivElement;
  private stage: HTMLDivElement;
  private toolbar: HTMLDivElement;
  private activeSFTP: { sessionId: string; drawer: SFTPDrawer } | null = null;

  constructor(
    private readonly manager: SessionManager,
    private readonly onNewConnection: () => void,
  ) {
    this.root = document.createElement("div");
    this.root.className = "terminal-shell";

    this.tabStrip = document.createElement("div");
    this.tabStrip.className = "tab-strip";

    this.stage = document.createElement("div");
    this.stage.className = "terminal-stage";

    this.toolbar = document.createElement("div");
    this.toolbar.className = "ios-toolbar";

    this.root.append(this.tabStrip, this.stage, this.toolbar);
    this.renderToolbar();
    this.sync();

    this.manager.subscribe(() => this.sync());
  }

  getElement(): HTMLDivElement {
    return this.root;
  }

  sync(): void {
    const sessions = this.manager.getSessions();
    const active = this.manager.getActive();

    // If SFTP drawer was bound to a closed session, remove it
    if (this.activeSFTP && (!active || this.activeSFTP.sessionId !== active.id)) {
      this.activeSFTP.drawer.getElement().remove();
      this.activeSFTP = null;
    }

    // 1. Render tab strip
    const tabsHTML = sessions
      .map((s) => {
        const isActive = active?.id === s.id;
        return `
          <div class="term-tab ${isActive ? "active" : ""}" data-tab-id="${s.id}" role="tab" tabindex="0">
            <span class="status-dot ${s.state}" title="${escapeHTML(s.statusMessage)}"></span>
            <span class="term-tab-label">${escapeHTML(s.spec.title)}</span>
            ${s.hasActivity && !isActive ? `<span class="badge badge-accent" style="padding:1px 5px;font-size:10px;">•</span>` : ""}
            <button type="button" class="term-tab-close" data-close-id="${s.id}" aria-label="Close tab">×</button>
          </div>`;
      })
      .join("");

    const canSFTP = active && active.state === "connected";
    const canReconnect = active && (active.state === "closed" || active.state === "error");

    this.tabStrip.innerHTML = `
      ${tabsHTML}
      <button type="button" class="btn btn-ghost btn-sm" id="term-new-tab" title="New SSH connection">+ Connect</button>
      <div class="tab-strip-actions">
        ${canReconnect ? `<button type="button" class="btn btn-sm" id="term-reconnect">↻ Reconnect</button>` : ""}
        ${
          canSFTP
            ? `<button type="button" class="btn btn-sm ${this.activeSFTP ? "btn-primary" : ""}" id="term-sftp-btn">SFTP</button>`
            : ""
        }
      </div>
    `;

    this.tabStrip.querySelector("#term-new-tab")?.addEventListener("click", () => this.onNewConnection());
    this.tabStrip.querySelector("#term-reconnect")?.addEventListener("click", () => {
      if (active) this.manager.reconnectSession(active.id);
    });
    this.tabStrip.querySelector("#term-sftp-btn")?.addEventListener("click", () => {
      if (active) this.toggleSFTP(active);
    });

    this.tabStrip.querySelectorAll<HTMLElement>("[data-tab-id]").forEach((tabEl) => {
      const id = tabEl.dataset.tabId!;
      tabEl.addEventListener("click", (e) => {
        if ((e.target as HTMLElement).closest("[data-close-id]")) return;
        this.manager.setActive(id);
      });
    });

    this.tabStrip.querySelectorAll<HTMLElement>("[data-close-id]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        this.manager.closeSession(btn.dataset.closeId!);
      });
    });

    // 2. Mount/sync xterm containers in stage without destroying existing terminal DOM nodes!
    if (sessions.length === 0) {
      if (!this.stage.querySelector("#term-empty-state")) {
        this.stage.innerHTML = `
          <div id="term-empty-state" class="empty-state" style="margin:auto;max-width:380px;margin-top:64px;">
            <div style="font-size:28px;">&gt;_</div>
            <div style="font-size:15px;font-weight:600;color:var(--text-primary);">No Active SSH Sessions</div>
            <div style="font-size:13px;">Launch a saved host profile or quick-connect to any hostname.</div>
            <button type="button" class="btn btn-primary" id="term-empty-connect">Open Hosts &amp; Quick Connect</button>
          </div>
        `;
        this.stage.querySelector("#term-empty-connect")?.addEventListener("click", () => this.onNewConnection());
      }
    } else {
      this.stage.querySelector("#term-empty-state")?.remove();
      for (const s of sessions) {
        if (!s.container.isConnected) {
          this.stage.appendChild(s.container);
        }
        const isAct = active?.id === s.id;
        s.container.classList.toggle("active", isAct);
        if (isAct) {
          requestAnimationFrame(() => this.manager.fitSession(s));
        }
      }
    }

    this.syncToolbarModifiers();
    this.toolbar.style.display = sessions.length > 0 && !this.activeSFTP ? "flex" : "none";
  }

  private toggleSFTP(session: TerminalSession): void {
    if (this.activeSFTP) {
      this.activeSFTP.drawer.getElement().remove();
      this.activeSFTP = null;
      this.sync();
      session.terminal.focus();
      return;
    }
    const drawer = new SFTPDrawer(session, () => {
      this.activeSFTP?.drawer.getElement().remove();
      this.activeSFTP = null;
      this.sync();
      session.terminal.focus();
    });
    this.activeSFTP = { sessionId: session.id, drawer };
    this.stage.appendChild(drawer.getElement());
    this.sync();
  }

  private renderToolbar(): void {
    const keys: { id?: string; label: string; seq?: string; action?: string; title?: string }[] = [
      { label: "Esc", seq: "\x1b" },
      { label: "Tab", seq: "\t" },
      { id: "ekey-ctrl", label: "Ctrl", action: "ctrl", title: "Tap once for next key, tap twice to lock" },
      { id: "ekey-alt", label: "Alt", action: "alt", title: "Tap once for next key, tap twice to lock" },
      { label: "sep" },
      { label: "◀", seq: "\x1b[D" },
      { label: "▼", seq: "\x1b[B" },
      { label: "▲", seq: "\x1b[A" },
      { label: "▶", seq: "\x1b[C" },
      { label: "sep" },
      { label: "^C", seq: "\x03", title: "Interrupt (Ctrl+C)" },
      { label: "^D", seq: "\x04", title: "EOF (Ctrl+D)" },
      { label: "^Z", seq: "\x1a", title: "Suspend (Ctrl+Z)" },
      { label: "^L", seq: "\x0c", title: "Clear screen (Ctrl+L)" },
      { label: "sep" },
      { label: "|", seq: "|" },
      { label: "~", seq: "~" },
      { label: "/", seq: "/" },
      { label: "-", seq: "-" },
      { label: "_", seq: "_" },
      { label: "sep" },
      { label: "Home", seq: "\x1b[H" },
      { label: "End", seq: "\x1b[F" },
      { label: "PgUp", seq: "\x1b[5~" },
      { label: "PgDn", seq: "\x1b[6~" },
      { label: "sep" },
      { label: "Paste", action: "paste" },
      { label: "A-", action: "font-down", title: "Decrease terminal font size" },
      { label: "A+", action: "font-up", title: "Increase terminal font size" },
    ];

    this.toolbar.innerHTML = "";
    for (const k of keys) {
      if (k.label === "sep") {
        const sep = document.createElement("div");
        sep.className = "ekey-sep";
        this.toolbar.appendChild(sep);
        continue;
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "ekey";
      btn.textContent = k.label;
      if (k.id) btn.id = k.id;
      if (k.title) btn.title = k.title;

      // Prevent button tap from stealing focus away from iOS virtual keyboard!
      btn.addEventListener("pointerdown", (e) => e.preventDefault());
      btn.addEventListener("click", async () => {
        if (k.action === "ctrl") {
          this.manager.toggleModifier("ctrl");
        } else if (k.action === "alt") {
          this.manager.toggleModifier("alt");
        } else if (k.action === "paste") {
          try {
            const text = await navigator.clipboard.readText();
            if (text) this.manager.sendRawToActive(text);
          } catch {
            showToast("Clipboard permission denied — long-press terminal to paste", "info");
          }
        } else if (k.action === "font-down" || k.action === "font-up") {
          const cur = await getSettings();
          const nextSize = Math.max(10, Math.min(24, cur.fontSize + (k.action === "font-up" ? 1 : -1)));
          const updated = await saveSettings({ fontSize: nextSize });
          this.manager.applySettingsToAll(updated);
        } else if (k.seq) {
          this.manager.sendRawToActive(k.seq);
        }
      });
      this.toolbar.appendChild(btn);
    }
  }

  private syncToolbarModifiers(): void {
    const mods = this.manager.getModifiers();
    const ctrlBtn = this.toolbar.querySelector("#ekey-ctrl");
    const altBtn = this.toolbar.querySelector("#ekey-alt");
    ctrlBtn?.classList.remove("mod-once", "mod-locked");
    altBtn?.classList.remove("mod-once", "mod-locked");
    if (mods.ctrl === "once") ctrlBtn?.classList.add("mod-once");
    if (mods.ctrl === "locked") ctrlBtn?.classList.add("mod-locked");
    if (mods.alt === "once") altBtn?.classList.add("mod-once");
    if (mods.alt === "locked") altBtn?.classList.add("mod-locked");
  }
}
