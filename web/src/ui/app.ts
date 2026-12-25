import { vault } from "../crypto/vault";
import { SessionManager, type SessionLaunchSpec } from "../ssh/session-manager";
import { getSettings } from "../storage/db";
import { fetchAuthStatus, renderAuthGate, type AuthStatus } from "./auth-gate";
import { renderHostsView } from "./hosts-view";
import { renderKeysView } from "./keys-view";
import { renderKnownHostsView } from "./known-hosts-view";
import { escapeHTML, showAuthPromptModal, showHostKeyModal, showVaultUnlockModal } from "./modals";
import { renderSettingsView } from "./settings-view";
import { TerminalView } from "./terminal-view";

type NavSection = "terminal" | "hosts" | "keys" | "known-hosts" | "settings";

export class App {
  private section: NavSection = "hosts";
  private authStatus: AuthStatus | null = null;
  private sessionManager: SessionManager;
  private terminalView: TerminalView;
  private pageSlot: HTMLDivElement | null = null;
  private workspace: HTMLElement | null = null;

  constructor(private readonly root: HTMLElement) {
    this.sessionManager = new SessionManager({
      confirmHostKey: (ev, existing) => showHostKeyModal(ev, existing),
      requestAuthPrompt: (ev) => showAuthPromptModal(ev),
      ensureVaultUnlocked: (reason) => showVaultUnlockModal(reason),
    });

    this.terminalView = new TerminalView(this.sessionManager, () => {
      this.navigate("hosts");
    });

    this.setupViewportController();
    vault.subscribe(() => {
      void this.syncVaultBadge();
      if (this.section === "keys" && this.pageSlot) {
        void renderKeysView(this.pageSlot);
      }
    });
    this.sessionManager.subscribe(() => {
      this.syncNavBadges();
    });
  }

  async start(): Promise<void> {
    try {
      this.authStatus = await fetchAuthStatus();
    } catch {
      this.root.innerHTML = `
        <main class="auth-screen">
          <section class="auth-card">
            <h2>Unable to reach SSH Proxy</h2>
            <p style="color:var(--text-secondary);margin:0;">Check your connection or Cloudflare Tunnel status and reload.</p>
            <button type="button" class="btn btn-primary" onclick="location.reload()">Retry</button>
          </section>
        </main>
      `;
      return;
    }

    if (!this.authStatus.authenticated) {
      renderAuthGate(this.root, this.authStatus, () => void this.start());
      return;
    }

    const settings = await getSettings();
    vault.scheduleAutoLock(settings.autoLockMinutes);
    this.mountShell();
    this.navigate("hosts");
  }

  private mountShell(): void {
    const hostDisplay = this.authStatus?.hostname || window.location.host;

    this.root.innerHTML = `
      <div class="shell">
        <aside class="sidebar" aria-label="Primary Navigation">
          <div class="sidebar-brand">
            <img src="/icons/icon.svg" alt="SSH Proxy" />
            <div>
              <div class="sidebar-brand-title">SSH Proxy</div>
              <div class="sidebar-brand-host mono">${escapeHTML(hostDisplay)}</div>
            </div>
          </div>
          <button type="button" class="nav-item" data-nav="terminal" id="nav-terminal">
            <span>&gt;_</span>
            <span>Terminals</span>
            <span class="nav-count" id="nav-term-count">0</span>
          </button>
          <button type="button" class="nav-item" data-nav="hosts" id="nav-hosts">
            <span>⌘</span>
            <span>Hosts</span>
          </button>
          <button type="button" class="nav-item" data-nav="keys" id="nav-keys">
            <span>🔑</span>
            <span>Key Vault</span>
          </button>
          <button type="button" class="nav-item" data-nav="known-hosts" id="nav-known-hosts">
            <span>🛡</span>
            <span>Known Hosts</span>
          </button>
          <button type="button" class="nav-item" data-nav="settings" id="nav-settings">
            <span>⚙</span>
            <span>Settings</span>
          </button>

          <div class="sidebar-footer">
            <button type="button" class="vault-pill" id="sidebar-vault-btn">
              <span class="status-dot" id="sidebar-vault-dot"></span>
              <span id="sidebar-vault-text">Key Vault</span>
            </button>
          </div>
        </aside>

        <main class="workspace" id="main-workspace"></main>
      </div>

      <nav class="mobile-nav" aria-label="Mobile Navigation">
        <button type="button" class="mobile-nav-btn" data-nav="terminal">
          <span style="font-family:var(--font-mono);font-size:15px;">&gt;_</span>
          <span>Term</span>
        </button>
        <button type="button" class="mobile-nav-btn" data-nav="hosts">
          <span style="font-size:15px;">⌘</span>
          <span>Hosts</span>
        </button>
        <button type="button" class="mobile-nav-btn" data-nav="keys">
          <span style="font-size:15px;">🔑</span>
          <span>Keys</span>
        </button>
        <button type="button" class="mobile-nav-btn" data-nav="known-hosts">
          <span style="font-size:15px;">🛡</span>
          <span>Trust</span>
        </button>
        <button type="button" class="mobile-nav-btn" data-nav="settings">
          <span style="font-size:15px;">⚙</span>
          <span>Config</span>
        </button>
      </nav>
    `;

    this.workspace = this.root.querySelector("#main-workspace") as HTMLElement;
    this.pageSlot = document.createElement("div");
    this.pageSlot.style.cssText = "flex:1;min-height:0;display:flex;flex-direction:column;overflow:hidden;";

    // Keep TerminalView permanently mounted in workspace and toggle visibility so live SSH tabs stay alive!
    this.workspace.append(this.terminalView.getElement(), this.pageSlot);

    this.root.querySelectorAll<HTMLElement>("[data-nav]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.navigate(btn.dataset.nav as NavSection);
      });
    });

    this.root.querySelector("#sidebar-vault-btn")?.addEventListener("click", async () => {
      if (vault.isUnlocked()) {
        vault.lock();
      } else {
        await showVaultUnlockModal();
      }
      void this.syncVaultBadge();
    });

    void this.syncVaultBadge();
    this.syncNavBadges();
  }

  private navigate(section: NavSection): void {
    this.section = section;
    this.root.querySelectorAll<HTMLElement>("[data-nav]").forEach((el) => {
      el.classList.toggle("active", el.dataset.nav === section);
    });

    const termEl = this.terminalView.getElement();
    if (!this.pageSlot) return;

    if (section === "terminal") {
      termEl.style.display = "flex";
      this.pageSlot.style.display = "none";
      this.terminalView.sync();
      requestAnimationFrame(() => this.sessionManager.fitActive());
      return;
    }

    termEl.style.display = "none";
    this.pageSlot.style.display = "flex";

    const launch = (spec: SessionLaunchSpec) => {
      void this.sessionManager.openSession(spec);
      this.navigate("terminal");
    };

    switch (section) {
      case "hosts":
        void renderHostsView(this.pageSlot, launch);
        break;
      case "keys":
        void renderKeysView(this.pageSlot);
        break;
      case "known-hosts":
        void renderKnownHostsView(this.pageSlot);
        break;
      case "settings":
        if (this.authStatus) {
          void renderSettingsView(this.pageSlot, this.authStatus, this.sessionManager, () => {
            void this.start();
          });
        }
        break;
    }
  }

  private syncNavBadges(): void {
    const countEl = this.root.querySelector("#nav-term-count");
    if (countEl) {
      countEl.textContent = String(this.sessionManager.getSessions().length);
    }
  }

  private async syncVaultBadge(): Promise<void> {
    const dot = this.root.querySelector("#sidebar-vault-dot");
    const txt = this.root.querySelector("#sidebar-vault-text");
    if (!dot || !txt) return;
    const st = await vault.getStatus();
    dot.className = `status-dot ${st.unlocked ? "connected" : st.initialized ? "connecting" : ""}`;
    txt.textContent = st.unlocked ? "Vault Unlocked" : st.initialized ? "Vault Locked" : "Setup Vault";
  }

  /**
   * Adapts viewport height dynamically to iOS Safari / PWA virtual keyboard show/hide
   * via the Visual Viewport API so the terminal and extra-keys toolbar never get occluded.
   */
  private setupViewportController(): void {
    const updateViewport = () => {
      const vv = window.visualViewport;
      if (vv) {
        document.documentElement.style.setProperty("--vvh", `${Math.round(vv.height)}px`);
        const keyboardLikelyOpen = window.innerHeight - vv.height > 120;
        document.documentElement.classList.toggle("keyboard-open", keyboardLikelyOpen);
        window.scrollTo(0, 0);
      } else {
        document.documentElement.style.setProperty("--vvh", `${window.innerHeight}px`);
      }
      requestAnimationFrame(() => this.sessionManager.fitActive());
    };

    updateViewport();
    window.addEventListener("resize", updateViewport);
    window.visualViewport?.addEventListener("resize", updateViewport);
    window.visualViewport?.addEventListener("scroll", updateViewport);
  }
}
