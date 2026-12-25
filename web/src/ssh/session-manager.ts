import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { Terminal, type ITheme } from "@xterm/xterm";
import { signSSHChallenge } from "../crypto/signer";
import { vault } from "../crypto/vault";
import {
  getKnownHost,
  getSettings,
  listHosts,
  saveHost,
  trustKnownHost,
  type AppSettings,
  type HostProfile,
} from "../storage/db";
import {
  SSHWSClient,
  type AuthPromptEvent,
  type ConnectParams,
  type HostKeyCheckEvent,
  type JumpHopSpec,
  type PublicKeyOffer,
} from "./ws-client";

export type SessionState = "connecting" | "jumping" | "connected" | "closed" | "error";

export interface SessionLaunchSpec {
  title: string;
  host: string;
  port: number;
  username: string;
  keyId?: string;
  profileId?: string;
  jumpProfileId?: string;
  jumpInline?: { host: string; port: number; username: string; keyId?: string };
  keepaliveSec?: number;
}

export interface TerminalSession {
  id: string;
  spec: SessionLaunchSpec;
  state: SessionState;
  statusMessage: string;
  terminal: Terminal;
  fitAddon: FitAddon;
  searchAddon: SearchAddon;
  container: HTMLDivElement;
  client: SSHWSClient;
  createdAt: number;
  hasActivity: boolean;
}

export interface InteractivePrompts {
  confirmHostKey: (ev: HostKeyCheckEvent, existingFingerprint?: string) => Promise<"trust-save" | "trust-once" | "reject">;
  requestAuthPrompt: (ev: AuthPromptEvent) => Promise<{ answers: string[]; cancelled?: boolean }>;
  ensureVaultUnlocked: (reason: string) => Promise<boolean>;
}

export const TERMINAL_THEMES: Record<AppSettings["theme"], ITheme> = {
  obsidian: {
    background: "#0b0d10",
    foreground: "#e6edf3",
    cursor: "#34d399",
    cursorAccent: "#0b0d10",
    selectionBackground: "rgba(52, 211, 153, 0.25)",
    black: "#161b22",
    red: "#f87171",
    green: "#34d399",
    yellow: "#fbbf24",
    blue: "#60a5fa",
    magenta: "#f472b6",
    cyan: "#2dd4bf",
    white: "#d1d5db",
    brightBlack: "#4b5563",
    brightRed: "#fca5a5",
    brightGreen: "#6ee7b7",
    brightYellow: "#fcd34d",
    brightBlue: "#93c5fd",
    brightMagenta: "#f9a8d4",
    brightCyan: "#5eead4",
    brightWhite: "#f9fafb",
  },
  slate: {
    background: "#11161d",
    foreground: "#e2e8f0",
    cursor: "#38bdf8",
    cursorAccent: "#11161d",
    selectionBackground: "rgba(56, 189, 248, 0.25)",
    black: "#1e293b",
    red: "#fb7185",
    green: "#4ade80",
    yellow: "#facc15",
    blue: "#38bdf8",
    magenta: "#fb923c",
    cyan: "#22d3ee",
    white: "#cbd5e1",
    brightBlack: "#64748b",
    brightRed: "#fda4af",
    brightGreen: "#86efac",
    brightYellow: "#fde047",
    brightBlue: "#7dd3fc",
    brightMagenta: "#fdba74",
    brightCyan: "#67e8f9",
    brightWhite: "#f8fafc",
  },
  nordic: {
    background: "#181d26",
    foreground: "#eceff4",
    cursor: "#88c0d0",
    cursorAccent: "#181d26",
    selectionBackground: "rgba(136, 192, 208, 0.25)",
    black: "#2e3440",
    red: "#bf616a",
    green: "#a3be8c",
    yellow: "#ebcb8b",
    blue: "#81a1c1",
    magenta: "#d08770",
    cyan: "#88c0d0",
    white: "#e5e9f0",
    brightBlack: "#4c566a",
    brightRed: "#d06f79",
    brightGreen: "#b1d196",
    brightYellow: "#f0d399",
    brightBlue: "#8cafd2",
    brightMagenta: "#e09a82",
    brightCyan: "#97d1e0",
    brightWhite: "#eceff4",
  },
  amber: {
    background: "#0d0b08",
    foreground: "#f5deb3",
    cursor: "#f59e0b",
    cursorAccent: "#0d0b08",
    selectionBackground: "rgba(245, 158, 11, 0.28)",
    black: "#1c1710",
    red: "#ef4444",
    green: "#84cc16",
    yellow: "#f59e0b",
    blue: "#60a5fa",
    magenta: "#fb923c",
    cyan: "#14b8a6",
    white: "#e7d5b8",
    brightBlack: "#574a35",
    brightRed: "#f87171",
    brightGreen: "#a3e635",
    brightYellow: "#fbbf24",
    brightBlue: "#93c5fd",
    brightMagenta: "#fdba74",
    brightCyan: "#2dd4bf",
    brightWhite: "#fef3c7",
  },
};

export class SessionManager {
  private sessions: TerminalSession[] = [];
  private activeId: string | null = null;
  private listeners = new Set<() => void>();
  private ctrlArmed: "off" | "once" | "locked" = "off";
  private altArmed: "off" | "once" | "locked" = "off";

  constructor(private readonly prompts: InteractivePrompts) {}

  subscribe(fn: () => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private emit(): void {
    for (const fn of this.listeners) fn();
  }

  getSessions(): TerminalSession[] {
    return this.sessions;
  }

  getActive(): TerminalSession | null {
    return this.sessions.find((s) => s.id === this.activeId) ?? null;
  }

  getModifiers() {
    return { ctrl: this.ctrlArmed, alt: this.altArmed };
  }

  toggleModifier(mod: "ctrl" | "alt"): void {
    const cur = mod === "ctrl" ? this.ctrlArmed : this.altArmed;
    const next = cur === "off" ? "once" : cur === "once" ? "locked" : "off";
    if (mod === "ctrl") this.ctrlArmed = next;
    else this.altArmed = next;
    this.emit();
  }

  clearOneShotModifiers(): void {
    let changed = false;
    if (this.ctrlArmed === "once") {
      this.ctrlArmed = "off";
      changed = true;
    }
    if (this.altArmed === "once") {
      this.altArmed = "off";
      changed = true;
    }
    if (changed) this.emit();
  }

  setActive(id: string): void {
    if (this.activeId === id) return;
    this.activeId = id;
    const s = this.getActive();
    if (s) {
      s.hasActivity = false;
      requestAnimationFrame(() => {
        this.fitSession(s);
        s.terminal.focus();
      });
    }
    this.emit();
  }

  async openSession(spec: SessionLaunchSpec): Promise<TerminalSession> {
    const settings = await getSettings();
    const id = `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;

    const container = document.createElement("div");
    container.className = "xterm-slot";

    const terminal = new Terminal({
      cursorBlink: settings.cursorBlink,
      fontSize: settings.fontSize,
      fontFamily: '"JetBrains Mono", "SF Mono", Menlo, Monaco, Consolas, monospace',
      lineHeight: 1.22,
      scrollback: 5000,
      theme: TERMINAL_THEMES[settings.theme] ?? TERMINAL_THEMES.obsidian,
      allowProposedApi: true,
      macOptionIsMeta: true,
      convertEol: false,
    });

    const fitAddon = new FitAddon();
    const searchAddon = new SearchAddon();
    const webLinksAddon = new WebLinksAddon();
    terminal.loadAddon(fitAddon);
    terminal.loadAddon(searchAddon);
    terminal.loadAddon(webLinksAddon);

    const session: TerminalSession = {
      id,
      spec,
      state: "connecting",
      statusMessage: `Connecting to ${spec.username}@${spec.host}:${spec.port}...`,
      terminal,
      fitAddon,
      searchAddon,
      container,
      client: null as unknown as SSHWSClient,
      createdAt: Date.now(),
      hasActivity: false,
    };

    const client = new SSHWSClient({
      onStatus: (state, message) => {
        if (state === "jumping") session.state = "jumping";
        else if (state === "connecting") session.state = "connecting";
        else if (state === "connected") session.state = "connected";
        else if (state === "closed") session.state = "closed";
        session.statusMessage = message || state;
        if (state === "jumping" || state === "connecting") {
          terminal.writeln(`\x1b[38;5;244m• ${message}\x1b[0m`);
        } else if (state === "connected") {
          terminal.writeln(`\x1b[38;5;78m✓ ${message}\x1b[0m\r\n`);
          requestAnimationFrame(() => this.fitSession(session));
        } else if (state === "closed") {
          terminal.writeln(`\r\n\x1b[38;5;244m• ${message}\x1b[0m`);
        }
        this.emit();
      },
      onData: (chunk) => {
        terminal.write(chunk);
        if (this.activeId !== session.id) {
          session.hasActivity = true;
          this.emit();
        }
      },
      onHostKeyCheck: async (ev) => {
        const existing = await getKnownHost(ev.host, ev.port);
        if (existing && existing.publicKeyB64 === ev.publicKeyB64) {
          return true;
        }
        const decision = await this.prompts.confirmHostKey(ev, existing?.fingerprint);
        if (decision === "trust-save") {
          await trustKnownHost(ev.host, ev.port, ev.keyType, ev.fingerprintSha256, ev.publicKeyB64);
          return true;
        }
        return decision === "trust-once";
      },
      onSignRequest: async (ev) => {
        if (!vault.isUnlocked()) {
          const ok = await this.prompts.ensureVaultUnlocked(`Unlock key vault to sign SSH auth for ${ev.host}`);
          if (!ok) throw new Error("Key vault remains locked");
        }
        const material = await vault.decryptKeyMaterial(ev.keyId);
        return signSSHChallenge(material, ev.algorithm, ev.data);
      },
      onAuthPrompt: async (ev) => this.prompts.requestAuthPrompt(ev),
      onError: (message, fatal) => {
        terminal.writeln(`\r\n\x1b[38;5;203m✗ ${message}\x1b[0m`);
        if (fatal) {
          session.state = "error";
          session.statusMessage = message;
          this.emit();
        }
      },
      onClose: (reason) => {
        if (session.state !== "error" && session.state !== "closed") {
          session.state = "closed";
          session.statusMessage = reason;
          terminal.writeln(`\r\n\x1b[38;5;244m• ${reason}\x1b[0m`);
          this.emit();
        }
      },
    });

    session.client = client;

    // Intercept terminal key input so sticky mobile Ctrl/Alt modifiers work seamlessly with iOS soft keyboard!
    terminal.onData((data) => {
      const transformed = this.applyStickyModifiers(data);
      client.sendTerminalInput(transformed);
    });

    this.sessions.push(session);
    this.activeId = id;
    this.emit();

    // Update lastUsedAt if launched from saved host profile
    if (spec.profileId) {
      const hosts = await listHosts();
      const found = hosts.find((h) => h.id === spec.profileId);
      if (found) {
        found.lastUsedAt = Date.now();
        await saveHost(found);
      }
    }

    // Build public key offers + jump host chain
    const allKeys = await vault.listKeys();
    const offerKeys = (keyId?: string): PublicKeyOffer[] => {
      const subset = keyId ? allKeys.filter((k) => k.id === keyId) : allKeys;
      return subset.map((k) => ({
        id: k.id,
        key_type: k.keyType,
        public_key_b64: k.publicKeyB64,
      }));
    };

    const jumpHosts = await this.resolveJumpChain(spec, offerKeys);

    // Give the DOM a frame to mount the xterm container so initial cols/rows are accurate
    requestAnimationFrame(() => {
      if (!container.dataset.opened) {
        terminal.open(container);
        container.dataset.opened = "1";
      }
      try {
        fitAddon.fit();
      } catch {
        // ignore if hidden
      }
      const cols = Math.max(terminal.cols || 80, 20);
      const rows = Math.max(terminal.rows || 24, 10);

      const params: ConnectParams = {
        host: spec.host,
        port: spec.port,
        username: spec.username,
        cols,
        rows,
        term: "xterm-256color",
        public_keys: offerKeys(spec.keyId),
        jump_hosts: jumpHosts,
        keepalive_sec: spec.keepaliveSec ?? settings.keepaliveSec,
        allow_prompt: true,
      };
      client.connect(params);
      terminal.focus();
    });

    return session;
  }

  private async resolveJumpChain(
    spec: SessionLaunchSpec,
    offerKeys: (keyId?: string) => PublicKeyOffer[],
  ): Promise<JumpHopSpec[]> {
    const hops: JumpHopSpec[] = [];
    if (spec.jumpInline?.host) {
      hops.push({
        host: spec.jumpInline.host,
        port: spec.jumpInline.port || 22,
        username: spec.jumpInline.username || spec.username,
        public_keys: offerKeys(spec.jumpInline.keyId ?? spec.keyId),
      });
      return hops;
    }
    if (!spec.jumpProfileId) return hops;

    const profiles = await listHosts();
    const byId = new Map<string, HostProfile>(profiles.map((p) => [p.id, p]));
    const visited = new Set<string>();
    const chain: HostProfile[] = [];
    let curId: string | undefined = spec.jumpProfileId;
    while (curId && !visited.has(curId) && chain.length < 5) {
      visited.add(curId);
      const p = byId.get(curId);
      if (!p) break;
      chain.unshift(p); // Outermost jump host first!
      curId = p.jumpProfileId;
    }
    for (const p of chain) {
      hops.push({
        host: p.host,
        port: p.port || 22,
        username: p.username,
        public_keys: offerKeys(p.keyId),
      });
    }
    return hops;
  }

  reconnectSession(id: string): void {
    const old = this.sessions.find((s) => s.id === id);
    if (!old) return;
    const spec = old.spec;
    this.closeSession(id);
    void this.openSession(spec);
  }

  closeSession(id: string): void {
    const idx = this.sessions.findIndex((s) => s.id === id);
    if (idx < 0) return;
    const [removed] = this.sessions.splice(idx, 1);
    removed.client.disconnect();
    removed.terminal.dispose();
    removed.container.remove();
    if (this.activeId === id) {
      this.activeId = this.sessions[Math.max(0, idx - 1)]?.id ?? null;
    }
    this.emit();
  }

  sendRawToActive(seq: string): void {
    const active = this.getActive();
    if (!active) return;
    active.client.sendTerminalInput(seq);
    active.terminal.focus();
  }

  fitActive(): void {
    const active = this.getActive();
    if (active) this.fitSession(active);
  }

  fitSession(session: TerminalSession): void {
    if (!session.container.isConnected) return;
    if (!session.container.dataset.opened) {
      session.terminal.open(session.container);
      session.container.dataset.opened = "1";
    }
    try {
      session.fitAddon.fit();
      if (session.terminal.cols > 0 && session.terminal.rows > 0) {
        session.client.resize(session.terminal.cols, session.terminal.rows);
      }
    } catch {
      // container may have zero size during view transition
    }
  }

  applySettingsToAll(settings: AppSettings): void {
    const theme = TERMINAL_THEMES[settings.theme] ?? TERMINAL_THEMES.obsidian;
    for (const s of this.sessions) {
      s.terminal.options.fontSize = settings.fontSize;
      s.terminal.options.cursorBlink = settings.cursorBlink;
      s.terminal.options.theme = theme;
      this.fitSession(s);
    }
  }

  private applyStickyModifiers(data: string): string {
    if (this.ctrlArmed === "off" && this.altArmed === "off") return data;
    let out = data;
    if (this.ctrlArmed !== "off" && data.length === 1) {
      const code = data.toUpperCase().charCodeAt(0);
      if (code >= 64 && code <= 95) {
        out = String.fromCharCode(code - 64);
      } else if (data === " ") {
        out = "\x00";
      }
    }
    if (this.altArmed !== "off") {
      out = "\x1b" + out;
    }
    this.clearOneShotModifiers();
    return out;
  }
}
