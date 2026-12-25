import { base64ToBytes, bytesToBase64 } from "../crypto/ssh-wire";

export interface PublicKeyOffer {
  id: string;
  key_type: string;
  public_key_b64: string;
}

export interface JumpHopSpec {
  host: string;
  port: number;
  username: string;
  public_keys?: PublicKeyOffer[];
}

export interface ConnectParams {
  host: string;
  port: number;
  username: string;
  cols: number;
  rows: number;
  term?: string;
  public_keys?: PublicKeyOffer[];
  jump_hosts?: JumpHopSpec[];
  keepalive_sec?: number;
  allow_prompt: boolean;
}

export interface HostKeyCheckEvent {
  requestId: string;
  host: string;
  port: number;
  keyType: string;
  fingerprintSha256: string;
  publicKeyB64: string;
  isJump: boolean;
  hopIndex: number;
}

export interface SignRequestEvent {
  requestId: string;
  keyId: string;
  algorithm: string;
  data: Uint8Array;
  host: string;
  isJump: boolean;
}

export interface AuthPromptEvent {
  requestId: string;
  kind: "password" | "keyboard_interactive";
  host: string;
  port: number;
  username: string;
  instruction?: string;
  prompts: { question: string; echo: boolean }[];
  isJump: boolean;
}

export interface SFTPEntry {
  name: string;
  path: string;
  size: number;
  mode: string;
  is_dir: boolean;
  is_link: boolean;
  mod_time: number;
}

export interface SFTPResponse {
  ok: boolean;
  error?: string;
  path?: string;
  upload_id?: string;
  entries?: SFTPEntry[];
  entry?: SFTPEntry;
  data_b64?: string;
  eof?: boolean;
  size?: number;
}

export interface SSHWSHandlers {
  onStatus: (state: string, message: string, hop?: string) => void;
  onData: (chunk: Uint8Array) => void;
  onHostKeyCheck: (ev: HostKeyCheckEvent) => Promise<boolean>;
  onSignRequest: (ev: SignRequestEvent) => Promise<{ format: string; signature: Uint8Array }>;
  onAuthPrompt: (ev: AuthPromptEvent) => Promise<{ answers: string[]; cancelled?: boolean }>;
  onError: (message: string, fatal: boolean) => void;
  onClose: (reason: string) => void;
}

const CHANNEL_TERMINAL = 0x00;

export class SSHWSClient {
  private ws: WebSocket | null = null;
  private sftpPending = new Map<string, (res: SFTPResponse) => void>();
  private reqCounter = 0;
  private closed = false;
  private pingTimer: number | null = null;

  constructor(private readonly handlers: SSHWSHandlers) {}

  connect(params: ConnectParams): void {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/ws/ssh`;
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    this.ws = ws;

    ws.onopen = () => {
      this.sendJSON({ type: "connect", connect: params });
      this.pingTimer = window.setInterval(() => {
        if (this.ws?.readyState === WebSocket.OPEN) {
          this.sendJSON({ type: "ping", ts: Date.now() });
        }
      }, 25_000);
    };

    ws.onmessage = async (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        const bytes = new Uint8Array(ev.data);
        if (bytes.length > 1 && bytes[0] === CHANNEL_TERMINAL) {
          this.handlers.onData(bytes.subarray(1));
        }
        return;
      }
      if (typeof ev.data !== "string") return;

      let msg: any;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }

      switch (msg.type) {
        case "status":
          this.handlers.onStatus(msg.state ?? "", msg.message ?? "", msg.hop);
          break;

        case "error":
          this.handlers.onError(msg.message ?? "SSH error", !!msg.fatal);
          break;

        case "host_key_check": {
          try {
            const accept = await this.handlers.onHostKeyCheck({
              requestId: msg.request_id,
              host: msg.host,
              port: msg.port,
              keyType: msg.key_type,
              fingerprintSha256: msg.fingerprint_sha256,
              publicKeyB64: msg.public_key_b64,
              isJump: !!msg.is_jump,
              hopIndex: msg.hop_index ?? -1,
            });
            this.sendJSON({
              type: "host_key_response",
              request_id: msg.request_id,
              accept,
            });
          } catch {
            this.sendJSON({
              type: "host_key_response",
              request_id: msg.request_id,
              accept: false,
            });
          }
          break;
        }

        case "sign_request": {
          try {
            const res = await this.handlers.onSignRequest({
              requestId: msg.request_id,
              keyId: msg.key_id,
              algorithm: msg.algorithm,
              data: base64ToBytes(msg.data_b64),
              host: msg.host,
              isJump: !!msg.is_jump,
            });
            this.sendJSON({
              type: "sign_response",
              request_id: msg.request_id,
              format: res.format,
              signature_b64: bytesToBase64(res.signature),
            });
          } catch (err) {
            this.sendJSON({
              type: "sign_response",
              request_id: msg.request_id,
              error: err instanceof Error ? err.message : "Client signing failed",
            });
          }
          break;
        }

        case "auth_prompt": {
          try {
            const res = await this.handlers.onAuthPrompt({
              requestId: msg.request_id,
              kind: msg.kind,
              host: msg.host,
              port: msg.port,
              username: msg.username,
              instruction: msg.instruction,
              prompts: msg.prompts ?? [],
              isJump: !!msg.is_jump,
            });
            this.sendJSON({
              type: "auth_prompt_response",
              request_id: msg.request_id,
              answers: res.answers,
              cancelled: !!res.cancelled,
            });
          } catch {
            this.sendJSON({
              type: "auth_prompt_response",
              request_id: msg.request_id,
              cancelled: true,
            });
          }
          break;
        }

        case "sftp_res": {
          const cb = this.sftpPending.get(msg.request_id);
          if (cb) {
            this.sftpPending.delete(msg.request_id);
            cb(msg.sftp ?? { ok: false, error: "Empty SFTP response" });
          }
          break;
        }
      }
    };

    ws.onerror = () => {
      if (!this.closed) {
        this.handlers.onError("WebSocket connection error", false);
      }
    };

    ws.onclose = (ev) => {
      this.cleanup();
      this.handlers.onClose(ev.reason || (ev.code === 1000 ? "Disconnected" : `Connection closed (${ev.code})`));
    };
  }

  sendTerminalInput(textOrBytes: string | Uint8Array): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    const payload = typeof textOrBytes === "string" ? new TextEncoder().encode(textOrBytes) : textOrBytes;
    const frame = new Uint8Array(1 + payload.length);
    frame[0] = CHANNEL_TERMINAL;
    frame.set(payload, 1);
    this.ws.send(frame);
  }

  resize(cols: number, rows: number): void {
    this.sendJSON({ type: "resize", cols, rows });
  }

  async sftpCall(req: Record<string, unknown>): Promise<SFTPResponse> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return { ok: false, error: "SSH connection is closed" };
    }
    const requestId = `sftp_${++this.reqCounter}_${Date.now().toString(36)}`;
    return new Promise((resolve) => {
      const timer = window.setTimeout(() => {
        if (this.sftpPending.delete(requestId)) {
          resolve({ ok: false, error: "SFTP request timed out" });
        }
      }, 30_000);
      this.sftpPending.set(requestId, (res) => {
        clearTimeout(timer);
        resolve(res);
      });
      this.sendJSON({ type: "sftp_req", request_id: requestId, sftp: req });
    });
  }

  disconnect(): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.sendJSON({ type: "disconnect" });
      this.ws.close(1000, "Client disconnect");
    }
    this.cleanup();
  }

  private sendJSON(obj: unknown): void {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(obj));
    }
  }

  private cleanup(): void {
    this.closed = true;
    if (this.pingTimer !== null) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
    for (const [, cb] of this.sftpPending) {
      cb({ ok: false, error: "Connection closed" });
    }
    this.sftpPending.clear();
  }
}
