import type { SSHKeyType } from "../crypto/key-parser";

export interface WrappedKeySlot {
  ivB64: string;
  ciphertextB64: string;
}

export interface PassphraseSlot extends WrappedKeySlot {
  saltB64: string;
  iterations: number;
}

export interface PasskeySlot extends WrappedKeySlot {
  credentialIdB64: string;
  prfSaltB64: string;
  createdAt: number;
  label: string;
}

export interface VaultMetaRecord {
  id: "primary";
  version: 1;
  createdAt: number;
  passphraseSlot?: PassphraseSlot;
  passkeySlot?: PasskeySlot;
  canary: WrappedKeySlot; // encrypts fixed marker string to confirm valid MVK
}

export interface StoredKeyRecord {
  id: string;
  name: string;
  keyType: SSHKeyType;
  fingerprint: string;
  publicKeyB64: string;
  authorizedKey: string;
  comment: string;
  createdAt: number;
  encryptedMaterial: WrappedKeySlot;
}

export interface JumpHostInline {
  host: string;
  port: number;
  username: string;
  keyId?: string;
}

export interface HostProfile {
  id: string;
  label: string;
  host: string;
  port: number;
  username: string;
  keyId?: string;
  jumpProfileId?: string; // Reference another saved HostProfile as ProxyJump
  jumpInline?: JumpHostInline; // Or inline jump host
  keepaliveSec?: number;
  accent?: string;
  createdAt: number;
  lastUsedAt?: number;
}

export interface KnownHostRecord {
  hostPort: string; // e.g. "server.example.com:22"
  host: string;
  port: number;
  keyType: string;
  fingerprint: string;
  publicKeyB64: string;
  trustedAt: number;
}

export interface AppSettings {
  id: "settings";
  fontSize: number;
  theme: "obsidian" | "slate" | "nordic" | "amber";
  autoLockMinutes: number; // 0 = never
  keepaliveSec: number;
  bellSound: boolean;
  cursorBlink: boolean;
}

export const DEFAULT_SETTINGS: AppSettings = {
  id: "settings",
  fontSize: 14,
  theme: "obsidian",
  autoLockMinutes: 30,
  keepaliveSec: 30,
  bellSound: false,
  cursorBlink: true,
};

const DB_NAME = "pwa-ssh-proxy-v1";
const DB_VERSION = 1;

type StoreName = "vault_meta" | "keys" | "hosts" | "known_hosts" | "settings";

export interface StorageBackend {
  get<T>(store: StoreName, key: string): Promise<T | undefined>;
  getAll<T>(store: StoreName): Promise<T[]>;
  put<T>(store: StoreName, value: T): Promise<void>;
  delete(store: StoreName, key: string): Promise<void>;
  clear(store: StoreName): Promise<void>;
}

class IndexedDBBackend implements StorageBackend {
  private dbPromise: Promise<IDBDatabase> | null = null;

  private open(): Promise<IDBDatabase> {
    if (this.dbPromise) return this.dbPromise;
    this.dbPromise = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains("vault_meta")) {
          db.createObjectStore("vault_meta", { keyPath: "id" });
        }
        if (!db.objectStoreNames.contains("keys")) {
          db.createObjectStore("keys", { keyPath: "id" });
        }
        if (!db.objectStoreNames.contains("hosts")) {
          db.createObjectStore("hosts", { keyPath: "id" });
        }
        if (!db.objectStoreNames.contains("known_hosts")) {
          db.createObjectStore("known_hosts", { keyPath: "hostPort" });
        }
        if (!db.objectStoreNames.contains("settings")) {
          db.createObjectStore("settings", { keyPath: "id" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("Failed to open IndexedDB"));
    });
    return this.dbPromise;
  }

  async get<T>(store: StoreName, key: string): Promise<T | undefined> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readonly");
      const req = tx.objectStore(store).get(key);
      req.onsuccess = () => resolve(req.result as T | undefined);
      req.onerror = () => reject(req.error);
    });
  }

  async getAll<T>(store: StoreName): Promise<T[]> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readonly");
      const req = tx.objectStore(store).getAll();
      req.onsuccess = () => resolve((req.result as T[]) ?? []);
      req.onerror = () => reject(req.error);
    });
  }

  async put<T>(store: StoreName, value: T): Promise<void> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).put(value);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async delete(store: StoreName, key: string): Promise<void> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async clear(store: StoreName): Promise<void> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, "readwrite");
      tx.objectStore(store).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }
}

/**
 * In-memory StorageBackend used for automated tests outside browsers.
 */
export class MemoryStorageBackend implements StorageBackend {
  private stores: Record<StoreName, Map<string, unknown>> = {
    vault_meta: new Map(),
    keys: new Map(),
    hosts: new Map(),
    known_hosts: new Map(),
    settings: new Map(),
  };

  private keyFor(store: StoreName, val: any): string {
    if (store === "known_hosts") return val.hostPort;
    return val.id;
  }

  async get<T>(store: StoreName, key: string): Promise<T | undefined> {
    return this.stores[store].get(key) as T | undefined;
  }

  async getAll<T>(store: StoreName): Promise<T[]> {
    return Array.from(this.stores[store].values()) as T[];
  }

  async put<T>(store: StoreName, value: T): Promise<void> {
    this.stores[store].set(this.keyFor(store, value), structuredClone(value));
  }

  async delete(store: StoreName, key: string): Promise<void> {
    this.stores[store].delete(key);
  }

  async clear(store: StoreName): Promise<void> {
    this.stores[store].clear();
  }
}

export const db: StorageBackend =
  typeof indexedDB !== "undefined" ? new IndexedDBBackend() : new MemoryStorageBackend();

export async function getSettings(storage: StorageBackend = db): Promise<AppSettings> {
  const saved = await storage.get<AppSettings>("settings", "settings");
  return { ...DEFAULT_SETTINGS, ...saved };
}

export async function saveSettings(
  patch: Partial<AppSettings>,
  storage: StorageBackend = db,
): Promise<AppSettings> {
  const merged = { ...(await getSettings(storage)), ...patch, id: "settings" as const };
  await storage.put("settings", merged);
  return merged;
}

export async function listHosts(storage: StorageBackend = db): Promise<HostProfile[]> {
  const list = await storage.getAll<HostProfile>("hosts");
  return list.sort((a, b) => (b.lastUsedAt ?? b.createdAt) - (a.lastUsedAt ?? a.createdAt));
}

export async function saveHost(profile: HostProfile, storage: StorageBackend = db): Promise<void> {
  await storage.put("hosts", profile);
}

export async function deleteHost(id: string, storage: StorageBackend = db): Promise<void> {
  await storage.delete("hosts", id);
}

export async function getKnownHost(
  host: string,
  port: number,
  storage: StorageBackend = db,
): Promise<KnownHostRecord | undefined> {
  return storage.get<KnownHostRecord>("known_hosts", `${host.toLowerCase()}:${port}`);
}

export async function listKnownHosts(storage: StorageBackend = db): Promise<KnownHostRecord[]> {
  const list = await storage.getAll<KnownHostRecord>("known_hosts");
  return list.sort((a, b) => b.trustedAt - a.trustedAt);
}

export async function trustKnownHost(
  host: string,
  port: number,
  keyType: string,
  fingerprint: string,
  publicKeyB64: string,
  storage: StorageBackend = db,
): Promise<void> {
  const rec: KnownHostRecord = {
    hostPort: `${host.toLowerCase()}:${port}`,
    host,
    port,
    keyType,
    fingerprint,
    publicKeyB64,
    trustedAt: Date.now(),
  };
  await storage.put("known_hosts", rec);
}

export async function removeKnownHost(hostPort: string, storage: StorageBackend = db): Promise<void> {
  await storage.delete("known_hosts", hostPort);
}
