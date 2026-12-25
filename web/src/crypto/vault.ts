import {
  db,
  type PasskeySlot,
  type PassphraseSlot,
  type StorageBackend,
  type StoredKeyRecord,
  type VaultMetaRecord,
  type WrappedKeySlot,
} from "../storage/db";
import type { KeyMaterial, ParsedSSHKey } from "./key-parser";
import { base64ToBytes, bytesToBase64 } from "./ssh-wire";

const VAULT_CANARY = "pwa-ssh-proxy:vault-ok:v1";
const PBKDF2_ITERATIONS = 600_000;

export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  hasPassphrase: boolean;
  hasPasskey: boolean;
  passkeySupported: boolean;
  passkeyLabel?: string;
}

/**
 * Encrypted local SSH Key Vault.
 *
 * All SSH private keys are encrypted at rest in IndexedDB with a random 256-bit AES-GCM
 * Master Vault Key (MVK). The MVK can be wrapped by:
 *   1. An iOS Passkey stored in iOS Keychain / iCloud Keychain (Face ID / Touch ID via WebAuthn PRF)
 *   2. A master passphrase (PBKDF2-SHA256, seamlessly autofilled via iOS Keychain Passwords)
 *
 * Raw SSH private keys never leave the device.
 */
export class KeyVault {
  private mvk: CryptoKey | null = null;
  private mvkRaw: Uint8Array | null = null;
  private lockTimer: number | null = null;
  private listeners = new Set<() => void>();

  constructor(private readonly storage: StorageBackend = db) {}

  subscribe(fn: () => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private notify(): void {
    for (const fn of this.listeners) fn();
  }

  static isWebAuthnSupported(): boolean {
    return (
      typeof window !== "undefined" &&
      typeof window.PublicKeyCredential !== "undefined" &&
      typeof navigator !== "undefined" &&
      typeof navigator.credentials !== "undefined" &&
      window.isSecureContext
    );
  }

  isUnlocked(): boolean {
    return this.mvk !== null;
  }

  async getStatus(): Promise<VaultStatus> {
    const meta = await this.storage.get<VaultMetaRecord>("vault_meta", "primary");
    return {
      initialized: !!meta,
      unlocked: this.mvk !== null,
      hasPassphrase: !!meta?.passphraseSlot,
      hasPasskey: !!meta?.passkeySlot,
      passkeySupported: KeyVault.isWebAuthnSupported(),
      passkeyLabel: meta?.passkeySlot?.label,
    };
  }

  scheduleAutoLock(minutes: number): void {
    if (this.lockTimer !== null) {
      clearTimeout(this.lockTimer);
      this.lockTimer = null;
    }
    if (minutes > 0 && this.mvk !== null && typeof window !== "undefined") {
      this.lockTimer = window.setTimeout(() => {
        this.lock();
      }, minutes * 60_000);
    }
  }

  lock(): void {
    if (this.mvkRaw) {
      this.mvkRaw.fill(0);
      this.mvkRaw = null;
    }
    this.mvk = null;
    if (this.lockTimer !== null) {
      clearTimeout(this.lockTimer);
      this.lockTimer = null;
    }
    this.notify();
  }

  /**
   * Initializes a brand new vault unlocked by a passphrase (and optionally enrolls Face ID / Passkey right after).
   */
  async initWithPassphrase(passphrase: string, iterations = PBKDF2_ITERATIONS): Promise<void> {
    if (passphrase.length < 6) {
      throw new Error("Vault passphrase must be at least 6 characters");
    }
    const rawMVK = randomBytes(32);
    const mvk = await importAESKey(rawMVK);
    const slot = await wrapWithPassphrase(rawMVK, passphrase, iterations);
    const canary = await encryptBytes(mvk, new TextEncoder().encode(VAULT_CANARY), "canary");

    const meta: VaultMetaRecord = {
      id: "primary",
      version: 1,
      createdAt: Date.now(),
      passphraseSlot: slot,
      canary,
    };
    await this.storage.put("vault_meta", meta);
    this.mvk = mvk;
    this.mvkRaw = rawMVK;
    this.notify();
  }

  /**
   * Initializes a brand new vault directly with an iOS Keychain / Face ID Passkey (WebAuthn PRF).
   */
  async initWithPasskey(label = "iOS Keychain Passkey"): Promise<void> {
    const rawMVK = randomBytes(32);
    const mvk = await importAESKey(rawMVK);
    const passkeySlot = await createAndWrapWithPasskey(rawMVK, label);
    const canary = await encryptBytes(mvk, new TextEncoder().encode(VAULT_CANARY), "canary");

    const meta: VaultMetaRecord = {
      id: "primary",
      version: 1,
      createdAt: Date.now(),
      passkeySlot,
      canary,
    };
    await this.storage.put("vault_meta", meta);
    this.mvk = mvk;
    this.mvkRaw = rawMVK;
    this.notify();
  }

  /**
   * Enrolls (or replaces) an iOS Keychain Passkey (Face ID / Touch ID via WebAuthn PRF) on an already unlocked vault.
   */
  async enrollPasskey(label = "iOS Keychain Passkey"): Promise<void> {
    if (!this.mvkRaw) {
      throw new Error("Unlock the vault before enrolling a Passkey");
    }
    const meta = await this.storage.get<VaultMetaRecord>("vault_meta", "primary");
    if (!meta) throw new Error("Vault not initialized");

    const passkeySlot = await createAndWrapWithPasskey(this.mvkRaw, label);
    meta.passkeySlot = passkeySlot;
    await this.storage.put("vault_meta", meta);
    this.notify();
  }

  /**
   * Adds or updates the backup passphrase slot on an already unlocked vault.
   */
  async setPassphrase(passphrase: string, iterations = PBKDF2_ITERATIONS): Promise<void> {
    if (!this.mvkRaw) {
      throw new Error("Unlock the vault before changing the passphrase");
    }
    if (passphrase.length < 6) {
      throw new Error("Vault passphrase must be at least 6 characters");
    }
    const meta = await this.storage.get<VaultMetaRecord>("vault_meta", "primary");
    if (!meta) throw new Error("Vault not initialized");

    meta.passphraseSlot = await wrapWithPassphrase(this.mvkRaw, passphrase, iterations);
    await this.storage.put("vault_meta", meta);
    this.notify();
  }

  async removePasskey(): Promise<void> {
    const meta = await this.storage.get<VaultMetaRecord>("vault_meta", "primary");
    if (!meta) return;
    if (!meta.passphraseSlot) {
      throw new Error("Set a backup passphrase before removing your Passkey");
    }
    delete meta.passkeySlot;
    await this.storage.put("vault_meta", meta);
    this.notify();
  }

  /**
   * Unlocks the vault using the passphrase.
   */
  async unlockWithPassphrase(passphrase: string): Promise<void> {
    const meta = await this.storage.get<VaultMetaRecord>("vault_meta", "primary");
    if (!meta?.passphraseSlot) {
      throw new Error("Passphrase unlock is not configured for this vault");
    }
    const kek = await derivePassphraseKEK(
      passphrase,
      base64ToBytes(meta.passphraseSlot.saltB64),
      meta.passphraseSlot.iterations,
    );
    let rawMVK: Uint8Array;
    try {
      rawMVK = await decryptBytes(kek, meta.passphraseSlot, "mvk-passphrase");
    } catch {
      throw new Error("Incorrect vault passphrase");
    }
    const mvk = await importAESKey(rawMVK);
    await verifyCanary(mvk, meta.canary);
    this.mvk = mvk;
    this.mvkRaw = rawMVK;
    this.notify();
  }

  /**
   * Unlocks the vault using the enrolled iOS Keychain Passkey (Face ID / Touch ID via WebAuthn PRF).
   */
  async unlockWithPasskey(): Promise<void> {
    const meta = await this.storage.get<VaultMetaRecord>("vault_meta", "primary");
    if (!meta?.passkeySlot) {
      throw new Error("Passkey unlock is not configured for this vault");
    }
    const prfSecret = await evalPasskeyPRF(
      base64ToBytes(meta.passkeySlot.credentialIdB64),
      base64ToBytes(meta.passkeySlot.prfSaltB64),
    );
    const kek = await derivePRFKEK(prfSecret);
    let rawMVK: Uint8Array;
    try {
      rawMVK = await decryptBytes(kek, meta.passkeySlot, "mvk-passkey");
    } catch {
      throw new Error("Passkey could not unwrap vault key");
    }
    const mvk = await importAESKey(rawMVK);
    await verifyCanary(mvk, meta.canary);
    this.mvk = mvk;
    this.mvkRaw = rawMVK;
    this.notify();
  }

  /**
   * Permanently wipes the vault and all stored encrypted keys (use if forgotten).
   */
  async resetVault(): Promise<void> {
    this.lock();
    await this.storage.clear("keys");
    await this.storage.clear("vault_meta");
    this.notify();
  }

  async listKeys(): Promise<StoredKeyRecord[]> {
    const all = await this.storage.getAll<StoredKeyRecord>("keys");
    return all.sort((a, b) => b.createdAt - a.createdAt);
  }

  async getKeyRecord(id: string): Promise<StoredKeyRecord | undefined> {
    return this.storage.get<StoredKeyRecord>("keys", id);
  }

  async saveKey(name: string, parsed: ParsedSSHKey): Promise<StoredKeyRecord> {
    if (!this.mvk) {
      throw new Error("Vault is locked");
    }
    const id = `key_${Date.now().toString(36)}_${bytesToBase64(randomBytes(6)).replace(/[^a-zA-Z0-9]/g, "")}`;
    const plaintext = new TextEncoder().encode(JSON.stringify(parsed.material));
    const encryptedMaterial = await encryptBytes(this.mvk, plaintext, `ssh-key:${id}`);
    const rec: StoredKeyRecord = {
      id,
      name: name.trim() || parsed.comment || `${parsed.keyType} key`,
      keyType: parsed.keyType,
      fingerprint: parsed.fingerprint,
      publicKeyB64: parsed.publicKeyB64,
      authorizedKey: parsed.authorizedKey,
      comment: parsed.comment,
      createdAt: Date.now(),
      encryptedMaterial,
    };
    await this.storage.put("keys", rec);
    this.notify();
    return rec;
  }

  async deleteKey(id: string): Promise<void> {
    await this.storage.delete("keys", id);
    this.notify();
  }

  async decryptKeyMaterial(id: string): Promise<KeyMaterial> {
    if (!this.mvk) {
      throw new Error("Key Vault is locked — unlock with Face ID / Passkey or passphrase first");
    }
    const rec = await this.storage.get<StoredKeyRecord>("keys", id);
    if (!rec) {
      throw new Error(`SSH key ${id} not found in local vault`);
    }
    const plain = await decryptBytes(this.mvk, rec.encryptedMaterial, `ssh-key:${id}`);
    return JSON.parse(new TextDecoder().decode(plain)) as KeyMaterial;
  }
}

export const vault = new KeyVault(db);

// --- WebCrypto & WebAuthn PRF internals ---

function randomBytes(len: number): Uint8Array {
  const b = new Uint8Array(len);
  crypto.getRandomValues(b);
  return b;
}

function toArrayBuffer(u8: Uint8Array): ArrayBuffer {
  const out = new ArrayBuffer(u8.byteLength);
  new Uint8Array(out).set(u8);
  return out;
}

async function importAESKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", toArrayBuffer(raw), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function encryptBytes(key: CryptoKey, data: Uint8Array, aad: string): Promise<WrappedKeySlot> {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(new TextEncoder().encode(aad)),
    },
    key,
    toArrayBuffer(data),
  );
  return {
    ivB64: bytesToBase64(iv),
    ciphertextB64: bytesToBase64(new Uint8Array(ct)),
  };
}

async function decryptBytes(key: CryptoKey, slot: WrappedKeySlot, aad: string): Promise<Uint8Array> {
  const iv = base64ToBytes(slot.ivB64);
  const ct = base64ToBytes(slot.ciphertextB64);
  const plain = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(new TextEncoder().encode(aad)),
    },
    key,
    toArrayBuffer(ct),
  );
  return new Uint8Array(plain);
}

async function verifyCanary(mvk: CryptoKey, canary: WrappedKeySlot): Promise<void> {
  const decoded = new TextDecoder().decode(await decryptBytes(mvk, canary, "canary"));
  if (decoded !== VAULT_CANARY) {
    throw new Error("Vault integrity check failed");
  }
}

async function derivePassphraseKEK(
  passphrase: string,
  salt: Uint8Array,
  iterations: number,
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(new TextEncoder().encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function wrapWithPassphrase(
  rawMVK: Uint8Array,
  passphrase: string,
  iterations: number,
): Promise<PassphraseSlot> {
  const salt = randomBytes(16);
  const kek = await derivePassphraseKEK(passphrase, salt, iterations);
  const wrapped = await encryptBytes(kek, rawMVK, "mvk-passphrase");
  return {
    ...wrapped,
    saltB64: bytesToBase64(salt),
    iterations,
  };
}

async function derivePRFKEK(prfSecret: Uint8Array): Promise<CryptoKey> {
  const hkdfKey = await crypto.subtle.importKey("raw", toArrayBuffer(prfSecret), "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(new TextEncoder().encode("pwa-ssh-proxy-prf-salt-v1")),
      info: toArrayBuffer(new TextEncoder().encode("mvk-wrap-aes-256-gcm")),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function createAndWrapWithPasskey(rawMVK: Uint8Array, label: string): Promise<PasskeySlot> {
  if (!KeyVault.isWebAuthnSupported()) {
    throw new Error("Passkeys require HTTPS (e.g. your Cloudflare Tunnel hostname) and WebAuthn support");
  }
  const rpId = window.location.hostname;
  const userId = randomBytes(16);
  const challenge = randomBytes(32);
  const prfSalt = randomBytes(32);

  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: "PWA SSH Proxy" },
      user: {
        id: toArrayBuffer(userId),
        name: `ssh-vault@${rpId}`,
        displayName: "SSH Key Vault",
      },
      challenge: toArrayBuffer(challenge),
      pubKeyCredParams: [
        { type: "public-key", alg: -7 }, // ES256
        { type: "public-key", alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        authenticatorAttachment: "platform",
        residentKey: "required",
        userVerification: "required",
      },
      timeout: 60_000,
      extensions: {
        prf: {
          eval: {
            first: toArrayBuffer(prfSalt),
          },
        },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error("Passkey creation was cancelled");
  }

  const credId = new Uint8Array(cred.rawId);
  const ext = cred.getClientExtensionResults() as {
    prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } };
  };

  let prfBytes: Uint8Array;
  if (ext?.prf?.results?.first) {
    prfBytes = new Uint8Array(ext.prf.results.first);
  } else if (ext?.prf?.enabled) {
    // Safari / iOS 18 returns prf.enabled=true on create() and emits results.first on get()
    prfBytes = await evalPasskeyPRF(credId, prfSalt);
  } else {
    throw new Error(
      "This browser/authenticator does not support WebAuthn PRF key derivation (requires iOS 18+ Safari/PWA or modern Chromium). Use a Vault Passphrase stored in iOS Keychain Passwords instead.",
    );
  }

  const kek = await derivePRFKEK(prfBytes);
  const wrapped = await encryptBytes(kek, rawMVK, "mvk-passkey");
  return {
    ...wrapped,
    credentialIdB64: bytesToBase64(credId),
    prfSaltB64: bytesToBase64(prfSalt),
    createdAt: Date.now(),
    label,
  };
}

async function evalPasskeyPRF(credId: Uint8Array, prfSalt: Uint8Array): Promise<Uint8Array> {
  const challenge = randomBytes(32);
  const assertion = (await navigator.credentials.get({
    publicKey: {
      rpId: window.location.hostname,
      challenge: toArrayBuffer(challenge),
      allowCredentials: [{ type: "public-key", id: toArrayBuffer(credId) }],
      userVerification: "required",
      timeout: 60_000,
      extensions: {
        prf: {
          eval: {
            first: toArrayBuffer(prfSalt),
          },
        },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error("Passkey authentication was cancelled");
  }
  const ext = assertion.getClientExtensionResults() as {
    prf?: { results?: { first?: ArrayBuffer } };
  };
  if (!ext?.prf?.results?.first) {
    throw new Error("Passkey did not return a PRF encryption key");
  }
  return new Uint8Array(ext.prf.results.first);
}
