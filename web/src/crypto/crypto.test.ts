import { ed25519 } from "@noble/curves/ed25519";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  InvalidPassphraseError,
  PassphraseRequiredError,
  generateSSHKey,
  parsePrivateKeyPEM,
} from "./key-parser";
import { signSSHChallenge } from "./signer";
import {
  SSHReader,
  SSHWriter,
  base64ToBytes,
  computeFingerprintSHA256,
  renderRandomart,
} from "./ssh-wire";
import { KeyVault } from "./vault";
import { MemoryStorageBackend } from "../storage/db";
import { parseQuickTarget } from "../ui/hosts-view";

describe("SSH wire utilities", () => {
  it("encodes and decodes mpint with high bit set cleanly", () => {
    const num = new Uint8Array([0x80, 0x01, 0x02]);
    const buf = new SSHWriter().writeMpint(num).toBytes();
    const reader = new SSHReader(buf);
    const decoded = reader.readMpintUnsigned();
    expect(Array.from(decoded)).toEqual([0x80, 0x01, 0x02]);
  });

  it("renders OpenSSH-style randomart", async () => {
    const key = await generateSSHKey("ed25519", "test");
    const art = await renderRandomart(base64ToBytes(key.publicKeyB64), "ED25519");
    expect(art).toContain("[ED25519]");
    expect(art.split("\n").length).toBe(11);
  });
});

describe("SSH key generation, OpenSSH parsing (unencrypted + encrypted), and signing", () => {
  it("generates and signs Ed25519 and verifies signature", async () => {
    const k = await generateSSHKey("ed25519", "ios-test");
    expect(k.keyType).toBe("ssh-ed25519");
    expect(k.fingerprint.startsWith("SHA256:")).toBe(true);
    expect(k.authorizedKey.startsWith("ssh-ed25519 ")).toBe(true);

    const payload = new TextEncoder().encode("ssh-session-challenge-data");
    const res = await signSSHChallenge(k.material, "ssh-ed25519", payload);
    expect(res.format).toBe("ssh-ed25519");
    expect(res.signature.length).toBe(64);
    expect(k.material.kind).toBe("ed25519");
    if (k.material.kind === "ed25519") {
      expect(ed25519.verify(res.signature, payload, base64ToBytes(k.material.pubB64))).toBe(true);
    }
  });

  it("generates and signs ECDSA P-256 into SSH mpint(r)||mpint(s) format", async () => {
    const k = await generateSSHKey("ecdsa-p256", "ios-ecdsa");
    expect(k.keyType).toBe("ecdsa-sha2-nistp256");

    const payload = new TextEncoder().encode("ecdsa-challenge");
    const res = await signSSHChallenge(k.material, "ecdsa-sha2-nistp256", payload);
    expect(res.format).toBe("ecdsa-sha2-nistp256");

    // Verify SSH signature blob contains two valid mpints r and s
    const reader = new SSHReader(res.signature);
    const r = reader.readMpintUnsigned();
    const s = reader.readMpintUnsigned();
    expect(r.length).toBeGreaterThan(0);
    expect(r.length).toBeLessThanOrEqual(32);
    expect(s.length).toBeGreaterThan(0);
    expect(s.length).toBeLessThanOrEqual(32);
    expect(reader.remaining).toBe(0);
  });

  it("parses real ssh-keygen OpenSSH Ed25519 (encrypted & unencrypted), ECDSA, and RSA keys", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pwa-ssh-test-"));
    try {
      // 1. Encrypted Ed25519 OpenSSH key (bcrypt + aes256-ctr)
      const edPath = path.join(tmp, "id_ed25519");
      execFileSync("ssh-keygen", ["-t", "ed25519", "-N", "my-passphrase-123", "-C", "ed-test", "-f", edPath]);
      const edPem = fs.readFileSync(edPath, "utf8");
      const edPubFile = fs.readFileSync(edPath + ".pub", "utf8").trim();

      await expect(parsePrivateKeyPEM(edPem)).rejects.toBeInstanceOf(PassphraseRequiredError);
      await expect(parsePrivateKeyPEM(edPem, "wrong-pass")).rejects.toBeInstanceOf(InvalidPassphraseError);

      const parsedEd = await parsePrivateKeyPEM(edPem, "my-passphrase-123");
      expect(parsedEd.authorizedKey).toBe(edPubFile);

      // 2. Unencrypted RSA 2048 OpenSSH key + rsa-sha2-256 & rsa-sha2-512 signing
      const rsaPath = path.join(tmp, "id_rsa");
      execFileSync("ssh-keygen", ["-t", "rsa", "-b", "2048", "-N", "", "-C", "rsa-test", "-f", rsaPath]);
      const rsaPem = fs.readFileSync(rsaPath, "utf8");
      const rsaPubFile = fs.readFileSync(rsaPath + ".pub", "utf8").trim();
      const parsedRSA = await parsePrivateKeyPEM(rsaPem);
      expect(parsedRSA.authorizedKey).toBe(rsaPubFile);

      const sig256 = await signSSHChallenge(parsedRSA.material, "rsa-sha2-256", new Uint8Array([1, 2, 3, 4]));
      expect(sig256.format).toBe("rsa-sha2-256");
      expect(sig256.signature.length).toBe(256);

      const sig512 = await signSSHChallenge(parsedRSA.material, "rsa-sha2-512", new Uint8Array([1, 2, 3, 4]));
      expect(sig512.format).toBe("rsa-sha2-512");
      expect(sig512.signature.length).toBe(256);

      // 3. ECDSA P-256 OpenSSH key
      const ecPath = path.join(tmp, "id_ecdsa");
      execFileSync("ssh-keygen", ["-t", "ecdsa", "-b", "256", "-N", "", "-C", "ec-test", "-f", ecPath]);
      const ecPem = fs.readFileSync(ecPath, "utf8");
      const ecPubFile = fs.readFileSync(ecPath + ".pub", "utf8").trim();
      const parsedEC = await parsePrivateKeyPEM(ecPem);
      expect(parsedEC.authorizedKey).toBe(ecPubFile);

      // Verify SHA-256 fingerprint matches ssh-keygen -lf output
      const fpOut = execFileSync("ssh-keygen", ["-lf", ecPath + ".pub"], { encoding: "utf8" });
      const expectedFp = fpOut.split(/\s+/)[1];
      const computedFp = await computeFingerprintSHA256(base64ToBytes(parsedEC.publicKeyB64));
      expect(computedFp).toBe(expectedFp);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("Encrypted KeyVault", () => {
  it("encrypts, locks, unlocks, and decrypts SSH keys cleanly", async () => {
    const store = new MemoryStorageBackend();
    const kv = new KeyVault(store);

    expect((await kv.getStatus()).initialized).toBe(false);
    await kv.initWithPassphrase("correct-horse-battery", 10_000);
    expect(kv.isUnlocked()).toBe(true);

    const generated = await generateSSHKey("ed25519", "vault-test");
    const saved = await kv.saveKey("My Laptop Key", generated);
    expect(saved.fingerprint).toBe(generated.fingerprint);

    const decrypted1 = await kv.decryptKeyMaterial(saved.id);
    expect(decrypted1).toEqual(generated.material);

    // Lock clears key material access
    kv.lock();
    expect(kv.isUnlocked()).toBe(false);
    await expect(kv.decryptKeyMaterial(saved.id)).rejects.toThrow();

    // Wrong passphrase fails
    await expect(kv.unlockWithPassphrase("wrong-passphrase")).rejects.toThrow();

    // Correct passphrase unlocks and decrypts identically
    await kv.unlockWithPassphrase("correct-horse-battery");
    const decrypted2 = await kv.decryptKeyMaterial(saved.id);
    expect(decrypted2).toEqual(generated.material);
  });
});

describe("Quick Connect parser", () => {
  it("parses user@host, custom ports, default user, and IPv6", () => {
    expect(parseQuickTarget("alice@prod.example.com")).toEqual({
      username: "alice",
      host: "prod.example.com",
      port: 22,
    });
    expect(parseQuickTarget("ubuntu@10.0.0.5:2222")).toEqual({
      username: "ubuntu",
      host: "10.0.0.5",
      port: 2222,
    });
    expect(parseQuickTarget("devbox.local")).toEqual({
      username: "root",
      host: "devbox.local",
      port: 22,
    });
    expect(parseQuickTarget("admin@[2001:db8::1]:2200")).toEqual({
      username: "admin",
      host: "2001:db8::1",
      port: 2200,
    });
  });
});
