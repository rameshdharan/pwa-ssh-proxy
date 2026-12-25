import { ed25519 } from "@noble/curves/ed25519";
import bcryptPbkdf from "bcrypt-pbkdf";
import {
  SSHReader,
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  computeFingerprintSHA256,
  concatBytes,
  encodeECDSAPublicKey,
  encodeEd25519PublicKey,
  encodeRSAPublicKey,
  formatAuthorizedKey,
} from "./ssh-wire";

export type SSHKeyType =
  | "ssh-ed25519"
  | "ecdsa-sha2-nistp256"
  | "ecdsa-sha2-nistp384"
  | "ecdsa-sha2-nistp521"
  | "ssh-rsa";

export type KeyMaterial =
  | {
      kind: "ed25519";
      seedB64: string; // 32-byte private seed
      pubB64: string; // 32-byte public key
    }
  | {
      kind: "ecdsa";
      curve: "nistp256" | "nistp384" | "nistp521";
      jwk: JsonWebKey;
    }
  | {
      kind: "rsa";
      jwk: JsonWebKey;
    };

export interface ParsedSSHKey {
  keyType: SSHKeyType;
  publicKeyB64: string; // SSH wire-format public key blob (base64)
  authorizedKey: string;
  fingerprint: string;
  comment: string;
  material: KeyMaterial;
}

export class PassphraseRequiredError extends Error {
  constructor(message = "Private key is encrypted; passphrase required") {
    super(message);
    this.name = "PassphraseRequiredError";
  }
}

export class InvalidPassphraseError extends Error {
  constructor(message = "Incorrect passphrase for private key") {
    super(message);
    this.name = "InvalidPassphraseError";
  }
}

/**
 * Generates a fresh Ed25519 or ECDSA P-256 SSH keypair directly in the browser.
 */
export async function generateSSHKey(
  kind: "ed25519" | "ecdsa-p256",
  comment = "pwa-ssh-proxy",
): Promise<ParsedSSHKey> {
  if (kind === "ed25519") {
    const seed = new Uint8Array(32);
    crypto.getRandomValues(seed);
    const pub = ed25519.getPublicKey(seed);
    const pubBlob = encodeEd25519PublicKey(pub);
    const fingerprint = await computeFingerprintSHA256(pubBlob);
    return {
      keyType: "ssh-ed25519",
      publicKeyB64: bytesToBase64(pubBlob),
      authorizedKey: formatAuthorizedKey("ssh-ed25519", pubBlob, comment),
      fingerprint,
      comment,
      material: {
        kind: "ed25519",
        seedB64: bytesToBase64(seed),
        pubB64: bytesToBase64(pub),
      },
    };
  }

  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const x = base64UrlToFixedBytes(jwk.x!, 32);
  const y = base64UrlToFixedBytes(jwk.y!, 32);
  const uncompressed = concatBytes(new Uint8Array([0x04]), x, y);
  const pubBlob = encodeECDSAPublicKey("nistp256", uncompressed);
  const fingerprint = await computeFingerprintSHA256(pubBlob);
  return {
    keyType: "ecdsa-sha2-nistp256",
    publicKeyB64: bytesToBase64(pubBlob),
    authorizedKey: formatAuthorizedKey("ecdsa-sha2-nistp256", pubBlob, comment),
    fingerprint,
    comment,
    material: {
      kind: "ecdsa",
      curve: "nistp256",
      jwk,
    },
  };
}

/**
 * Parses an SSH private key in OpenSSH (encrypted or unencrypted), PKCS#8, PKCS#1 RSA, or SEC1 EC PEM format.
 */
export async function parsePrivateKeyPEM(pemText: string, passphrase?: string): Promise<ParsedSSHKey> {
  const trimmed = pemText.trim();
  const match = trimmed.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);
  if (!match) {
    throw new Error("Invalid PEM format: missing BEGIN/END markers");
  }
  const label = match[1].trim();
  const body = match[2];

  if (body.includes("Proc-Type:") && body.includes("ENCRYPTED")) {
    throw new Error(
      "Legacy PEM Proc-Type encrypted keys are not supported directly; convert with `ssh-keygen -p -o -f <key>` to OpenSSH format.",
    );
  }

  const der = base64ToBytes(body);

  switch (label) {
    case "OPENSSH PRIVATE KEY":
      return parseOpenSSHPrivateKey(der, passphrase);
    case "PRIVATE KEY":
      return parsePKCS8PrivateKey(der);
    case "RSA PRIVATE KEY":
      return parsePKCS1RSAPrivateKey(der);
    case "EC PRIVATE KEY":
      return parseSEC1ECPrivateKey(der);
    case "ENCRYPTED PRIVATE KEY":
      throw new Error("Encrypted PKCS#8 keys are not supported; convert to OpenSSH format with ssh-keygen.");
    default:
      throw new Error(`Unsupported private key header: BEGIN ${label}`);
  }
}

const OPENSSH_AUTH_MAGIC = "openssh-key-v1\0";

async function parseOpenSSHPrivateKey(raw: Uint8Array, passphrase?: string): Promise<ParsedSSHKey> {
  const magic = new TextDecoder().decode(raw.subarray(0, OPENSSH_AUTH_MAGIC.length));
  if (magic !== OPENSSH_AUTH_MAGIC) {
    throw new Error("Invalid OpenSSH private key magic header");
  }
  const reader = new SSHReader(raw.subarray(OPENSSH_AUTH_MAGIC.length));
  const cipherName = reader.readString();
  const kdfName = reader.readString();
  const kdfOptions = reader.readBytes();
  const numKeys = reader.readUint32();
  if (numKeys !== 1) {
    throw new Error(`Expected 1 key in OpenSSH file, found ${numKeys}`);
  }
  const _pubKeyBlob = reader.readBytes();
  let privBlock = reader.readBytes();

  if (cipherName !== "none") {
    if (!passphrase) {
      throw new PassphraseRequiredError();
    }
    privBlock = await decryptOpenSSHPrivateBlock(cipherName, kdfName, kdfOptions, privBlock, passphrase, reader);
  }

  const pr = new SSHReader(privBlock);
  const check1 = pr.readUint32();
  const check2 = pr.readUint32();
  if (check1 !== check2) {
    throw new InvalidPassphraseError();
  }

  const keyType = pr.readString();
  switch (keyType) {
    case "ssh-ed25519": {
      const pub = pr.readBytes();
      const privAndPub = pr.readBytes();
      const comment = pr.readString();
      if (pub.length !== 32 || privAndPub.length < 32) {
        throw new Error("Malformed OpenSSH Ed25519 key payload");
      }
      const seed = privAndPub.slice(0, 32);
      const pubBlob = encodeEd25519PublicKey(pub);
      const fingerprint = await computeFingerprintSHA256(pubBlob);
      return {
        keyType: "ssh-ed25519",
        publicKeyB64: bytesToBase64(pubBlob),
        authorizedKey: formatAuthorizedKey("ssh-ed25519", pubBlob, comment),
        fingerprint,
        comment,
        material: {
          kind: "ed25519",
          seedB64: bytesToBase64(seed),
          pubB64: bytesToBase64(pub),
        },
      };
    }

    case "ecdsa-sha2-nistp256":
    case "ecdsa-sha2-nistp384":
    case "ecdsa-sha2-nistp521": {
      const curveName = pr.readString() as "nistp256" | "nistp384" | "nistp521";
      const pubPoint = pr.readBytes();
      const dRaw = pr.readMpintUnsigned();
      const comment = pr.readString();

      const coordSize = curveCoordSize(curveName);
      if (pubPoint.length !== 1 + 2 * coordSize || pubPoint[0] !== 0x04) {
        throw new Error(`Expected uncompressed EC point for ${curveName}`);
      }
      const x = pubPoint.subarray(1, 1 + coordSize);
      const y = pubPoint.subarray(1 + coordSize, 1 + 2 * coordSize);
      const d = leftPad(dRaw, coordSize);

      const jwk: JsonWebKey = {
        kty: "EC",
        crv: curveToJWKCrv(curveName),
        x: bytesToBase64Url(x),
        y: bytesToBase64Url(y),
        d: bytesToBase64Url(d),
        ext: true,
      };
      const pubBlob = encodeECDSAPublicKey(curveName, pubPoint);
      const fingerprint = await computeFingerprintSHA256(pubBlob);
      return {
        keyType,
        publicKeyB64: bytesToBase64(pubBlob),
        authorizedKey: formatAuthorizedKey(keyType, pubBlob, comment),
        fingerprint,
        comment,
        material: {
          kind: "ecdsa",
          curve: curveName,
          jwk,
        },
      };
    }

    case "ssh-rsa": {
      const n = pr.readMpintUnsigned();
      const e = pr.readMpintUnsigned();
      const d = pr.readMpintUnsigned();
      const iqmp = pr.readMpintUnsigned();
      const p = pr.readMpintUnsigned();
      const q = pr.readMpintUnsigned();
      const comment = pr.readString();

      const dBig = bytesToBigInt(d);
      const pBig = bytesToBigInt(p);
      const qBig = bytesToBigInt(q);
      const dpBig = dBig % (pBig - 1n);
      const dqBig = dBig % (qBig - 1n);

      const jwk: JsonWebKey = {
        kty: "RSA",
        n: bytesToBase64Url(n),
        e: bytesToBase64Url(e),
        d: bytesToBase64Url(d),
        p: bytesToBase64Url(p),
        q: bytesToBase64Url(q),
        dp: bytesToBase64Url(bigIntToBytes(dpBig)),
        dq: bytesToBase64Url(bigIntToBytes(dqBig)),
        qi: bytesToBase64Url(iqmp),
        ext: true,
      };
      const pubBlob = encodeRSAPublicKey(e, n);
      const fingerprint = await computeFingerprintSHA256(pubBlob);
      return {
        keyType: "ssh-rsa",
        publicKeyB64: bytesToBase64(pubBlob),
        authorizedKey: formatAuthorizedKey("ssh-rsa", pubBlob, comment),
        fingerprint,
        comment,
        material: {
          kind: "rsa",
          jwk,
        },
      };
    }

    default:
      throw new Error(`Unsupported OpenSSH key type: ${keyType}`);
  }
}

async function decryptOpenSSHPrivateBlock(
  cipherName: string,
  kdfName: string,
  kdfOptions: Uint8Array,
  ciphertext: Uint8Array,
  passphrase: string,
  outerReader: SSHReader,
): Promise<Uint8Array> {
  if (kdfName !== "bcrypt") {
    throw new Error(`Unsupported OpenSSH KDF: ${kdfName}`);
  }
  const kr = new SSHReader(kdfOptions);
  const salt = kr.readBytes();
  const rounds = kr.readUint32();

  let keyLen: number;
  let ivLen: number;
  let mode: "CTR" | "CBC" | "GCM";

  switch (cipherName) {
    case "aes256-ctr":
      keyLen = 32;
      ivLen = 16;
      mode = "CTR";
      break;
    case "aes128-ctr":
      keyLen = 16;
      ivLen = 16;
      mode = "CTR";
      break;
    case "aes256-cbc":
      keyLen = 32;
      ivLen = 16;
      mode = "CBC";
      break;
    case "aes128-cbc":
      keyLen = 16;
      ivLen = 16;
      mode = "CBC";
      break;
    case "aes256-gcm@openssh.com":
      keyLen = 32;
      ivLen = 12;
      mode = "GCM";
      break;
    default:
      throw new Error(`Unsupported OpenSSH cipher: ${cipherName}`);
  }

  const derived = new Uint8Array(keyLen + ivLen);
  const passBytes = new TextEncoder().encode(passphrase);
  bcryptPbkdf.pbkdf(passBytes, passBytes.length, salt, salt.length, derived, derived.length, rounds);

  const aesKeyBytes = derived.slice(0, keyLen);
  const iv = derived.slice(keyLen, keyLen + ivLen);

  if (mode === "CTR") {
    const key = await crypto.subtle.importKey("raw", aesKeyBytes, { name: "AES-CTR" }, false, ["decrypt"]);
    const plain = await crypto.subtle.decrypt(
      { name: "AES-CTR", counter: iv, length: 128 },
      key,
      toArrayBuffer(ciphertext),
    );
    return new Uint8Array(plain);
  }

  if (mode === "CBC") {
    // WebCrypto AES-CBC expects PKCS#7 padding, whereas OpenSSH uses sequential padding (1,2,3..).
    // Decrypt via raw block-by-block or append a valid synthetic PKCS#7 block? Actually we can
    // decrypt each 16-byte block with AES-CBC over a 16-byte dummy padded tail using zero-knowledge:
    // Better yet: decrypt with AES-CBC on (ciphertext || extraBlock) is not needed if we use
    // WebCrypto AES-CBC per block? No, WebCrypto AES-CBC always checks PKCS#7 on the last block!
    // Simple exact workaround: encrypt a 16-byte dummy block with the last ciphertext block as IV? No,
    // we don't know the plaintext of the last block. Instead we can construct a valid final PKCS#7
    // padding block by encrypting 16 bytes of 0x10 with the same key and IV = lastCipherBlock!
    const key = await crypto.subtle.importKey("raw", aesKeyBytes, { name: "AES-CBC" }, false, [
      "encrypt",
      "decrypt",
    ]);
    const lastBlock = ciphertext.slice(ciphertext.length - 16);
    const padPlain = new Uint8Array(16).fill(16);
    const encryptedPad = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-CBC", iv: lastBlock }, key, padPlain),
    ).slice(0, 16);
    const extended = concatBytes(ciphertext, encryptedPad);
    const plain = await crypto.subtle.decrypt({ name: "AES-CBC", iv }, key, toArrayBuffer(extended));
    return new Uint8Array(plain).slice(0, ciphertext.length);
  }

  // AES-256-GCM@openssh.com: 16-byte auth tag immediately follows the encrypted private section
  const tag = outerReader.readRaw(16);
  const combined = concatBytes(ciphertext, tag);
  const key = await crypto.subtle.importKey("raw", aesKeyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, toArrayBuffer(combined));
    return new Uint8Array(plain);
  } catch {
    throw new InvalidPassphraseError();
  }
}

async function parsePKCS8PrivateKey(der: Uint8Array): Promise<ParsedSSHKey> {
  // Inspect ASN.1 PrivateKeyInfo to determine algorithm OID
  const algOID = extractPKCS8AlgorithmOID(der);

  // Ed25519 OID: 1.3.101.112
  if (algOID === "1.3.101.112") {
    const seed = extractPKCS8Ed25519Seed(der);
    const pub = ed25519.getPublicKey(seed);
    const pubBlob = encodeEd25519PublicKey(pub);
    const fingerprint = await computeFingerprintSHA256(pubBlob);
    return {
      keyType: "ssh-ed25519",
      publicKeyB64: bytesToBase64(pubBlob),
      authorizedKey: formatAuthorizedKey("ssh-ed25519", pubBlob),
      fingerprint,
      comment: "",
      material: {
        kind: "ed25519",
        seedB64: bytesToBase64(seed),
        pubB64: bytesToBase64(pub),
      },
    };
  }

  // RSA OID: 1.2.840.113549.1.1.1
  if (algOID === "1.2.840.113549.1.1.1") {
    const key = await crypto.subtle.importKey(
      "pkcs8",
      toArrayBuffer(der),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      true,
      ["sign"],
    );
    const jwk = await crypto.subtle.exportKey("jwk", key);
    const e = base64UrlToBytes(jwk.e!);
    const n = base64UrlToBytes(jwk.n!);
    const pubBlob = encodeRSAPublicKey(e, n);
    const fingerprint = await computeFingerprintSHA256(pubBlob);
    return {
      keyType: "ssh-rsa",
      publicKeyB64: bytesToBase64(pubBlob),
      authorizedKey: formatAuthorizedKey("ssh-rsa", pubBlob),
      fingerprint,
      comment: "",
      material: { kind: "rsa", jwk },
    };
  }

  // ECDSA OID: 1.2.840.10045.2.1
  if (algOID === "1.2.840.10045.2.1") {
    for (const [namedCurve, sshCurve] of [
      ["P-256", "nistp256"],
      ["P-384", "nistp384"],
      ["P-521", "nistp521"],
    ] as const) {
      try {
        const key = await crypto.subtle.importKey(
          "pkcs8",
          toArrayBuffer(der),
          { name: "ECDSA", namedCurve },
          true,
          ["sign"],
        );
        const jwk = await crypto.subtle.exportKey("jwk", key);
        const sz = curveCoordSize(sshCurve);
        const x = base64UrlToFixedBytes(jwk.x!, sz);
        const y = base64UrlToFixedBytes(jwk.y!, sz);
        const uncompressed = concatBytes(new Uint8Array([0x04]), x, y);
        const pubBlob = encodeECDSAPublicKey(sshCurve, uncompressed);
        const fingerprint = await computeFingerprintSHA256(pubBlob);
        const keyType = `ecdsa-sha2-${sshCurve}` as SSHKeyType;
        return {
          keyType,
          publicKeyB64: bytesToBase64(pubBlob),
          authorizedKey: formatAuthorizedKey(keyType, pubBlob),
          fingerprint,
          comment: "",
          material: { kind: "ecdsa", curve: sshCurve, jwk },
        };
      } catch {
        // try next curve
      }
    }
  }

  throw new Error(`Unsupported PKCS#8 private key algorithm (OID: ${algOID || "unknown"})`);
}

async function parsePKCS1RSAPrivateKey(der: Uint8Array): Promise<ParsedSSHKey> {
  // RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q, dp, dq, qi }
  const seq = readASN1Tag(der, 0, 0x30);
  let pos = seq.valueStart;
  const readInt = (): Uint8Array => {
    const t = readASN1Tag(der, pos, 0x02);
    pos = t.nextOffset;
    return stripLeadingZero(der.subarray(t.valueStart, t.valueEnd));
  };
  readInt(); // version
  const n = readInt();
  const e = readInt();
  const d = readInt();
  const p = readInt();
  const q = readInt();
  const dp = readInt();
  const dq = readInt();
  const qi = readInt();

  const jwk: JsonWebKey = {
    kty: "RSA",
    n: bytesToBase64Url(n),
    e: bytesToBase64Url(e),
    d: bytesToBase64Url(d),
    p: bytesToBase64Url(p),
    q: bytesToBase64Url(q),
    dp: bytesToBase64Url(dp),
    dq: bytesToBase64Url(dq),
    qi: bytesToBase64Url(qi),
    ext: true,
  };
  const pubBlob = encodeRSAPublicKey(e, n);
  const fingerprint = await computeFingerprintSHA256(pubBlob);
  return {
    keyType: "ssh-rsa",
    publicKeyB64: bytesToBase64(pubBlob),
    authorizedKey: formatAuthorizedKey("ssh-rsa", pubBlob),
    fingerprint,
    comment: "",
    material: { kind: "rsa", jwk },
  };
}

async function parseSEC1ECPrivateKey(der: Uint8Array): Promise<ParsedSSHKey> {
  // ECPrivateKey ::= SEQUENCE { version INTEGER, privateKey OCTET STRING, [0] curve OID, [1] publicKey BIT STRING }
  const seq = readASN1Tag(der, 0, 0x30);
  let pos = seq.valueStart;
  const ver = readASN1Tag(der, pos, 0x02);
  pos = ver.nextOffset;
  const privOctet = readASN1Tag(der, pos, 0x04);
  pos = privOctet.nextOffset;
  const dBytes = der.subarray(privOctet.valueStart, privOctet.valueEnd);

  let curveOID = "";
  let pubPoint: Uint8Array | null = null;
  while (pos < seq.valueEnd) {
    const tag = der[pos];
    const t = readASN1Tag(der, pos, tag);
    if (tag === 0xa0) {
      const oid = readASN1Tag(der, t.valueStart, 0x06);
      curveOID = decodeOID(der.subarray(oid.valueStart, oid.valueEnd));
    } else if (tag === 0xa1) {
      const bitStr = readASN1Tag(der, t.valueStart, 0x03);
      // Skip 1 unused-bits byte
      pubPoint = der.subarray(bitStr.valueStart + 1, bitStr.valueEnd);
    }
    pos = t.nextOffset;
  }

  let sshCurve: "nistp256" | "nistp384" | "nistp521";
  switch (curveOID) {
    case "1.2.840.10045.3.1.7":
      sshCurve = "nistp256";
      break;
    case "1.3.132.0.34":
      sshCurve = "nistp384";
      break;
    case "1.3.132.0.35":
      sshCurve = "nistp521";
      break;
    default:
      throw new Error(`Unsupported SEC1 EC curve OID: ${curveOID}`);
  }
  const sz = curveCoordSize(sshCurve);
  if (!pubPoint || pubPoint.length !== 1 + 2 * sz || pubPoint[0] !== 0x04) {
    throw new Error("SEC1 EC key is missing uncompressed public key point");
  }
  const x = pubPoint.subarray(1, 1 + sz);
  const y = pubPoint.subarray(1 + sz, 1 + 2 * sz);
  const d = leftPad(stripLeadingZero(dBytes), sz);

  const jwk: JsonWebKey = {
    kty: "EC",
    crv: curveToJWKCrv(sshCurve),
    x: bytesToBase64Url(x),
    y: bytesToBase64Url(y),
    d: bytesToBase64Url(d),
    ext: true,
  };
  const pubBlob = encodeECDSAPublicKey(sshCurve, pubPoint);
  const fingerprint = await computeFingerprintSHA256(pubBlob);
  const keyType = `ecdsa-sha2-${sshCurve}` as SSHKeyType;
  return {
    keyType,
    publicKeyB64: bytesToBase64(pubBlob),
    authorizedKey: formatAuthorizedKey(keyType, pubBlob),
    fingerprint,
    comment: "",
    material: { kind: "ecdsa", curve: sshCurve, jwk },
  };
}

// --- Minimal ASN.1 DER helpers ---

interface ASN1Tag {
  tag: number;
  valueStart: number;
  valueEnd: number;
  nextOffset: number;
}

function readASN1Tag(buf: Uint8Array, offset: number, expectedTag: number): ASN1Tag {
  const tag = buf[offset];
  if (tag !== expectedTag) {
    throw new Error(`ASN.1: expected tag 0x${expectedTag.toString(16)}, got 0x${tag?.toString(16)}`);
  }
  let pos = offset + 1;
  let len = buf[pos++];
  if ((len & 0x80) !== 0) {
    const numBytes = len & 0x7f;
    len = 0;
    for (let i = 0; i < numBytes; i++) {
      len = (len << 8) | buf[pos++];
    }
  }
  return {
    tag,
    valueStart: pos,
    valueEnd: pos + len,
    nextOffset: pos + len,
  };
}

function decodeOID(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  const out: number[] = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let val = 0;
  for (let i = 1; i < bytes.length; i++) {
    val = (val << 7) | (bytes[i] & 0x7f);
    if ((bytes[i] & 0x80) === 0) {
      out.push(val);
      val = 0;
    }
  }
  return out.join(".");
}

function extractPKCS8AlgorithmOID(der: Uint8Array): string {
  const outer = readASN1Tag(der, 0, 0x30);
  const ver = readASN1Tag(der, outer.valueStart, 0x02);
  const algSeq = readASN1Tag(der, ver.nextOffset, 0x30);
  const oid = readASN1Tag(der, algSeq.valueStart, 0x06);
  return decodeOID(der.subarray(oid.valueStart, oid.valueEnd));
}

function extractPKCS8Ed25519Seed(der: Uint8Array): Uint8Array {
  const outer = readASN1Tag(der, 0, 0x30);
  const ver = readASN1Tag(der, outer.valueStart, 0x02);
  const algSeq = readASN1Tag(der, ver.nextOffset, 0x30);
  const outerOctet = readASN1Tag(der, algSeq.nextOffset, 0x04);
  const innerOctet = readASN1Tag(der, outerOctet.valueStart, 0x04);
  const seed = der.slice(innerOctet.valueStart, innerOctet.valueEnd);
  if (seed.length !== 32) {
    throw new Error(`Expected 32-byte Ed25519 seed in PKCS#8, got ${seed.length}`);
  }
  return seed;
}

// --- Math / byte helpers ---

function curveCoordSize(curve: "nistp256" | "nistp384" | "nistp521"): number {
  if (curve === "nistp256") return 32;
  if (curve === "nistp384") return 48;
  return 66;
}

function curveToJWKCrv(curve: "nistp256" | "nistp384" | "nistp521"): string {
  if (curve === "nistp256") return "P-256";
  if (curve === "nistp384") return "P-384";
  return "P-521";
}

function base64UrlToBytes(b64u: string): Uint8Array {
  let s = b64u.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  return base64ToBytes(s);
}

function base64UrlToFixedBytes(b64u: string, len: number): Uint8Array {
  return leftPad(base64UrlToBytes(b64u), len);
}

function leftPad(b: Uint8Array, len: number): Uint8Array {
  if (b.length === len) return b;
  if (b.length > len) return b.slice(b.length - len);
  const out = new Uint8Array(len);
  out.set(b, len - b.length);
  return out;
}

function stripLeadingZero(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.subarray(i);
}

function bytesToBigInt(b: Uint8Array): bigint {
  let res = 0n;
  for (let i = 0; i < b.length; i++) {
    res = (res << 8n) | BigInt(b[i]);
  }
  return res;
}

function bigIntToBytes(n: bigint): Uint8Array {
  if (n === 0n) return new Uint8Array([0]);
  let hex = n.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toArrayBuffer(u8: Uint8Array): ArrayBuffer {
  const out = new ArrayBuffer(u8.byteLength);
  new Uint8Array(out).set(u8);
  return out;
}
