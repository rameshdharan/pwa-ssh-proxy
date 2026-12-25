/**
 * RFC 4251 / OpenSSH binary wire format utilities, Base64 helpers,
 * SHA-256 fingerprints, and OpenSSH Drunken Bishop visual randomart.
 */

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/[\r\n\s]/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  let s = b64url.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  return base64ToBytes(s);
}

export class SSHWriter {
  private chunks: Uint8Array[] = [];

  writeUint32(v: number): this {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v >>> 0, false);
    this.chunks.push(b);
    return this;
  }

  writeBytes(data: Uint8Array): this {
    this.writeUint32(data.length);
    this.chunks.push(data);
    return this;
  }

  writeString(str: string): this {
    return this.writeBytes(new TextEncoder().encode(str));
  }

  /**
   * Encodes an unsigned big-endian integer as an SSH mpint (RFC 4251 Section 5).
   */
  writeMpint(unsignedBigEndian: Uint8Array): this {
    let start = 0;
    while (start < unsignedBigEndian.length && unsignedBigEndian[start] === 0) {
      start++;
    }
    const trimmed = unsignedBigEndian.subarray(start);
    if (trimmed.length === 0) {
      return this.writeUint32(0);
    }
    if ((trimmed[0] & 0x80) !== 0) {
      const prefixed = new Uint8Array(trimmed.length + 1);
      prefixed[0] = 0;
      prefixed.set(trimmed, 1);
      return this.writeBytes(prefixed);
    }
    return this.writeBytes(trimmed);
  }

  toBytes(): Uint8Array {
    return concatBytes(...this.chunks);
  }
}

export class SSHReader {
  private view: DataView;
  private offset = 0;

  constructor(private readonly buf: Uint8Array) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  get remaining(): number {
    return this.buf.length - this.offset;
  }

  readUint32(): number {
    if (this.remaining < 4) {
      throw new Error("SSHReader: unexpected EOF reading uint32");
    }
    const val = this.view.getUint32(this.offset, false);
    this.offset += 4;
    return val;
  }

  readBytes(): Uint8Array {
    const len = this.readUint32();
    if (len > this.remaining) {
      throw new Error(`SSHReader: length ${len} exceeds remaining ${this.remaining}`);
    }
    const slice = this.buf.slice(this.offset, this.offset + len);
    this.offset += len;
    return slice;
  }

  readRaw(len: number): Uint8Array {
    if (len > this.remaining) {
      throw new Error(`SSHReader: raw length ${len} exceeds remaining ${this.remaining}`);
    }
    const slice = this.buf.slice(this.offset, this.offset + len);
    this.offset += len;
    return slice;
  }

  readString(): string {
    return new TextDecoder().decode(this.readBytes());
  }

  /**
   * Reads an SSH mpint and returns unsigned big-endian bytes with leading zero stripped.
   */
  readMpintUnsigned(): Uint8Array {
    const raw = this.readBytes();
    let start = 0;
    while (start < raw.length && raw[start] === 0) {
      start++;
    }
    return raw.subarray(start);
  }
}

export function encodeEd25519PublicKey(pub32: Uint8Array): Uint8Array {
  if (pub32.length !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, got ${pub32.length}`);
  }
  return new SSHWriter().writeString("ssh-ed25519").writeBytes(pub32).toBytes();
}

export function encodeECDSAPublicKey(
  curveName: "nistp256" | "nistp384" | "nistp521",
  uncompressedPoint: Uint8Array,
): Uint8Array {
  const keyType = `ecdsa-sha2-${curveName}`;
  return new SSHWriter()
    .writeString(keyType)
    .writeString(curveName)
    .writeBytes(uncompressedPoint)
    .toBytes();
}

export function encodeRSAPublicKey(e: Uint8Array, n: Uint8Array): Uint8Array {
  return new SSHWriter()
    .writeString("ssh-rsa")
    .writeMpint(e)
    .writeMpint(n)
    .toBytes();
}

export function formatAuthorizedKey(keyType: string, pubBlob: Uint8Array, comment?: string): string {
  const base = `${keyType} ${bytesToBase64(pubBlob)}`;
  return comment?.trim() ? `${base} ${comment.trim()}` : base;
}

export async function computeFingerprintSHA256(pubBlob: Uint8Array): Promise<string> {
  const copy = new Uint8Array(pubBlob.byteLength);
  copy.set(pubBlob);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  const b64 = bytesToBase64(new Uint8Array(digest)).replace(/=+$/, "");
  return `SHA256:${b64}`;
}

/**
 * Generates an OpenSSH-style Drunken Bishop ASCII randomart visualization for a key digest.
 */
export async function renderRandomart(pubBlob: Uint8Array, label = "SSH KEY"): Promise<string> {
  const copy = new Uint8Array(pubBlob.byteLength);
  copy.set(pubBlob);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", copy));
  const width = 17;
  const height = 9;
  const field = new Uint8Array(width * height);
  const startX = Math.floor(width / 2);
  const startY = Math.floor(height / 2);
  let x = startX;
  let y = startY;

  for (let i = 0; i < hash.length; i++) {
    let input = hash[i];
    for (let b = 0; b < 4; b++) {
      x += input & 0x1 ? 1 : -1;
      y += input & 0x2 ? 1 : -1;
      x = Math.max(0, Math.min(width - 1, x));
      y = Math.max(0, Math.min(height - 1, y));
      const idx = y * width + x;
      if (field[idx] < 14) field[idx]++;
      input >>= 2;
    }
  }

  const chars = " .o+=*BOX@%&#/^SE";
  field[startY * width + startX] = 15; // S
  field[y * width + x] = 16; // E

  const tag = `[${label.slice(0, width - 2)}]`;
  const padLeft = Math.floor((width - tag.length) / 2);
  const padRight = width - tag.length - padLeft;
  const top = `+${"-".repeat(padLeft)}${tag}${"-".repeat(padRight)}+`;
  const rows: string[] = [top];
  for (let r = 0; r < height; r++) {
    let line = "|";
    for (let c = 0; c < width; c++) {
      line += chars[field[r * width + c]] ?? " ";
    }
    line += "|";
    rows.push(line);
  }
  rows.push(`+${"-".repeat(width)}+`);
  return rows.join("\n");
}
