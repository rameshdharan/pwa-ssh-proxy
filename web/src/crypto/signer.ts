import { ed25519 } from "@noble/curves/ed25519";
import type { KeyMaterial } from "./key-parser";
import { SSHWriter, base64ToBytes } from "./ssh-wire";

export interface SSHSignatureResult {
  format: string;
  signature: Uint8Array;
}

/**
 * Signs an SSH authentication payload entirely client-side inside the PWA.
 * Produces the exact RFC/OpenSSH wire signature blob expected by golang.org/x/crypto/ssh.
 */
export async function signSSHChallenge(
  material: KeyMaterial,
  algorithm: string,
  data: Uint8Array,
): Promise<SSHSignatureResult> {
  if (material.kind === "ed25519") {
    const seed = base64ToBytes(material.seedB64);
    const sig = ed25519.sign(data, seed);
    return {
      format: "ssh-ed25519",
      signature: sig,
    };
  }

  if (material.kind === "ecdsa") {
    const { namedCurve, hash, coordLen, sshFormat } = ecdsaParams(material.curve);
    const key = await crypto.subtle.importKey(
      "jwk",
      material.jwk,
      { name: "ECDSA", namedCurve },
      false,
      ["sign"],
    );
    const copy = new Uint8Array(data.byteLength);
    copy.set(data);
    // WebCrypto returns raw IEEE P1363 signature (r || s)
    const rawSig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash }, key, copy));
    const r = rawSig.subarray(0, coordLen);
    const s = rawSig.subarray(coordLen, 2 * coordLen);
    // SSH ECDSA signature blob is two SSH mpints: mpint(r) || mpint(s)
    const sshBlob = new SSHWriter().writeMpint(r).writeMpint(s).toBytes();
    return {
      format: sshFormat,
      signature: sshBlob,
    };
  }

  if (material.kind === "rsa") {
    const { hash, sshFormat } = rsaParams(algorithm);
    const key = await crypto.subtle.importKey(
      "jwk",
      material.jwk,
      { name: "RSASSA-PKCS1-v1_5", hash },
      false,
      ["sign"],
    );
    const copy = new Uint8Array(data.byteLength);
    copy.set(data);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, key, copy));
    return {
      format: sshFormat,
      signature: sig,
    };
  }

  throw new Error("Unsupported key material type");
}

function ecdsaParams(curve: "nistp256" | "nistp384" | "nistp521") {
  switch (curve) {
    case "nistp256":
      return { namedCurve: "P-256", hash: "SHA-256", coordLen: 32, sshFormat: "ecdsa-sha2-nistp256" };
    case "nistp384":
      return { namedCurve: "P-384", hash: "SHA-384", coordLen: 48, sshFormat: "ecdsa-sha2-nistp384" };
    case "nistp521":
      return { namedCurve: "P-521", hash: "SHA-512", coordLen: 66, sshFormat: "ecdsa-sha2-nistp521" };
  }
}

function rsaParams(algorithm: string): { hash: string; sshFormat: string } {
  switch (algorithm) {
    case "rsa-sha2-512":
      return { hash: "SHA-512", sshFormat: "rsa-sha2-512" };
    case "ssh-rsa":
      return { hash: "SHA-1", sshFormat: "ssh-rsa" };
    case "rsa-sha2-256":
    default:
      return { hash: "SHA-256", sshFormat: "rsa-sha2-256" };
  }
}
