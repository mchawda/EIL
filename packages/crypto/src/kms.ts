import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

const ALGO = "aes-256-gcm";
const IV_LEN = 12;
const TAG_LEN = 16;

/**
 * Encrypt a signing secret with the KMS master key using AES-256-GCM.
 *
 * Wire format (base64):
 *   [iv (12 bytes)] [ciphertext (n bytes)] [authTag (16 bytes)]
 *
 * This is a deliberately minimal local-KMS abstraction. In production you
 * should plug in a real KMS (AWS KMS, GCP KMS, Vault Transit) — the
 * `encryptSecret`/`decryptSecret` interface is what consumers depend on
 * and can be swapped without touching call sites.
 */
export function encryptSecret(plaintext: Buffer | Uint8Array, masterKey: Buffer): string {
  if (masterKey.length !== 32) {
    throw new Error("kms: master key must be 32 bytes");
  }
  const iv = randomBytes(IV_LEN);
  const cipher = createCipheriv(ALGO, masterKey, iv);
  const enc = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, enc, tag]).toString("base64");
}

export function decryptSecret(ciphertextB64: string, masterKey: Buffer): Buffer {
  if (masterKey.length !== 32) {
    throw new Error("kms: master key must be 32 bytes");
  }
  const buf = Buffer.from(ciphertextB64, "base64");
  if (buf.length < IV_LEN + TAG_LEN + 1) {
    throw new Error("kms: ciphertext too short");
  }
  const iv = buf.subarray(0, IV_LEN);
  const tag = buf.subarray(buf.length - TAG_LEN);
  const ct = buf.subarray(IV_LEN, buf.length - TAG_LEN);
  const decipher = createDecipheriv(ALGO, masterKey, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

/**
 * Load the master key from an env-style hex string. Validates length and
 * format. Throws clearly when misconfigured — never silently fall back to
 * an insecure default.
 */
export function loadMasterKey(hex: string | undefined, opts?: { allowDevDefault?: boolean }): Buffer {
  if (!hex || hex.trim().length === 0) {
    throw new Error("KMS_MASTER_KEY is not set");
  }
  const cleaned = hex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleaned)) {
    throw new Error("KMS_MASTER_KEY must be 64 hex chars (32 bytes)");
  }
  const buf = Buffer.from(cleaned, "hex");
  if (buf.length !== 32) {
    throw new Error("KMS_MASTER_KEY decoded length must be 32 bytes");
  }
  if (!opts?.allowDevDefault && cleaned.endsWith("deadbeef") && cleaned.startsWith("0000000")) {
    // The .env.example default — refuse in production-like environments.
    const env = (globalThis as { process?: { env?: { NODE_ENV?: string } } }).process?.env?.NODE_ENV;
    if (env === "production") {
      throw new Error("KMS_MASTER_KEY is using the development default — refusing to start in production");
    }
  }
  return buf;
}
