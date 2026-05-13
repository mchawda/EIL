import { randomBytes, randomUUID } from "node:crypto";

/** 32 random bytes, hex-encoded — used for grant nonces. */
export function generateNonce(): string {
  return randomBytes(32).toString("hex");
}

/** 32 random bytes, hex-encoded — used for signing secrets. */
export function generateSecret(): Buffer {
  return randomBytes(32);
}

/**
 * Generate a grant id. Format: `grt_<32-hex>`.
 * Not crypto-required for security (the signature is what matters) but
 * useful for tracing and audit logs.
 */
export function generateGrantId(): string {
  return `grt_${randomBytes(16).toString("hex")}`;
}

export function generateUuid(): string {
  return randomUUID();
}
