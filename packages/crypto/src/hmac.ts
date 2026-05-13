import { createHmac, timingSafeEqual } from "node:crypto";

/**
 * Compute an HMAC-SHA256 signature, base64-encoded.
 * `secret` may be either raw bytes or a hex/base64 string — when a string
 * is passed, callers are responsible for encoding choice. Internally we
 * always pass Buffer to the HMAC so secrets are NOT re-interpreted.
 */
export function signHmac(secret: Buffer | Uint8Array, message: string): string {
  const h = createHmac("sha256", Buffer.from(secret));
  h.update(message, "utf8");
  return h.digest("base64");
}

/**
 * Constant-time signature verification. Returns false on length mismatch
 * (without leaking timing information).
 */
export function verifyHmac(secret: Buffer | Uint8Array, message: string, signatureB64: string): boolean {
  let expected: Buffer;
  try {
    expected = Buffer.from(signHmac(secret, message), "base64");
  } catch {
    return false;
  }
  let provided: Buffer;
  try {
    provided = Buffer.from(signatureB64, "base64");
  } catch {
    return false;
  }
  return constantTimeEqual(expected, provided);
}

/**
 * Length-safe constant-time compare. Both inputs are normalised to the
 * same length before timingSafeEqual to avoid the early-return path that
 * Node throws for length mismatch.
 */
export function constantTimeEqual(a: Buffer | Uint8Array | string, b: Buffer | Uint8Array | string): boolean {
  const ba = typeof a === "string" ? Buffer.from(a, "utf8") : Buffer.from(a);
  const bb = typeof b === "string" ? Buffer.from(b, "utf8") : Buffer.from(b);
  if (ba.length !== bb.length) {
    // Still consume time roughly equivalent to a real compare to avoid a
    // distinguishable fast path.
    const pad = Buffer.alloc(Math.max(ba.length, bb.length));
    try {
      timingSafeEqual(pad, pad);
    } catch {
      // ignored
    }
    return false;
  }
  return timingSafeEqual(ba, bb);
}
