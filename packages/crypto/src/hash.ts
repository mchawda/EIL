import { createHash } from "node:crypto";

export function sha256(input: string | Buffer | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

/** Returns "sha256:<hex>" — the grant `bodyHash` wire format. */
export function sha256Prefixed(input: string | Buffer | Uint8Array): string {
  return `sha256:${sha256(input)}`;
}
