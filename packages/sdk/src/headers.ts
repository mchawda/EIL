import type { ExecutionGrant, SignedGrant } from "@eil/core";
import { HEADERS } from "@eil/core";

export function encodeGrantHeader(grant: ExecutionGrant): string {
  return Buffer.from(JSON.stringify(grant), "utf8").toString("base64");
}

export function decodeGrantHeader(b64: string): ExecutionGrant {
  const decoded = Buffer.from(b64, "base64").toString("utf8");
  return JSON.parse(decoded) as ExecutionGrant;
}

export function buildEILHeaders(signed: SignedGrant): Record<string, string> {
  return {
    [HEADERS.GRANT]: encodeGrantHeader(signed.grant),
    [HEADERS.SIGNATURE]: signed.signature,
    [HEADERS.KEY_ID]: signed.grant.keyId,
    [HEADERS.TENANT]: signed.grant.tenantId,
    [HEADERS.AGENT]: signed.grant.agentId,
  };
}

export function parseEILHeaders(headers: Record<string, string | string[] | undefined>): SignedGrant | null {
  const g = headers[HEADERS.GRANT];
  const s = headers[HEADERS.SIGNATURE];
  if (typeof g !== "string" || typeof s !== "string") return null;
  try {
    return { grant: decodeGrantHeader(g), signature: s };
  } catch {
    return null;
  }
}
