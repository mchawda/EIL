export const EIL_VERSION = "v1" as const;

export const HEADERS = {
  GRANT: "x-eil-grant",
  SIGNATURE: "x-eil-signature",
  KEY_ID: "x-eil-key-id",
  TENANT: "x-eil-tenant",
  AGENT: "x-eil-agent",
  ADMIN_KEY: "x-eil-admin-key",
} as const;

export const DEFAULTS = {
  GRANT_TTL_SECONDS: 30,
  MAX_GRANT_TTL_SECONDS: 30,
  CLOCK_SKEW_SECONDS: 5,
  NONCE_EXTRA_TTL_SECONDS: 10,
  HMAC_ALGORITHM: "HMAC-SHA256",
} as const;

export const ALGORITHMS = {
  HMAC_SHA256: "HMAC-SHA256",
} as const;

export type Algorithm = (typeof ALGORITHMS)[keyof typeof ALGORITHMS];
