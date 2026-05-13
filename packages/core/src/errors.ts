/**
 * Machine-readable failure reasons for grant verification.
 * These are stable strings — clients may switch on them.
 */
export const FailureReason = {
  POLICY_DENIED: "policy_denied",
  REQUIRE_APPROVAL: "require_approval",
  APPROVAL_PENDING: "approval_pending",
  APPROVAL_DENIED: "approval_denied",
  APPROVAL_EXPIRED: "approval_expired",
  APPROVAL_ALREADY_CONSUMED: "approval_already_consumed",
  APPROVAL_BODY_MISMATCH: "approval_body_mismatch",
  INVALID_SIGNATURE: "invalid_signature",
  EXPIRED_OR_NOT_YET_VALID: "expired_or_not_yet_valid",
  REPLAY_DETECTED: "replay_detected",
  BODY_HASH_MISMATCH: "body_hash_mismatch",
  SCOPE_MISMATCH: "scope_mismatch",
  REVOKED_KEY: "revoked_key",
  UNKNOWN_KEY: "unknown_key",
  TENANT_MISMATCH: "tenant_mismatch",
  AGENT_MISMATCH: "agent_mismatch",
  INVALID_PATH: "invalid_path",
  INVALID_METHOD: "invalid_method",
  INVALID_GRANT_SHAPE: "invalid_grant_shape",
  PAYLOAD_TOO_LARGE: "payload_too_large",
  RATE_LIMITED: "rate_limited",
  INTERNAL_ERROR: "internal_error",
} as const;

export type FailureReason = (typeof FailureReason)[keyof typeof FailureReason];

export class EILError extends Error {
  public readonly reason: FailureReason;
  public readonly statusCode: number;
  public readonly details: Record<string, unknown> | undefined;

  constructor(
    reason: FailureReason,
    message?: string,
    opts?: { statusCode?: number; details?: Record<string, unknown>; cause?: unknown },
  ) {
    super(message ?? reason, opts?.cause ? { cause: opts.cause } : undefined);
    this.name = "EILError";
    this.reason = reason;
    this.statusCode = opts?.statusCode ?? defaultStatusFor(reason);
    this.details = opts?.details;
  }
}

function defaultStatusFor(reason: FailureReason): number {
  switch (reason) {
    case FailureReason.POLICY_DENIED:
    case FailureReason.APPROVAL_DENIED:
      return 403;
    case FailureReason.REQUIRE_APPROVAL:
    case FailureReason.APPROVAL_PENDING:
      return 202;
    case FailureReason.APPROVAL_EXPIRED:
    case FailureReason.APPROVAL_ALREADY_CONSUMED:
    case FailureReason.APPROVAL_BODY_MISMATCH:
      return 409;
    case FailureReason.PAYLOAD_TOO_LARGE:
      return 413;
    case FailureReason.RATE_LIMITED:
      return 429;
    case FailureReason.UNKNOWN_KEY:
    case FailureReason.REVOKED_KEY:
      return 401;
    case FailureReason.INTERNAL_ERROR:
      return 500;
    default:
      return 400;
  }
}

/**
 * Standard structured error response payload.
 */
export interface ErrorEnvelope {
  success: false;
  error: {
    reason: FailureReason;
    message: string;
    details?: Record<string, unknown>;
  };
}

export function toEnvelope(err: EILError): ErrorEnvelope {
  return {
    success: false,
    error: {
      reason: err.reason,
      message: err.message,
      ...(err.details ? { details: err.details } : {}),
    },
  };
}
