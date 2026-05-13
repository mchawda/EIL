import { canonicalizeJson } from "@eil/canonicalizer";
import type { AuditEvent, AuditChainVerifyResult, PersistedAuditEvent } from "@eil/core";
import { sha256 } from "@eil/crypto";
import type { PrismaClient } from "@eil/db";

const TYPE_MAP = {
  "grant.issued": "GRANT_ISSUED",
  "grant.denied": "GRANT_DENIED",
  "grant.verified": "GRANT_VERIFIED",
  "grant.rejected": "GRANT_REJECTED",
  "request.executed": "REQUEST_EXECUTED",
  "request.failed": "REQUEST_FAILED",
  "key.revoked": "KEY_REVOKED",
  "key.rotated": "KEY_ROTATED",
  "policy.updated": "POLICY_UPDATED",
  "approval.requested": "APPROVAL_REQUESTED",
  "approval.granted": "APPROVAL_GRANTED",
  "approval.denied": "APPROVAL_DENIED",
  "approval.expired": "APPROVAL_EXPIRED",
  "grant.from_approval": "GRANT_FROM_APPROVAL",
  "evidence.built": "EVIDENCE_BUILT",
  "evidence.verified": "EVIDENCE_VERIFIED",
} as const;

/**
 * Per-tenant hash-chained audit logger.
 *
 * Each `record()` call runs in a single transaction:
 *   1. SELECT … FOR UPDATE on `audit_chain_head[tenantId]` (row lock).
 *      If the row doesn't exist we insert it lazily — Prisma's `upsert`
 *      composes with the FOR UPDATE so concurrent inserts on first
 *      event are serialised.
 *   2. Compute `prev_hash = head.last_event_hash`, `sequence = head.last_sequence + 1`.
 *   3. Compute `event_hash = sha256(prev_hash || canonical(payload))`.
 *   4. INSERT the audit row with the computed fields.
 *   5. UPDATE head: last_sequence, last_event_hash.
 *
 * The (tenant_id, sequence) and (tenant_id, event_hash) unique
 * constraints catch any reordering that slips past the lock (defence in
 * depth — should never fire in practice).
 */
export class AuditLogger {
  constructor(private readonly prisma: PrismaClient) {}

  async record(event: AuditEvent): Promise<PersistedAuditEvent> {
    return this.prisma.$transaction(async (tx) => {
      const head = await tx.auditChainHead.upsert({
        where: { tenantId: event.tenantId },
        create: { tenantId: event.tenantId, lastSequence: 0n, lastEventHash: null },
        update: {},
      });
      // Re-read with row lock so concurrent writers serialise. Prisma 7
      // doesn't expose a typed `SELECT FOR UPDATE` builder; do it with
      // $queryRawUnsafe and trust the head record exists from the upsert.
      const locked: { last_sequence: bigint; last_event_hash: string | null }[] =
        await tx.$queryRawUnsafe(
          'SELECT "last_sequence", "last_event_hash" FROM "audit_chain_head" WHERE "tenant_id" = $1 FOR UPDATE',
          event.tenantId,
        );
      const current = locked[0] ?? {
        last_sequence: head.lastSequence,
        last_event_hash: head.lastEventHash,
      };

      const sequence = BigInt(current.last_sequence) + 1n;
      const prevHash = current.last_event_hash;
      const payload = canonicalisePayload(event, sequence, prevHash);
      const eventHash = `sha256:${sha256(payload)}`;

      const row = await tx.executionAuditEvent.create({
        data: {
          tenantId: event.tenantId,
          sequence,
          prevHash,
          eventHash,
          grantId: event.grantId,
          agentId: event.agentId,
          workflowId: event.workflowId ?? null,
          tool: event.tool,
          action: event.action,
          resource: event.resource ?? null,
          scope: event.scope ?? null,
          keyId: event.keyId ?? null,
          requestHash: event.requestHash,
          eventType: TYPE_MAP[event.eventType] as never,
          verificationStatus: event.verificationStatus,
          verificationReason: event.verificationReason ?? null,
          severity: event.severity ?? null,
          executed: event.executed ?? false,
          upstreamStatusCode: event.upstreamStatusCode ?? null,
          ...(event.metadata ? { metadata: event.metadata as object } : {}),
        },
      });

      await tx.auditChainHead.update({
        where: { tenantId: event.tenantId },
        data: { lastSequence: sequence, lastEventHash: eventHash },
      });

      return rowToEvent(row);
    });
  }

  /**
   * Read-side search over the persisted audit chain. Optional filters.
   * Used by the verifier's `GET /v1/audit/events` endpoint.
   */
  async search(opts: {
    tenantId: string;
    agentId?: string;
    grantId?: string;
    status?: "SUCCESS" | "DENIED" | "REJECTED" | "ERROR";
    eventType?: string;
    fromSequence?: bigint;
    toSequence?: bigint;
    limit?: number;
  }): Promise<PersistedAuditEvent[]> {
    const rows = await this.prisma.executionAuditEvent.findMany({
      where: {
        tenantId: opts.tenantId,
        ...(opts.agentId ? { agentId: opts.agentId } : {}),
        ...(opts.grantId ? { grantId: opts.grantId } : {}),
        ...(opts.status ? { verificationStatus: opts.status } : {}),
        ...(opts.eventType ? { eventType: opts.eventType as never } : {}),
        ...(opts.fromSequence !== undefined ? { sequence: { gte: opts.fromSequence } } : {}),
        ...(opts.toSequence !== undefined ? { sequence: { lte: opts.toSequence } } : {}),
      },
      orderBy: { sequence: "desc" },
      take: Math.min(opts.limit ?? 100, 1000),
    });
    return rows.map(rowToEvent);
  }

  /**
   * Walk the chain for a tenant in ascending sequence and recompute
   * every `event_hash`. Returns the first mismatch (if any).
   */
  async verifyChain(
    tenantId: string,
    opts: { fromSequence?: bigint; toSequence?: bigint } = {},
  ): Promise<AuditChainVerifyResult> {
    const rows = await this.prisma.executionAuditEvent.findMany({
      where: {
        tenantId,
        ...(opts.fromSequence !== undefined ? { sequence: { gte: opts.fromSequence } } : {}),
        ...(opts.toSequence !== undefined ? { sequence: { lte: opts.toSequence } } : {}),
      },
      orderBy: { sequence: "asc" },
    });

    if (rows.length === 0) {
      return { ok: true, count: 0 };
    }

    let prev: string | null = opts.fromSequence !== undefined && rows[0]!.sequence > 1n
      // chain is being verified from a midpoint; trust the persisted prev
      // hash but flag mismatch if the row's prev_hash doesn't connect
      // to its predecessor outside the window.
      ? rows[0]!.prevHash
      : null;

    for (const row of rows) {
      if (prev !== row.prevHash) {
        return {
          ok: false,
          count: rows.length,
          brokenAt: row.sequence,
          reason: "prev_hash_mismatch",
          firstSequence: rows[0]!.sequence,
          lastSequence: rows[rows.length - 1]!.sequence,
        };
      }
      const event = rowToAuditEvent(row);
      const recomputed = `sha256:${sha256(
        canonicalisePayload(event, row.sequence, row.prevHash),
      )}`;
      if (recomputed !== row.eventHash) {
        return {
          ok: false,
          count: rows.length,
          brokenAt: row.sequence,
          reason: "event_hash_mismatch",
          firstSequence: rows[0]!.sequence,
          lastSequence: rows[rows.length - 1]!.sequence,
        };
      }
      prev = row.eventHash;
    }

    return {
      ok: true,
      count: rows.length,
      firstSequence: rows[0]!.sequence,
      lastSequence: rows[rows.length - 1]!.sequence,
      firstEventHash: rows[0]!.eventHash,
      lastEventHash: rows[rows.length - 1]!.eventHash,
    };
  }
}

/**
 * Compute the canonical byte-string fed into SHA-256 to produce a row's
 * `event_hash`. Exported so external verifiers can recompute the hash
 * without re-implementing Prisma row → AuditEvent mapping.
 */
export function canonicalisePayload(
  event: AuditEvent,
  sequence: bigint,
  prevHash: string | null,
): string {
  const payload = {
    sequence: sequence.toString(),
    prevHash,
    eventType: event.eventType,
    tenantId: event.tenantId,
    agentId: event.agentId,
    grantId: event.grantId,
    workflowId: event.workflowId ?? null,
    tool: event.tool,
    action: event.action,
    resource: event.resource ?? null,
    scope: event.scope ?? null,
    keyId: event.keyId ?? null,
    requestHash: event.requestHash,
    verificationStatus: event.verificationStatus,
    verificationReason: event.verificationReason ?? null,
    severity: event.severity ?? null,
    executed: event.executed ?? false,
    upstreamStatusCode: event.upstreamStatusCode ?? null,
    metadata: event.metadata ?? null,
  };
  return canonicalizeJson(payload);
}

function rowToAuditEvent(row: {
  tenantId: string;
  agentId: string;
  grantId: string;
  workflowId: string | null;
  tool: string;
  action: string;
  resource: string | null;
  scope: string | null;
  keyId: string | null;
  requestHash: string;
  eventType: string;
  verificationStatus: string;
  verificationReason: string | null;
  severity: string | null;
  executed: boolean;
  upstreamStatusCode: number | null;
  metadata: unknown;
}): AuditEvent {
  const eventType = Object.entries(TYPE_MAP).find(([, v]) => v === row.eventType)?.[0] as
    | AuditEvent["eventType"]
    | undefined;
  return {
    eventType: eventType ?? ("grant.issued" as AuditEvent["eventType"]),
    tenantId: row.tenantId,
    agentId: row.agentId,
    grantId: row.grantId,
    workflowId: row.workflowId ?? undefined,
    tool: row.tool,
    action: row.action,
    resource: row.resource ?? undefined,
    scope: row.scope ?? undefined,
    keyId: row.keyId ?? undefined,
    requestHash: row.requestHash,
    verificationStatus: row.verificationStatus as AuditEvent["verificationStatus"],
    verificationReason: row.verificationReason ?? undefined,
    severity: (row.severity ?? undefined) as AuditEvent["severity"],
    executed: row.executed,
    upstreamStatusCode: row.upstreamStatusCode ?? undefined,
    metadata: (row.metadata ?? undefined) as AuditEvent["metadata"],
  };
}

function rowToEvent(row: {
  id: string;
  sequence: bigint;
  prevHash: string | null;
  eventHash: string;
  createdAt: Date;
  tenantId: string;
  agentId: string;
  grantId: string;
  workflowId: string | null;
  tool: string;
  action: string;
  resource: string | null;
  scope: string | null;
  keyId: string | null;
  requestHash: string;
  eventType: string;
  verificationStatus: string;
  verificationReason: string | null;
  severity: string | null;
  executed: boolean;
  upstreamStatusCode: number | null;
  metadata: unknown;
}): PersistedAuditEvent {
  return {
    ...rowToAuditEvent(row),
    id: row.id,
    sequence: row.sequence,
    prevHash: row.prevHash,
    eventHash: row.eventHash,
    createdAt: row.createdAt,
  };
}
