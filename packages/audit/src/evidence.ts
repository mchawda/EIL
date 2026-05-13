import { generateKeyPairSync, sign as edSign, verify as edVerify } from "node:crypto";
import type { AuditEvidencePackageRow } from "@eil/core";
import type { PrismaClient } from "@eil/db";
import { merkleRoot } from "./merkle.js";

export interface BuildEvidenceInput {
  tenantId: string;
  periodStart: Date;
  periodEnd: Date;
  /** Optional filter (e.g. only `grant.issued` events). */
  eventType?: string;
  /** PEM-encoded Ed25519 private key. When present, the package is
   *  signed; the public key is persisted on the row. When omitted the
   *  package is unsigned (still has a Merkle root + chain commitment). */
  signingPrivateKeyPem?: string;
  /** PEM public key — required when signingPrivateKeyPem is set. */
  signingPublicKeyPem?: string;
}

/**
 * Build a Merkle-rooted evidence package over a tenant's audit chain.
 *
 * The package commits to:
 *   - the Merkle root of `event_hash` leaves in ascending sequence,
 *   - the first/last sequence pair in the window (so external verifiers
 *     can challenge the issuer to produce the rows),
 *   - an Ed25519 signature over a stable canonical message
 *     `EIL-EVIDENCE-v1 || tenantId || periodStart || periodEnd ||
 *     firstSequence || lastSequence || merkleRoot` when a signing key
 *     is provided.
 */
export async function buildEvidencePackage(
  prisma: PrismaClient,
  input: BuildEvidenceInput,
): Promise<AuditEvidencePackageRow> {
  const events = await prisma.executionAuditEvent.findMany({
    where: {
      tenantId: input.tenantId,
      createdAt: { gte: input.periodStart, lte: input.periodEnd },
      ...(input.eventType ? { eventType: input.eventType as never } : {}),
    },
    orderBy: { sequence: "asc" },
    select: { sequence: true, eventHash: true, createdAt: true },
  });

  if (events.length === 0) {
    throw new Error("no events in window");
  }

  const leaves = events.map((e) => e.eventHash);
  const root = merkleRoot(leaves);
  const firstSequence = events[0]!.sequence;
  const lastSequence = events[events.length - 1]!.sequence;
  // Clamp the persisted periodEnd to the timestamp of the latest leaf.
  // This makes the evidence package stable: future events landing in
  // the user-supplied window won't change the verification result.
  const persistedPeriodEnd =
    events[events.length - 1]!.createdAt < input.periodEnd
      ? events[events.length - 1]!.createdAt
      : input.periodEnd;

  let signature: string | undefined;
  let publicKey: string | undefined;
  if (input.signingPrivateKeyPem) {
    if (!input.signingPublicKeyPem) {
      throw new Error("signingPublicKeyPem is required when signingPrivateKeyPem is provided");
    }
    const msg = evidenceCanonical(
      input.tenantId,
      input.periodStart,
      persistedPeriodEnd,
      firstSequence,
      lastSequence,
      root,
    );
    const sigBytes = edSign(null, Buffer.from(msg), input.signingPrivateKeyPem);
    signature = sigBytes.toString("base64");
    publicKey = input.signingPublicKeyPem;
  }

  const row = await prisma.auditEvidencePackage.create({
    data: {
      tenantId: input.tenantId,
      periodStart: input.periodStart,
      periodEnd: persistedPeriodEnd,
      eventTypeFilter: input.eventType ?? null,
      leafCount: leaves.length,
      firstSequence,
      lastSequence,
      merkleRoot: root,
      signingPublicKey: publicKey ?? null,
      signature: signature ?? null,
      status: "ACTIVE",
      metadata: { algo: "sha256+ed25519" },
    },
  });
  return {
    id: row.id,
    tenantId: row.tenantId,
    periodStart: row.periodStart,
    periodEnd: row.periodEnd,
    eventTypeFilter: row.eventTypeFilter ?? undefined,
    leafCount: row.leafCount,
    firstSequence: row.firstSequence,
    lastSequence: row.lastSequence,
    merkleRoot: row.merkleRoot,
    signingPublicKey: row.signingPublicKey ?? undefined,
    signature: row.signature ?? undefined,
    status: row.status === "ACTIVE" ? "active" : "revoked",
    metadata: (row.metadata as Record<string, unknown>) ?? undefined,
    createdAt: row.createdAt,
  };
}

/**
 * Re-build the Merkle root from the persisted audit chain and verify
 * (a) the root matches the package's stored root and (b) if signed, the
 * signature verifies against the package's public key.
 */
export async function verifyEvidencePackage(
  prisma: PrismaClient,
  packageId: string,
): Promise<{ ok: boolean; reason?: string }> {
  const pkg = await prisma.auditEvidencePackage.findUnique({ where: { id: packageId } });
  if (!pkg) return { ok: false, reason: "package_not_found" };

  const events = await prisma.executionAuditEvent.findMany({
    where: {
      tenantId: pkg.tenantId,
      createdAt: { gte: pkg.periodStart, lte: pkg.periodEnd },
      ...(pkg.eventTypeFilter ? { eventType: pkg.eventTypeFilter as never } : {}),
    },
    orderBy: { sequence: "asc" },
    select: { sequence: true, eventHash: true },
  });
  if (events.length !== pkg.leafCount) {
    return { ok: false, reason: "leaf_count_mismatch" };
  }
  const root = merkleRoot(events.map((e) => e.eventHash));
  if (root !== pkg.merkleRoot) {
    return { ok: false, reason: "merkle_root_mismatch" };
  }
  if (pkg.signature && pkg.signingPublicKey) {
    const msg = evidenceCanonical(
      pkg.tenantId,
      pkg.periodStart,
      pkg.periodEnd,
      pkg.firstSequence,
      pkg.lastSequence,
      pkg.merkleRoot,
    );
    const ok = edVerify(null, Buffer.from(msg), pkg.signingPublicKey, Buffer.from(pkg.signature, "base64"));
    if (!ok) return { ok: false, reason: "signature_invalid" };
  }
  return { ok: true };
}

/** Generate an Ed25519 keypair (PEM) for evidence signing. */
export function generateEvidenceKeyPair(): { privateKeyPem: string; publicKeyPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function evidenceCanonical(
  tenantId: string,
  periodStart: Date,
  periodEnd: Date,
  firstSequence: bigint,
  lastSequence: bigint,
  merkleRoot: string,
): string {
  return [
    "EIL-EVIDENCE-v1",
    tenantId,
    periodStart.toISOString(),
    periodEnd.toISOString(),
    firstSequence.toString(),
    lastSequence.toString(),
    merkleRoot,
  ].join("\n");
}
