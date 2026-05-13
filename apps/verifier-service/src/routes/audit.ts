import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import {
  buildEvidencePackage,
  generateEvidenceKeyPair,
  verifyEvidencePackage,
} from "@eil/audit";
import type { PrismaClient } from "@eil/db";
import type { AuditLogger } from "../services/audit.js";

interface Deps {
  audit: AuditLogger;
  prisma: PrismaClient;
  /** PEM-encoded Ed25519 private key for evidence signing (optional). */
  evidenceSigningPrivateKeyPem?: string;
  /** PEM-encoded Ed25519 public key matching the private key above. */
  evidenceSigningPublicKeyPem?: string;
}

const Query = z.object({
  tenantId: z.string().min(1).max(128),
  agentId: z.string().min(1).max(128).optional(),
  grantId: z.string().min(1).max(256).optional(),
  status: z.enum(["SUCCESS", "DENIED", "REJECTED", "ERROR"]).optional(),
  eventType: z.string().min(1).max(64).optional(),
  fromSequence: z.coerce.bigint().optional(),
  toSequence: z.coerce.bigint().optional(),
  limit: z.coerce.number().int().min(1).max(1000).default(100),
});

const VerifyQuery = z.object({
  tenantId: z.string().min(1).max(128),
  fromSequence: z.coerce.bigint().optional(),
  toSequence: z.coerce.bigint().optional(),
});

const EvidenceBody = z
  .object({
    tenantId: z.string().min(1).max(128),
    periodStart: z.string().datetime(),
    periodEnd: z.string().datetime(),
    eventType: z.string().min(1).max(64).optional(),
    sign: z.boolean().optional().default(true),
  })
  .strict();

export const auditRoutes: FastifyPluginAsync<Deps> = async (app, deps) => {
  const { audit, prisma } = deps;

  app.get("/v1/audit/events", async (req, reply) => {
    const parsed = Query.safeParse(req.query);
    if (!parsed.success) {
      return reply.status(400).send({
        success: false,
        error: { reason: "invalid_query", message: "invalid query parameters", details: parsed.error.issues },
      });
    }
    const events = await audit.search(parsed.data);
    return reply.send({
      success: true,
      events: events.map((e) => ({
        ...e,
        sequence: e.sequence.toString(),
      })),
    });
  });

  app.get("/v1/audit/chain/verify", async (req, reply) => {
    const parsed = VerifyQuery.safeParse(req.query);
    if (!parsed.success) {
      return reply.status(400).send({
        success: false,
        error: { reason: "invalid_query", message: "invalid query parameters", details: parsed.error.issues },
      });
    }
    const result = await audit.verifyChain(parsed.data.tenantId, {
      fromSequence: parsed.data.fromSequence,
      toSequence: parsed.data.toSequence,
    });
    return reply.send({
      ok: result.ok,
      count: result.count,
      brokenAt: result.brokenAt?.toString(),
      reason: result.reason,
      firstSequence: result.firstSequence?.toString(),
      lastSequence: result.lastSequence?.toString(),
      firstEventHash: result.firstEventHash,
      lastEventHash: result.lastEventHash,
    });
  });

  app.post("/v1/audit/evidence", async (req, reply) => {
    const parsed = EvidenceBody.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({
        success: false,
        error: { reason: "invalid_body", message: "bad body", details: parsed.error.issues },
      });
    }
    const shouldSign = parsed.data.sign;
    let signingPrivateKeyPem = deps.evidenceSigningPrivateKeyPem;
    let signingPublicKeyPem = deps.evidenceSigningPublicKeyPem;
    if (shouldSign && (!signingPrivateKeyPem || !signingPublicKeyPem)) {
      // Generate an ephemeral key if the deployment didn't configure one.
      // The public key is returned to the caller; we do not persist it
      // anywhere else, but the package row records it for verification.
      const kp = generateEvidenceKeyPair();
      signingPrivateKeyPem = kp.privateKeyPem;
      signingPublicKeyPem = kp.publicKeyPem;
    }
    try {
      const pkg = await buildEvidencePackage(prisma, {
        tenantId: parsed.data.tenantId,
        periodStart: new Date(parsed.data.periodStart),
        periodEnd: new Date(parsed.data.periodEnd),
        eventType: parsed.data.eventType,
        ...(shouldSign ? { signingPrivateKeyPem, signingPublicKeyPem } : {}),
      });
      await audit.record({
        eventType: "evidence.built",
        tenantId: pkg.tenantId,
        agentId: "system",
        grantId: pkg.id,
        tool: "audit",
        action: "evidence.built",
        scope: "audit.evidence.built",
        requestHash: pkg.merkleRoot,
        verificationStatus: "SUCCESS",
        verificationReason: "ok",
        metadata: {
          leafCount: pkg.leafCount,
          firstSequence: pkg.firstSequence.toString(),
          lastSequence: pkg.lastSequence.toString(),
          eventType: pkg.eventTypeFilter,
        },
      });
      return reply.status(201).send({
        id: pkg.id,
        tenantId: pkg.tenantId,
        periodStart: pkg.periodStart.toISOString(),
        periodEnd: pkg.periodEnd.toISOString(),
        eventTypeFilter: pkg.eventTypeFilter,
        leafCount: pkg.leafCount,
        firstSequence: pkg.firstSequence.toString(),
        lastSequence: pkg.lastSequence.toString(),
        merkleRoot: pkg.merkleRoot,
        signingPublicKey: pkg.signingPublicKey,
        signature: pkg.signature,
        status: pkg.status,
        createdAt: pkg.createdAt.toISOString(),
      });
    } catch (err) {
      req.log.error({ err }, "evidence build failed");
      return reply.status(500).send({
        success: false,
        error: { reason: "internal_error", message: (err as Error).message },
      });
    }
  });

  app.get<{ Params: { id: string } }>("/v1/audit/evidence/:id/verify", async (req, reply) => {
    const result = await verifyEvidencePackage(prisma, req.params.id);
    return reply.send(result);
  });
};
