import type { FastifyPluginAsync } from "fastify";
import { z } from "zod";
import type Redis from "ioredis";
import type { KeyManager } from "../services/key-manager.js";
import type { AuditLogger } from "../services/audit.js";
import { EILError, FailureReason, toEnvelope } from "@eil/core";

interface Deps {
  keyManager: KeyManager;
  audit: AuditLogger;
  redis: Redis;
}

const CreateBody = z
  .object({
    tenantId: z.string().min(1).max(128),
    keyId: z.string().min(1).max(128).optional(),
  })
  .strict();

const RevokeBody = z
  .object({
    tenantId: z.string().min(1).max(128),
    keyId: z.string().min(1).max(128),
  })
  .strict();

export const keysRoutes: FastifyPluginAsync<Deps> = async (app, { keyManager, audit, redis }) => {
  app.post("/v1/keys", async (req, reply) => {
    const parsed = CreateBody.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({
        success: false,
        error: { reason: "invalid_body", message: "invalid request body" },
      });
    }
    const { keyId } = await keyManager.createKey(parsed.data.tenantId, parsed.data.keyId);
    await audit.record({
      eventType: "key.rotated",
      tenantId: parsed.data.tenantId,
      agentId: "system",
      grantId: "n/a",
      tool: "keys",
      action: "create",
      keyId,
      requestHash: "n/a",
      verificationStatus: "SUCCESS",
    });
    return reply.status(201).send({ keyId });
  });

  app.post("/v1/keys/revoke", async (req, reply) => {
    const parsed = RevokeBody.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({
        success: false,
        error: { reason: "invalid_body", message: "invalid request body" },
      });
    }
    try {
      await keyManager.revokeKey(parsed.data.tenantId, parsed.data.keyId);
      // Cache the revocation so the verifier sees it instantly without a
      // round-trip to Postgres. TTL = grant max TTL + skew (50s is fine).
      await redis.setex(
        `revoked_key:${parsed.data.tenantId}:${parsed.data.keyId}`,
        60,
        "1",
      );
      await audit.record({
        eventType: "key.revoked",
        tenantId: parsed.data.tenantId,
        agentId: "system",
        grantId: "n/a",
        tool: "keys",
        action: "revoke",
        keyId: parsed.data.keyId,
        requestHash: "n/a",
        verificationStatus: "SUCCESS",
      });
      return reply.send({ ok: true });
    } catch (err) {
      if (err instanceof EILError) {
        return reply.status(err.statusCode).send(toEnvelope(err));
      }
      const e = new EILError(FailureReason.INTERNAL_ERROR, "internal_error", { statusCode: 500 });
      return reply.status(500).send(toEnvelope(e));
    }
  });
};
