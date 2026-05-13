import type { FastifyPluginAsync } from "fastify";
import { VerifyGrantInputSchema, FailureReason } from "@eil/core";
import type { GrantVerifier } from "../services/grant-verifier.js";

interface Deps {
  verifier: GrantVerifier;
}

export const grantsRoutes: FastifyPluginAsync<Deps> = async (app, { verifier }) => {
  app.post("/v1/grants/verify", async (req, reply) => {
    const parsed = VerifyGrantInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(200).send({
        valid: false,
        reason: FailureReason.INVALID_GRANT_SHAPE,
      });
    }
    const { grant, signature, requestBody, expectedTenantId, expectedAgentId, clockSkewSeconds } =
      parsed.data;
    const result = await verifier.verify(
      { grant, signature },
      {
        ...(expectedTenantId ? { expectedTenantId } : {}),
        ...(expectedAgentId ? { expectedAgentId } : {}),
        ...(clockSkewSeconds !== undefined ? { clockSkewSeconds } : {}),
        requestBody,
      },
    );
    // We always return 200 with a structured `valid: false` for predictable
    // client handling. 4xx/5xx are reserved for genuine API misuse.
    return reply.status(200).send(result);
  });
};
