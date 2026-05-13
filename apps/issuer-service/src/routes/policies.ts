import type { FastifyPluginAsync } from "fastify";
import { AgentPolicyDocumentSchema, FailureReason } from "@eil/core";
import type { PolicyStore } from "../services/policy-store.js";
import type { AuditLogger } from "../services/audit.js";

interface Deps {
  policyStore: PolicyStore;
  audit: AuditLogger;
}

export const policiesRoutes: FastifyPluginAsync<Deps> = async (app, { policyStore, audit }) => {
  app.get<{ Params: { tenantId: string; agentId: string } }>(
    "/v1/policies/:tenantId/:agentId",
    async (req, reply) => {
      const { tenantId, agentId } = req.params;
      const policy = await policyStore.get(tenantId, agentId);
      if (!policy) {
        return reply.status(404).send({
          success: false,
          error: { reason: "not_found", message: "policy not found" },
        });
      }
      return reply.send({ success: true, policy });
    },
  );

  app.put<{ Params: { tenantId: string; agentId: string } }>(
    "/v1/policies/:tenantId/:agentId",
    async (req, reply) => {
      const parsed = AgentPolicyDocumentSchema.safeParse(req.body);
      if (!parsed.success) {
        return reply.status(400).send({
          success: false,
          error: {
            reason: FailureReason.INVALID_GRANT_SHAPE,
            message: "invalid policy",
            details: { issues: parsed.error.issues },
          },
        });
      }
      const { tenantId, agentId } = req.params;
      if (parsed.data.tenantId !== tenantId || parsed.data.agentId !== agentId) {
        return reply.status(400).send({
          success: false,
          error: { reason: "tenant_agent_mismatch", message: "body must match url" },
        });
      }
      const saved = await policyStore.upsert(parsed.data);
      await audit.record({
        eventType: "policy.updated",
        tenantId,
        agentId,
        grantId: "n/a",
        tool: "policy",
        action: "updated",
        requestHash: "n/a",
        verificationStatus: "SUCCESS",
        metadata: { allowedScopes: saved.allowedScopes.length },
      });
      return reply.status(200).send({ success: true, policy: saved });
    },
  );
};
