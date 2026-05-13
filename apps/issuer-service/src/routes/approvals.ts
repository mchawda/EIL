import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";
import { EILError, FailureReason, toEnvelope } from "@eil/core";
import type { ApprovalStore } from "../services/approval-store.js";
import type { AuditLogger } from "../services/audit.js";

interface Deps {
  approvalStore: ApprovalStore;
  audit: AuditLogger;
}

const DecideBody = z
  .object({
    rationale: z.string().min(1).max(2000),
  })
  .strict();

const ListQuery = z
  .object({
    tenantId: z.string().min(1).max(128),
    status: z.enum(["pending", "approved", "denied", "expired", "consumed"]).optional(),
    limit: z.coerce.number().int().positive().max(500).optional(),
  })
  .strict();

export const approvalsRoutes: FastifyPluginAsync<Deps> = async (app, { approvalStore, audit }) => {
  // Admin routes only — protect behind the existing admin auth plugin
  // by mounting them inside an authed scope.
  app.register(async (scope) => {
    scope.addHook("preHandler", scope.requireAdminAuth);

    scope.get("/v1/approvals", async (req, reply) => {
      const parsed = ListQuery.safeParse(req.query);
      if (!parsed.success) {
        return reply.status(400).send({
          success: false,
          error: { reason: "invalid_query", message: "bad query", details: parsed.error.issues },
        });
      }
      const rows = await approvalStore.list(parsed.data.tenantId, {
        status: parsed.data.status,
        limit: parsed.data.limit,
      });
      return reply.send({ items: rows.map(serialise) });
    });

    scope.get<{ Params: { id: string } }>("/v1/approvals/:id", async (req, reply) => {
      const tenantId = (req.headers["x-eil-tenant"] as string) ?? "";
      if (!tenantId) {
        return reply
          .status(400)
          .send({ success: false, error: { reason: "tenant_required", message: "x-eil-tenant header required" } });
      }
      const row = await approvalStore.get(tenantId, req.params.id);
      if (!row) {
        return reply.status(404).send({ success: false, error: { reason: "not_found", message: "approval not found" } });
      }
      return reply.send(serialise(row));
    });

    scope.post<{ Params: { id: string }; Body: unknown }>(
      "/v1/approvals/:id/approve",
      async (req, reply) => decide(req, reply, "approved"),
    );
    scope.post<{ Params: { id: string }; Body: unknown }>(
      "/v1/approvals/:id/deny",
      async (req, reply) => decide(req, reply, "denied"),
    );

    async function decide(
      req: FastifyRequest<{ Params: { id: string }; Body: unknown }>,
      reply: FastifyReply,
      decision: "approved" | "denied",
    ) {
      const tenantId = (req.headers["x-eil-tenant"] as string) ?? "";
      const actor = (req.headers["x-eil-actor"] as string) ?? "admin";
      if (!tenantId) {
        return reply
          .status(400)
          .send({ success: false, error: { reason: "tenant_required", message: "x-eil-tenant header required" } });
      }
      const parsed = DecideBody.safeParse(req.body);
      if (!parsed.success) {
        return reply.status(400).send({
          success: false,
          error: { reason: "invalid_body", message: "rationale required", details: parsed.error.issues },
        });
      }
      try {
        const row = await approvalStore.decide(tenantId, req.params.id, decision, actor, parsed.data.rationale);
        await audit.record({
          eventType: decision === "approved" ? "approval.granted" : "approval.denied",
          tenantId,
          agentId: row.agentId,
          grantId: row.id,
          tool: row.tool,
          action: row.action,
          resource: row.resource,
          scope: row.scope,
          requestHash: row.bodyHash,
          verificationStatus: decision === "approved" ? "SUCCESS" : "DENIED",
          verificationReason: decision === "approved" ? "ok" : FailureReason.APPROVAL_DENIED,
          severity: "medium",
          metadata: {
            approvalRequestId: row.id,
            decidedBy: actor,
            rationale: parsed.data.rationale,
          },
        });
        return reply.send(serialise(row));
      } catch (err) {
        if ((err as Error).message === "approval_not_pending") {
          return reply.status(409).send({
            success: false,
            error: { reason: "approval_not_pending", message: "approval is not in pending state" },
          });
        }
        if (err instanceof EILError) return reply.status(err.statusCode).send(toEnvelope(err));
        req.log.error({ err }, "approval decide failed");
        return reply.status(500).send(toEnvelope(new EILError(FailureReason.INTERNAL_ERROR, "internal_error")));
      }
    }
  });
};

function serialise(row: import("@eil/core").ApprovalRequestRow) {
  return {
    approvalRequestId: row.id,
    tenantId: row.tenantId,
    agentId: row.agentId,
    workflowId: row.workflowId,
    tool: row.tool,
    action: row.action,
    resource: row.resource,
    method: row.method,
    path: row.path,
    scope: row.scope,
    bodyHash: row.bodyHash,
    status: row.status,
    reasonCodes: row.reasonCodes,
    constraints: row.constraints,
    requestedBy: row.requestedBy,
    rationale: row.rationale,
    decidedBy: row.decidedBy,
    decidedAt: row.decidedAt?.toISOString(),
    expiresAt: row.expiresAt.toISOString(),
    consumedGrantId: row.consumedGrantId,
    consumedAt: row.consumedAt?.toISOString(),
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

// Augment fastify with admin-auth typing
declare module "fastify" {
  interface FastifyInstance {
    requireAdminAuth: import("fastify").preHandlerHookHandler;
  }
}
