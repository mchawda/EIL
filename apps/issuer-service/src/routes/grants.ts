import type { FastifyPluginAsync } from "fastify";
import { IssueGrantInputSchema, toEnvelope, EILError, FailureReason } from "@eil/core";
import type { GrantIssuer } from "../services/grant-issuer.js";

interface Deps {
  issuer: GrantIssuer;
}

export const grantsRoutes: FastifyPluginAsync<Deps> = async (app, { issuer }) => {
  app.post("/v1/grants/issue", async (req, reply) => {
    const parsed = IssueGrantInputSchema.safeParse(req.body);
    if (!parsed.success) {
      return reply.status(400).send({
        success: false,
        error: {
          reason: FailureReason.INVALID_GRANT_SHAPE,
          message: "invalid request body",
          details: { issues: parsed.error.issues },
        },
      });
    }

    try {
      const result = await issuer.issue({ ...parsed.data, requestedBy: (req.headers["x-eil-actor"] as string) ?? undefined });
      if (result.status === "signed") {
        return reply.status(201).send({
          status: "signed",
          ...result.signed,
          constraints: result.constraints,
          matchedScope: result.matchedScope,
          severity: result.severity,
        });
      }
      return reply.status(202).send({
        status: "pending_approval",
        approval: {
          approvalRequestId: result.approval.id,
          tenantId: result.approval.tenantId,
          agentId: result.approval.agentId,
          tool: result.approval.tool,
          action: result.approval.action,
          scope: result.approval.scope,
          bodyHash: result.approval.bodyHash,
          expiresAt: result.approval.expiresAt.toISOString(),
          reasonCodes: result.reasonCodes,
          constraints: result.constraints,
        },
      });
    } catch (err) {
      if (err instanceof EILError) {
        return reply.status(err.statusCode).send(toEnvelope(err));
      }
      req.log.error({ err }, "grant issuance failed");
      const e = new EILError(FailureReason.INTERNAL_ERROR, "internal_error", {
        statusCode: 500,
      });
      return reply.status(500).send(toEnvelope(e));
    }
  });

  app.post<{ Params: { id: string }; Body: { requestBody?: unknown; tenantId: string } }>(
    "/v1/grants/from-approval/:id",
    async (req, reply) => {
      const tenantId = (req.body?.tenantId ?? (req.headers["x-eil-tenant"] as string)) || "";
      if (!tenantId) {
        return reply
          .status(400)
          .send({ success: false, error: { reason: "tenant_required", message: "tenantId required" } });
      }
      try {
        const signed = await issuer.issueFromApproval({
          tenantId,
          approvalId: req.params.id,
          requestBody: req.body?.requestBody,
          actor: (req.headers["x-eil-actor"] as string) ?? undefined,
        });
        return reply.status(201).send({ status: "signed", ...signed });
      } catch (err) {
        if (err instanceof EILError) {
          return reply.status(err.statusCode).send(toEnvelope(err));
        }
        req.log.error({ err }, "grant from approval failed");
        return reply
          .status(500)
          .send(toEnvelope(new EILError(FailureReason.INTERNAL_ERROR, "internal_error")));
      }
    },
  );
};
