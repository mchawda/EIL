import type { FastifyPluginAsync } from "fastify";
import type { VerifyResult } from "@eil/core";
import { HEADERS, FailureReason } from "@eil/core";
import { parseEILHeaders } from "@eil/sdk";
import type { UpstreamAdapter } from "../services/upstream-adapter.js";
import type { AuditLogger } from "../services/audit.js";

interface Deps {
  verifierUrl: string;
  adapter: UpstreamAdapter;
  audit: AuditLogger;
  fetchFn?: typeof fetch;
}

export const executeRoutes: FastifyPluginAsync<Deps> = async (app, deps) => {
  const fetchFn = deps.fetchFn ?? globalThis.fetch;

  /**
   * Single execution endpoint. The original tool path is encoded in the
   * grant (`grant.path` + `grant.method`); the proxy only enforces that
   * the request reached `/v1/execute`. This keeps the proxy a thin,
   * application-aware boundary instead of a mirror of every upstream API.
   */
  app.post("/v1/execute", async (req, reply) => {
    const signed = parseEILHeaders(req.headers as Record<string, string | string[] | undefined>);
    if (!signed) {
      return reply.status(401).send({
        success: false,
        error: {
          reason: "missing_grant",
          message: `EIL grant headers required (${HEADERS.GRANT}, ${HEADERS.SIGNATURE})`,
        },
      });
    }

    const body = (req.body ?? {}) as unknown;

    const verifyRes = await fetchFn(`${deps.verifierUrl.replace(/\/$/, "")}/v1/grants/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grant: signed.grant,
        signature: signed.signature,
        requestBody: body,
      }),
    });
    const verifyResult = (await verifyRes.json()) as VerifyResult;

    if (!verifyResult.valid) {
      await deps.audit.record({
        eventType: "request.failed",
        tenantId: signed.grant.tenantId,
        agentId: signed.grant.agentId,
        grantId: signed.grant.grantId,
        workflowId: signed.grant.workflowId,
        tool: signed.grant.tool,
        action: signed.grant.action,
        resource: signed.grant.resource,
        scope: signed.grant.scope,
        keyId: signed.grant.keyId,
        requestHash: signed.grant.bodyHash,
        verificationStatus: "REJECTED",
        verificationReason: verifyResult.reason,
        executed: false,
      });
      return reply.status(401).send({
        success: false,
        error: { reason: verifyResult.reason, message: "grant verification failed" },
      });
    }

    // Optional defence in depth: enforce that the proxied request matches
    // the grant's declared method.
    if (req.method.toUpperCase() !== signed.grant.method.toUpperCase()) {
      return reply.status(400).send({
        success: false,
        error: { reason: FailureReason.INVALID_METHOD, message: "method mismatch with grant" },
      });
    }

    if (!deps.adapter.hasAdapter(signed.grant.tool)) {
      await deps.audit.record({
        eventType: "request.failed",
        tenantId: signed.grant.tenantId,
        agentId: signed.grant.agentId,
        grantId: signed.grant.grantId,
        workflowId: signed.grant.workflowId,
        tool: signed.grant.tool,
        action: signed.grant.action,
        resource: signed.grant.resource,
        scope: signed.grant.scope,
        keyId: signed.grant.keyId,
        requestHash: signed.grant.bodyHash,
        verificationStatus: "ERROR",
        verificationReason: "no_adapter",
        executed: false,
      });
      return reply.status(502).send({
        success: false,
        error: { reason: "no_adapter", message: `no upstream adapter for tool=${signed.grant.tool}` },
      });
    }

    const upstream = await deps.adapter.dispatch(signed.grant, body);

    await deps.audit.record({
      eventType: "request.executed",
      tenantId: signed.grant.tenantId,
      agentId: signed.grant.agentId,
      grantId: signed.grant.grantId,
      workflowId: signed.grant.workflowId,
      tool: signed.grant.tool,
      action: signed.grant.action,
      resource: signed.grant.resource,
      scope: signed.grant.scope,
      keyId: signed.grant.keyId,
      requestHash: signed.grant.bodyHash,
      verificationStatus: upstream.status >= 400 ? "ERROR" : "SUCCESS",
      verificationReason: upstream.status >= 400 ? "upstream_error" : "ok",
      executed: true,
      upstreamStatusCode: upstream.status,
    });

    return reply.status(upstream.status).send(upstream.body);
  });
};
