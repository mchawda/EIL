import type { FastifyInstance, FastifyPluginAsync, FastifyReply, FastifyRequest } from "fastify";
import type { SignedGrant, VerifyResult } from "@eil/core";
import { HEADERS } from "@eil/core";
import { parseEILHeaders } from "./headers.js";

export interface FastifyEILPluginOptions {
  /** URL of the verifier service. */
  verifierUrl: string;
  /** Optional fetch (for tests). */
  fetch?: typeof fetch;
  /** Optional async hook for audit. */
  onVerify?: (
    req: FastifyRequest,
    info: { signed: SignedGrant; result: VerifyResult },
  ) => Promise<void> | void;
  /** Optional path predicate — only enforce on matching paths. */
  shouldEnforce?: (req: FastifyRequest) => boolean;
}

declare module "fastify" {
  interface FastifyRequest {
    eilGrant?: SignedGrant;
  }
}

/**
 * Drop-in Fastify plugin for downstream tool services that want EIL
 * enforcement. Mount it before your routes and every request will require
 * a valid signed grant matching method + path + body hash.
 */
export const fastifyEILPlugin: FastifyPluginAsync<FastifyEILPluginOptions> = async (
  app: FastifyInstance,
  opts: FastifyEILPluginOptions,
) => {
  const fetchFn = opts.fetch ?? globalThis.fetch;
  const verifierUrl = opts.verifierUrl.replace(/\/$/, "");

  app.addHook("onRequest", async (req: FastifyRequest, reply: FastifyReply) => {
    if (opts.shouldEnforce && !opts.shouldEnforce(req)) return;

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

    // For body verification, Fastify must have parsed the body by the
    // time we verify. We do that in preHandler. onRequest just stores it.
    req.eilGrant = signed;
  });

  app.addHook("preHandler", async (req: FastifyRequest, reply: FastifyReply) => {
    const signed = req.eilGrant;
    if (!signed) return;

    const res = await fetchFn(`${verifierUrl}/v1/grants/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grant: signed.grant,
        signature: signed.signature,
        requestBody: req.body ?? {},
      }),
    });
    const verifyResult = (await res.json()) as VerifyResult;

    if (opts.onVerify) {
      try {
        await opts.onVerify(req, { signed, result: verifyResult });
      } catch (err) {
        req.log.error({ err }, "eil onVerify hook failed");
      }
    }

    if (!verifyResult.valid) {
      return reply.status(401).send({
        success: false,
        error: { reason: verifyResult.reason, message: "grant verification failed" },
      });
    }
  });
};
