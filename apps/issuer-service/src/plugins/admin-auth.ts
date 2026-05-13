import type { FastifyPluginAsync, preHandlerHookHandler } from "fastify";
import fp from "fastify-plugin";
import { constantTimeEqual } from "@eil/crypto";

declare module "fastify" {
  interface FastifyRequest {
    isAdmin?: boolean;
  }
  interface FastifyInstance {
    requireAdminAuth: preHandlerHookHandler;
  }
}

interface Options {
  adminApiKey: string;
}

/**
 * Static API key gate for admin endpoints (policy + key + approval +
 * audit). For v1 this is intentionally simple — production deployments
 * should front the issuer with a proper authn proxy (mTLS, OIDC, etc.).
 *
 * The plugin both:
 *   1. Auto-protects URL prefixes (legacy convenience for global routes).
 *   2. Exposes `fastify.requireAdminAuth` as a preHandler hook so scoped
 *      route plugins can opt in without relying on URL matching.
 */
const adminAuthPluginImpl: FastifyPluginAsync<Options> = async (app, opts) => {
  app.decorateRequest("isAdmin", false);

  const requireAdminAuth: preHandlerHookHandler = async (req, reply) => {
    const provided = req.headers["x-eil-admin-key"];
    if (typeof provided !== "string" || !constantTimeEqual(provided, opts.adminApiKey)) {
      return reply.status(401).send({
        success: false,
        error: { reason: "unauthorized", message: "admin api key required" },
      });
    }
    req.isAdmin = true;
  };
  app.decorate("requireAdminAuth", requireAdminAuth);

  app.addHook("onRequest", async (req, reply) => {
    const url = req.routeOptions?.url ?? req.url;
    const needsAdmin =
      url.startsWith("/v1/policies") ||
      url.startsWith("/v1/keys") ||
      url.startsWith("/v1/audit");
    if (!needsAdmin) return;

    const provided = req.headers["x-eil-admin-key"];
    if (typeof provided !== "string" || !constantTimeEqual(provided, opts.adminApiKey)) {
      return reply.status(401).send({
        success: false,
        error: { reason: "unauthorized", message: "admin api key required" },
      });
    }
    req.isAdmin = true;
  });
};

export const adminAuthPlugin = fp(adminAuthPluginImpl, {
  name: "admin-auth",
  fastify: "5.x",
});
