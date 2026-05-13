import type { FastifyPluginAsync } from "fastify";
import { constantTimeEqual } from "@eil/crypto";

interface Options {
  adminApiKey: string;
}

export const adminAuthPlugin: FastifyPluginAsync<Options> = async (app, opts) => {
  app.addHook("onRequest", async (req, reply) => {
    const url = req.routeOptions?.url ?? req.url;
    if (!url.startsWith("/v1/audit")) return;
    const provided = req.headers["x-eil-admin-key"];
    if (typeof provided !== "string" || !constantTimeEqual(provided, opts.adminApiKey)) {
      return reply.status(401).send({
        success: false,
        error: { reason: "unauthorized", message: "admin api key required" },
      });
    }
  });
};
