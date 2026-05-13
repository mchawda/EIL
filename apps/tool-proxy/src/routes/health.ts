import type { FastifyPluginAsync } from "fastify";
import type { PrismaClient } from "@eil/db";

interface Deps {
  prisma: PrismaClient;
  verifierUrl: string;
  fetchFn?: typeof fetch;
}

export const healthRoutes: FastifyPluginAsync<Deps> = async (app, { prisma, verifierUrl, fetchFn }) => {
  const f = fetchFn ?? globalThis.fetch;
  app.get("/health", async () => ({ status: "ok", service: "tool-proxy" }));

  app.get("/health/ready", async (_req, reply) => {
    const dbOk = await prisma
      .$queryRaw`SELECT 1`.then(() => true)
      .catch(() => false);
    const verifierOk = await f(`${verifierUrl.replace(/\/$/, "")}/health`)
      .then((r) => r.ok)
      .catch(() => false);
    const ok = dbOk && verifierOk;
    return reply
      .status(ok ? 200 : 503)
      .send({ status: ok ? "ready" : "unready", checks: { db: dbOk, verifier: verifierOk } });
  });
};
