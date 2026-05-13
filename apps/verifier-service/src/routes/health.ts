import type { FastifyPluginAsync } from "fastify";
import type { PrismaClient } from "@eil/db";
import type Redis from "ioredis";

interface Deps {
  prisma: PrismaClient;
  redis: Redis;
}

export const healthRoutes: FastifyPluginAsync<Deps> = async (app, { prisma, redis }) => {
  app.get("/health", async () => ({ status: "ok", service: "verifier-service" }));

  app.get("/health/ready", async (_req, reply) => {
    const dbOk = await prisma
      .$queryRaw`SELECT 1`.then(() => true)
      .catch(() => false);
    const redisOk = await redis.ping().then((r) => r === "PONG").catch(() => false);
    const ok = dbOk && redisOk;
    return reply.status(ok ? 200 : 503).send({
      status: ok ? "ready" : "unready",
      checks: { db: dbOk, redis: redisOk },
    });
  });
};
