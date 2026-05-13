import Fastify from "fastify";
import sensible from "@fastify/sensible";
import { loadConfig } from "./config.js";
import { getPrisma, shutdownPrisma } from "./db.js";
import { getRedis, shutdownRedis } from "./redis.js";
import { loadMasterKey } from "@eil/crypto";
import { KeyManager } from "./services/key-manager.js";
import { PolicyStore } from "./services/policy-store.js";
import { AuditLogger } from "./services/audit.js";
import { ApprovalStore } from "./services/approval-store.js";
import { GrantIssuer } from "./services/grant-issuer.js";
import { adminAuthPlugin } from "./plugins/admin-auth.js";
import { grantsRoutes } from "./routes/grants.js";
import { policiesRoutes } from "./routes/policies.js";
import { keysRoutes } from "./routes/keys.js";
import { approvalsRoutes } from "./routes/approvals.js";
import { healthRoutes } from "./routes/health.js";

export async function buildServer() {
  const cfg = loadConfig();

  const app = Fastify({
    logger: {
      level: cfg.LOG_LEVEL,
      ...(cfg.NODE_ENV === "development"
        ? { transport: { target: "pino-pretty", options: { translateTime: "HH:MM:ss" } } }
        : {}),
    },
    bodyLimit: 1 * 1024 * 1024,
    disableRequestLogging: false,
  });

  await app.register(sensible);

  const prisma = getPrisma();
  const redis = getRedis(cfg.REDIS_URL);
  const masterKey = loadMasterKey(cfg.KMS_MASTER_KEY);

  const keyManager = new KeyManager({ prisma, masterKey });
  const policyStore = new PolicyStore(prisma);
  const audit = new AuditLogger(prisma);
  const approvalStore = new ApprovalStore(prisma);
  const issuer = new GrantIssuer({
    keyManager,
    policyStore,
    approvalStore,
    audit,
    defaultTtlSeconds: cfg.GRANT_DEFAULT_TTL_SECONDS,
    maxTtlSeconds: cfg.GRANT_MAX_TTL_SECONDS,
  });

  await app.register(adminAuthPlugin, { adminApiKey: cfg.ADMIN_API_KEY });
  await app.register(grantsRoutes, { issuer });
  await app.register(policiesRoutes, { policyStore, audit });
  await app.register(keysRoutes, { keyManager, audit, redis });
  await app.register(approvalsRoutes, { approvalStore, audit });
  await app.register(healthRoutes, { prisma, redis });

  app.setErrorHandler((err, req, reply) => {
    req.log.error({ err }, "unhandled error");
    reply.status(500).send({
      success: false,
      error: { reason: "internal_error", message: "internal error" },
    });
  });

  return { app, cfg, shutdown: async () => {
    await app.close();
    await shutdownPrisma();
    await shutdownRedis();
  } };
}

const isMain = import.meta.main ?? import.meta.path === Bun.main;
if (isMain) {
  const { app, cfg, shutdown } = await buildServer();
  try {
    await app.listen({ host: cfg.ISSUER_HOST, port: cfg.ISSUER_PORT });
    app.log.info(`issuer-service listening on http://${cfg.ISSUER_HOST}:${cfg.ISSUER_PORT}`);
  } catch (err) {
    app.log.error({ err }, "failed to start issuer-service");
    await shutdown();
    process.exit(1);
  }
  for (const sig of ["SIGINT", "SIGTERM"] as const) {
    process.on(sig, async () => {
      app.log.info(`received ${sig}, shutting down`);
      await shutdown();
      process.exit(0);
    });
  }
}
