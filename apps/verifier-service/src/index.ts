import Fastify from "fastify";
import sensible from "@fastify/sensible";
import { loadConfig } from "./config.js";
import { getPrisma, shutdownPrisma } from "./db.js";
import { getRedis, shutdownRedis } from "./redis.js";
import { loadMasterKey } from "@eil/crypto";
import { NonceStore } from "./services/nonce-store.js";
import { KeyResolver } from "./services/key-resolver.js";
import { AuditLogger } from "./services/audit.js";
import { GrantVerifier } from "./services/grant-verifier.js";
import { grantsRoutes } from "./routes/grants.js";
import { auditRoutes } from "./routes/audit.js";
import { healthRoutes } from "./routes/health.js";
import { adminAuthPlugin } from "./plugins/admin-auth.js";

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
  });

  await app.register(sensible);

  const prisma = getPrisma();
  const redis = getRedis(cfg.REDIS_URL);
  const masterKey = loadMasterKey(cfg.KMS_MASTER_KEY);

  const nonceStore = new NonceStore(redis);
  const keyResolver = new KeyResolver(prisma, redis, masterKey);
  const audit = new AuditLogger(prisma);
  const verifier = new GrantVerifier({
    nonceStore,
    keyResolver,
    audit,
    clockSkewSeconds: cfg.GRANT_CLOCK_SKEW_SECONDS,
  });

  await app.register(adminAuthPlugin, { adminApiKey: cfg.ADMIN_API_KEY });
  await app.register(grantsRoutes, { verifier });
  await app.register(auditRoutes, {
    audit,
    prisma,
    ...(cfg.EVIDENCE_PRIVATE_KEY_PEM ? { evidenceSigningPrivateKeyPem: cfg.EVIDENCE_PRIVATE_KEY_PEM } : {}),
    ...(cfg.EVIDENCE_PUBLIC_KEY_PEM ? { evidenceSigningPublicKeyPem: cfg.EVIDENCE_PUBLIC_KEY_PEM } : {}),
  });
  await app.register(healthRoutes, { prisma, redis });

  return {
    app,
    cfg,
    verifier,
    shutdown: async () => {
      await app.close();
      await shutdownPrisma();
      await shutdownRedis();
    },
  };
}

const isMain = import.meta.main ?? import.meta.path === Bun.main;
if (isMain) {
  const { app, cfg, shutdown } = await buildServer();
  try {
    await app.listen({ host: cfg.VERIFIER_HOST, port: cfg.VERIFIER_PORT });
    app.log.info(`verifier-service listening on http://${cfg.VERIFIER_HOST}:${cfg.VERIFIER_PORT}`);
  } catch (err) {
    app.log.error({ err }, "failed to start verifier-service");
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
