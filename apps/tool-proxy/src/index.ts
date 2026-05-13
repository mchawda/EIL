import Fastify from "fastify";
import sensible from "@fastify/sensible";
import { loadConfig } from "./config.js";
import { getPrisma, shutdownPrisma } from "./db.js";
import { AuditLogger } from "./services/audit.js";
import { UpstreamAdapter } from "./services/upstream-adapter.js";
import { mockCrmHandler } from "./services/mock-crm.js";
import { executeRoutes } from "./routes/execute.js";
import { healthRoutes } from "./routes/health.js";

export async function buildServer(overrides?: {
  fetchFn?: typeof fetch;
  registerExtraAdapters?: (adapter: UpstreamAdapter) => void;
}) {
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
  const audit = new AuditLogger(prisma);
  const adapter = new UpstreamAdapter();
  adapter.register("crm", mockCrmHandler);
  overrides?.registerExtraAdapters?.(adapter);

  await app.register(executeRoutes, {
    verifierUrl: cfg.VERIFIER_URL,
    adapter,
    audit,
    ...(overrides?.fetchFn ? { fetchFn: overrides.fetchFn } : {}),
  });
  await app.register(healthRoutes, {
    prisma,
    verifierUrl: cfg.VERIFIER_URL,
    ...(overrides?.fetchFn ? { fetchFn: overrides.fetchFn } : {}),
  });

  return {
    app,
    cfg,
    adapter,
    shutdown: async () => {
      await app.close();
      await shutdownPrisma();
    },
  };
}

const isMain = import.meta.main ?? import.meta.path === Bun.main;
if (isMain) {
  const { app, cfg, shutdown } = await buildServer();
  try {
    await app.listen({ host: cfg.TOOL_PROXY_HOST, port: cfg.TOOL_PROXY_PORT });
    app.log.info(`tool-proxy listening on http://${cfg.TOOL_PROXY_HOST}:${cfg.TOOL_PROXY_PORT}`);
  } catch (err) {
    app.log.error({ err }, "failed to start tool-proxy");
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
