/**
 * Shared integration test harness. Spins up all three services in-process
 * and wires their inter-service `fetch` calls to point at each other via
 * Fastify's `inject` API — no real network sockets, no port conflicts.
 *
 * Requires DATABASE_URL + REDIS_URL pointing at a working Postgres / Redis.
 * Tests using this harness will be skipped automatically when env is unset.
 */
import { createPrisma, type PrismaClient } from "@eil/db";
import Redis from "ioredis";
import type { FastifyInstance } from "fastify";

import { buildServer as buildIssuer } from "../apps/issuer-service/src/index.js";
import { buildServer as buildVerifier } from "../apps/verifier-service/src/index.js";
import { buildServer as buildToolProxy } from "../apps/tool-proxy/src/index.js";

import { EILClient } from "@eil/sdk";
import type { AgentPolicyDocument } from "@eil/core";

export interface Harness {
  issuer: FastifyInstance;
  verifier: FastifyInstance;
  proxy: FastifyInstance;
  client: EILClient;
  prisma: PrismaClient;
  redis: Redis;
  adminApiKey: string;
  /** Reset DB + Redis state. Call between tests for isolation. */
  reset(): Promise<void>;
  putPolicy(policy: AgentPolicyDocument): Promise<void>;
  shutdown(): Promise<void>;
}

export function isInfraReady(): boolean {
  return !!(process.env.DATABASE_URL && process.env.REDIS_URL);
}

export async function startHarness(): Promise<Harness> {
  if (!isInfraReady()) {
    throw new Error("Integration test infra not available. Set DATABASE_URL and REDIS_URL.");
  }
  if (!process.env.KMS_MASTER_KEY) {
    throw new Error("KMS_MASTER_KEY must be set so tests use the same key as the rest of the stack");
  }

  // Force consistent envs so each buildServer() sees what we expect.
  process.env.ADMIN_API_KEY = process.env.ADMIN_API_KEY ?? "test-admin-key";
  process.env.GRANT_MAX_TTL_SECONDS ??= "30";
  process.env.GRANT_DEFAULT_TTL_SECONDS ??= "30";
  process.env.GRANT_CLOCK_SKEW_SECONDS ??= "5";
  process.env.LOG_LEVEL ??= "error";
  process.env.NODE_ENV ??= "test";
  process.env.VERIFIER_URL ??= "http://verifier.local"; // not actually used; we inject

  const { app: issuerApp } = await buildIssuer();
  const { app: verifierApp } = await buildVerifier();

  type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

  // Inter-service fetch impl that routes verifier-URLs into Fastify inject.
  const interFetch: FetchLike = async (input, init) => {
    const url = typeof input === "string" ? input : (input as URL).toString();
    if (url.includes(process.env.VERIFIER_URL ?? "verifier.local") || url.includes("verifier.local")) {
      const u = new URL(url);
      const res = await verifierApp.inject({
        method: (init?.method ?? "GET") as never,
        url: u.pathname + u.search,
        headers: init?.headers as Record<string, string> | undefined,
        payload: typeof init?.body === "string" ? init.body : undefined,
      });
      return new Response(res.payload, { status: res.statusCode, headers: res.headers as never });
    }
    return await globalThis.fetch(url, init);
  };

  const { app: proxyApp } = await buildToolProxy({ fetchFn: interFetch as unknown as typeof fetch });

  await Promise.all([issuerApp.ready(), verifierApp.ready(), proxyApp.ready()]);

  // SDK client wired to fastify inject so tests work without listening
  // on real ports.
  const clientFetch: FetchLike = async (input, init) => {
    const url = typeof input === "string" ? input : (input as URL).toString();
    const u = new URL(url);
    const route = u.pathname + u.search;
    const method = (init?.method ?? "GET") as never;
    const headers = init?.headers as Record<string, string> | undefined;
    const payload = typeof init?.body === "string" ? init.body : undefined;
    let target: FastifyInstance;
    if (u.host.includes("issuer")) target = issuerApp;
    else if (u.host.includes("verifier")) target = verifierApp;
    else if (u.host.includes("proxy") || u.host.includes("tool")) target = proxyApp;
    else throw new Error(`unknown harness host: ${u.host}`);
    const res = await target.inject({ method, url: route, headers, payload });
    return new Response(res.payload, { status: res.statusCode, headers: res.headers as never });
  };

  const client = new EILClient({
    issuerUrl: "http://issuer.local",
    verifierUrl: "http://verifier.local",
    toolProxyUrl: "http://proxy.local",
    adminApiKey: process.env.ADMIN_API_KEY!,
    fetch: clientFetch as unknown as typeof fetch,
  });

  const prisma: PrismaClient = createPrisma({ databaseUrl: process.env.DATABASE_URL! });
  const redis = new Redis(process.env.REDIS_URL!);

  const reset = async () => {
    await prisma.$transaction([
      prisma.auditEvidencePackage.deleteMany({}),
      prisma.approvalRequest.deleteMany({}),
      prisma.executionAuditEvent.deleteMany({}),
      prisma.auditChainHead.deleteMany({}),
      prisma.signingKey.deleteMany({}),
      prisma.agentPolicy.deleteMany({}),
    ]);
    // Flush any test-scoped redis keys (nonce + revoked_key prefixes).
    const patterns = ["nonce:*", "revoked_key:*"];
    for (const p of patterns) {
      const keys = await redis.keys(p);
      if (keys.length > 0) await redis.del(...keys);
    }
  };

  const putPolicy = async (policy: AgentPolicyDocument) => {
    await client.putPolicy(policy);
  };

  return {
    issuer: issuerApp,
    verifier: verifierApp,
    proxy: proxyApp,
    client,
    prisma,
    redis,
    adminApiKey: process.env.ADMIN_API_KEY!,
    reset,
    putPolicy,
    shutdown: async () => {
      await issuerApp.close();
      await verifierApp.close();
      await proxyApp.close();
      await prisma.$disconnect();
      await redis.quit().catch(() => undefined);
    },
  };
}

export const SAMPLE_POLICY: AgentPolicyDocument = {
  tenantId: "tenant_demo",
  agentId: "agent_demo",
  allowedScopes: [
    "crm.contact.create",
    "crm.contact.read",
    "email.send",
    "policy.quote.generate",
  ],
  deniedScopes: ["payment.refund.issue", "admin.*"],
  conditions: { environments: ["prod", "test"], maxTtlSeconds: 30 },
};
