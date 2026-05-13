/**
 * Seed demo policies so the demo flow has something to talk to.
 *
 *   bun run scripts/seed.ts
 */
import { EILClient } from "@eil/sdk";
import type { AgentPolicyDocument } from "@eil/core";

const issuerUrl = process.env.ISSUER_URL ?? "http://localhost:4001";
const verifierUrl = process.env.VERIFIER_URL ?? "http://localhost:4002";
const toolProxyUrl = process.env.TOOL_PROXY_URL ?? "http://localhost:4003";
const adminApiKey = process.env.ADMIN_API_KEY ?? "dev-admin-key-change-me";

const client = new EILClient({ issuerUrl, verifierUrl, toolProxyUrl, adminApiKey });

const policies: AgentPolicyDocument[] = [
  {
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
  },
  {
    tenantId: "tenant_demo",
    agentId: "agent_underwriter",
    allowedScopes: ["crm.contact.read", "policy.quote.generate"],
    deniedScopes: ["payment.*", "admin.*"],
    conditions: { environments: ["prod"], maxTtlSeconds: 15 },
  },
];

async function main() {
  console.log(`Seeding policies against ${issuerUrl}…`);
  for (const p of policies) {
    await client.putPolicy(p);
    console.log(`  ✓ ${p.tenantId}/${p.agentId} (${p.allowedScopes.length} scopes)`);
  }
  console.log("Done.");
}

await main();
