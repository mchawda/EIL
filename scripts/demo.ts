/**
 * End-to-end EIL demo. Walks through:
 *  1. Allowed call succeeds.
 *  2. Replay of the same grant is rejected.
 *  3. Body tampering is rejected.
 *  4. Out-of-scope call is denied at issuance time.
 *  5. Revoked key blocks subsequent verifications.
 *
 * Run against a running stack:
 *
 *   bun run scripts/seed.ts   # once, to install policies
 *   bun run scripts/demo.ts
 */
import { EILClient, buildEILHeaders } from "@eil/sdk";

const issuerUrl = process.env.ISSUER_URL ?? "http://localhost:4001";
const verifierUrl = process.env.VERIFIER_URL ?? "http://localhost:4002";
const toolProxyUrl = process.env.TOOL_PROXY_URL ?? "http://localhost:4003";
const adminApiKey = process.env.ADMIN_API_KEY ?? "dev-admin-key-change-me";

const c = new EILClient({ issuerUrl, verifierUrl, toolProxyUrl, adminApiKey });

const tenantId = "tenant_demo";
const agentId = "agent_demo";

function banner(s: string) {
  const bar = "─".repeat(s.length + 4);
  console.log(`\n${bar}\n  ${s}\n${bar}`);
}

async function step1_allowedCall() {
  banner("STEP 1 — allowed call via tool-proxy succeeds");
  const body = { name: "Alice Demo", email: "alice@example.com" };
  const res = await c.invoke<{ ok: boolean; contact?: { id: string } }>({
    tenantId,
    agentId,
    tool: "crm",
    action: "contact.create",
    method: "POST",
    path: "/crm/contacts",
    requestBody: body,
    environment: "prod",
  });
  console.log(`  proxy status: ${res.status}`);
  console.log(`  upstream body:`, res.data);
  console.log(`  grantId used: ${res.signed.grant.grantId}`);
}

async function step2_replayBlocked() {
  banner("STEP 2 — replay of a used grant is rejected");
  const body = { name: "Replay Test", email: "replay@example.com" };
  const signed = await c.issueGrant({
    tenantId, agentId,
    tool: "crm", action: "contact.create",
    method: "POST", path: "/crm/contacts",
    requestBody: body, environment: "prod",
  });
  const first = await c.verifyGrant({ grant: signed.grant, signature: signed.signature, requestBody: body });
  console.log(`  first verify: valid=${first.valid} reason=${first.reason}`);
  const second = await c.verifyGrant({ grant: signed.grant, signature: signed.signature, requestBody: body });
  console.log(`  second verify: valid=${second.valid} reason=${second.reason}  ⇐ expect "replay_detected"`);
}

async function step3_bodyTamperBlocked() {
  banner("STEP 3 — body tampering is rejected");
  const body = { name: "Tamper Test", email: "tamper@example.com" };
  const signed = await c.issueGrant({
    tenantId, agentId,
    tool: "crm", action: "contact.create",
    method: "POST", path: "/crm/contacts",
    requestBody: body, environment: "prod",
  });
  const tampered = { ...body, name: "Mallory" };
  const result = await c.verifyGrant({ grant: signed.grant, signature: signed.signature, requestBody: tampered });
  console.log(`  tampered verify: valid=${result.valid} reason=${result.reason}  ⇐ expect "body_hash_mismatch"`);
}

async function step4_outOfScopeDenied() {
  banner("STEP 4 — out-of-scope action is denied at issuance");
  try {
    await c.issueGrant({
      tenantId, agentId,
      tool: "payment", action: "refund.issue",
      method: "POST", path: "/payments/refund",
      requestBody: { amount: 999 },
      environment: "prod",
    });
    console.log("  unexpected: issuer returned a grant (this should not happen)");
  } catch (err) {
    console.log(`  issuance denied:`, String(err).slice(0, 200));
  }
}

async function step5_revokedKey() {
  banner("STEP 5 — revoked signing key blocks subsequent calls");
  const body = { name: "Revoke Demo", email: "revoke@example.com" };
  const signed = await c.issueGrant({
    tenantId, agentId,
    tool: "crm", action: "contact.create",
    method: "POST", path: "/crm/contacts",
    requestBody: body, environment: "prod",
  });
  console.log(`  issued grant with keyId=${signed.grant.keyId}`);
  await c.revokeKey(tenantId, signed.grant.keyId);
  console.log(`  revoked keyId=${signed.grant.keyId}`);
  const result = await c.verifyGrant({ grant: signed.grant, signature: signed.signature, requestBody: body });
  console.log(`  post-revoke verify: valid=${result.valid} reason=${result.reason}  ⇐ expect "revoked_key"`);
}

async function step6_auditTrail() {
  banner("STEP 6 — audit trail summary");
  const res = await c.searchAudit({ tenantId, limit: 50 });
  type AuditRow = { eventType?: string };
  const events = res.events as unknown as AuditRow[];
  const byType = new Map<string, number>();
  for (const e of events) {
    const k = e.eventType ?? "unknown";
    byType.set(k, (byType.get(k) ?? 0) + 1);
  }
  for (const [k, v] of [...byType.entries()].sort()) {
    console.log(`  ${k.padEnd(20)} ${v}`);
  }
}

async function main() {
  try {
    await step1_allowedCall();
    await step2_replayBlocked();
    await step3_bodyTamperBlocked();
    await step4_outOfScopeDenied();
    await step5_revokedKey();
    await step6_auditTrail();
    console.log("\nDemo complete. ✅");
  } catch (err) {
    console.error("Demo failed:", err);
    process.exit(1);
  }
}

await main();
// Avoid hanging on ioredis/prisma connection pools by exiting.
process.exit(0);

// silence unused import warning when run via bun:
void buildEILHeaders;
