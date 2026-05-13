import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { isInfraReady, SAMPLE_POLICY, startHarness, type Harness } from "../harness.js";

const itInfra = isInfraReady() ? describe : describe.skip;

let h: Harness;

itInfra("integration: issue → verify happy path", () => {
  beforeAll(async () => {
    h = await startHarness();
  });
  beforeEach(async () => {
    await h.reset();
    await h.putPolicy(SAMPLE_POLICY);
  });
  afterAll(async () => {
    await h.shutdown();
  });

  test("a freshly-issued grant verifies on first use", async () => {
    const signed = await h.client.issueGrant({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: { name: "Alice", email: "alice@example.com" },
      environment: "prod",
    });

    expect(signed.grant.scope).toBe("crm.contact.create");
    expect(signed.grant.bodyHash.startsWith("sha256:")).toBe(true);
    expect(signed.signature.length).toBeGreaterThan(0);

    const result = await h.client.verifyGrant({
      grant: signed.grant,
      signature: signed.signature,
      requestBody: { name: "Alice", email: "alice@example.com" },
    });
    expect(result.valid).toBe(true);
    expect(result.reason).toBe("ok");
  });

  test("policy-denied request never returns a grant", async () => {
    let threw = false;
    try {
      await h.client.issueGrant({
        tenantId: SAMPLE_POLICY.tenantId,
        agentId: SAMPLE_POLICY.agentId,
        tool: "payment",
        action: "refund.issue",
        method: "POST",
        path: "/payments/refund",
        requestBody: { amount: 100 },
        environment: "prod",
      });
    } catch (err) {
      threw = true;
      expect(String(err)).toMatch(/policy_denied|scope_mismatch/);
    }
    expect(threw).toBe(true);
  });

  test("body order does not affect hash (canonical body)", async () => {
    const signed = await h.client.issueGrant({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: { email: "a@example.com", name: "Alice" },
      environment: "prod",
    });
    // Verifier receives same content in different key order; should still match.
    const result = await h.client.verifyGrant({
      grant: signed.grant,
      signature: signed.signature,
      requestBody: { name: "Alice", email: "a@example.com" },
    });
    expect(result.valid).toBe(true);
  });

  test("audit log contains issue + verify events", async () => {
    const signed = await h.client.issueGrant({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: { name: "Bob", email: "bob@example.com" },
      environment: "prod",
    });
    await h.client.verifyGrant({
      grant: signed.grant,
      signature: signed.signature,
      requestBody: { name: "Bob", email: "bob@example.com" },
    });

    const events = await h.client.searchAudit({ tenantId: SAMPLE_POLICY.tenantId });
    const types = events.events.map((e: { eventType?: string }) => e.eventType);
    expect(types).toContain("grant.issued");
    expect(types).toContain("grant.verified");
  });
});
