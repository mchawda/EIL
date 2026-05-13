import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { isInfraReady, SAMPLE_POLICY, startHarness, type Harness } from "../harness.js";

const itInfra = isInfraReady() ? describe : describe.skip;
let h: Harness;

itInfra("adversarial: revoked / unknown keys", () => {
  beforeAll(async () => { h = await startHarness(); });
  beforeEach(async () => { await h.reset(); await h.putPolicy(SAMPLE_POLICY); });
  afterAll(async () => { await h.shutdown(); });

  test("grant signed with revoked key is rejected", async () => {
    const body = { name: "Alice", email: "alice@example.com" };
    const signed = await h.client.issueGrant({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: body,
      environment: "prod",
    });
    await h.client.revokeKey(SAMPLE_POLICY.tenantId, signed.grant.keyId);

    const result = await h.client.verifyGrant({
      grant: signed.grant,
      signature: signed.signature,
      requestBody: body,
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe("revoked_key");
  });

  test("grant claiming an unknown keyId is rejected", async () => {
    const body = { name: "Alice", email: "alice@example.com" };
    const signed = await h.client.issueGrant({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: body,
      environment: "prod",
    });
    const evil = { ...signed.grant, keyId: "kid_nonexistent" };
    const result = await h.client.verifyGrant({
      grant: evil,
      signature: signed.signature,
      requestBody: body,
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe("unknown_key");
  });
});
