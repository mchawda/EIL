import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { isInfraReady, SAMPLE_POLICY, startHarness, type Harness } from "../harness.js";

const itInfra = isInfraReady() ? describe : describe.skip;

let h: Harness;

itInfra("adversarial: replay protection", () => {
  beforeAll(async () => { h = await startHarness(); });
  beforeEach(async () => { await h.reset(); await h.putPolicy(SAMPLE_POLICY); });
  afterAll(async () => { await h.shutdown(); });

  test("replaying the same grant after success is rejected", async () => {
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

    const first = await h.client.verifyGrant({ grant: signed.grant, signature: signed.signature, requestBody: body });
    expect(first.valid).toBe(true);

    const second = await h.client.verifyGrant({ grant: signed.grant, signature: signed.signature, requestBody: body });
    expect(second.valid).toBe(false);
    expect(second.reason).toBe("replay_detected");
  });

  test("parallel replay: only one verification succeeds", async () => {
    const body = { name: "Bob", email: "bob@example.com" };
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

    const N = 10;
    const results = await Promise.all(
      Array.from({ length: N }, () =>
        h.client.verifyGrant({ grant: signed.grant, signature: signed.signature, requestBody: body }),
      ),
    );
    const passes = results.filter((r) => r.valid).length;
    const fails = results.filter((r) => !r.valid && r.reason === "replay_detected").length;
    expect(passes).toBe(1);
    expect(fails).toBe(N - 1);
  });

  test("replaying through tool-proxy is blocked at verify step", async () => {
    const body = { name: "Carol", email: "carol@example.com" };
    const first = await h.client.invoke({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: body,
      environment: "prod",
    });
    expect(first.status).toBe(201);

    // Reuse the same signed grant against the proxy.
    const replay = await h.proxy.inject({
      method: "POST",
      url: "/v1/execute",
      headers: {
        "content-type": "application/json",
        "x-eil-grant": Buffer.from(JSON.stringify(first.signed.grant), "utf8").toString("base64"),
        "x-eil-signature": first.signed.signature,
      },
      payload: JSON.stringify(body),
    });
    expect(replay.statusCode).toBe(401);
    const payload = JSON.parse(replay.payload) as { error?: { reason?: string } };
    expect(payload.error?.reason).toBe("replay_detected");
  });
});
