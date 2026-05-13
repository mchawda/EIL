import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { isInfraReady, SAMPLE_POLICY, startHarness, type Harness } from "../harness.js";

const itInfra = isInfraReady() ? describe : describe.skip;

let h: Harness;

itInfra("integration: tool-proxy", () => {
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

  test("end-to-end: agent invokes mock-crm via proxy with signed grant", async () => {
    const res = await h.client.invoke<{ ok: boolean; contact: { id: string; name: string } }>({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: { name: "Alice", email: "alice@example.com" },
      environment: "prod",
    });
    expect(res.status).toBe(201);
    expect(res.data.ok).toBe(true);
    expect(res.data.contact.name).toBe("Alice");
  });

  test("missing grant headers → 401", async () => {
    const res = await h.proxy.inject({
      method: "POST",
      url: "/v1/execute",
      headers: { "content-type": "application/json" },
      payload: JSON.stringify({ name: "x", email: "x@e.com" }),
    });
    expect(res.statusCode).toBe(401);
  });
});
