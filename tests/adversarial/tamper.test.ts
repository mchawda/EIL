import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { isInfraReady, SAMPLE_POLICY, startHarness, type Harness } from "../harness.js";
import type { ExecutionGrant } from "@eil/core";

const itInfra = isInfraReady() ? describe : describe.skip;

let h: Harness;

itInfra("adversarial: tampering", () => {
  beforeAll(async () => { h = await startHarness(); });
  beforeEach(async () => { await h.reset(); await h.putPolicy(SAMPLE_POLICY); });
  afterAll(async () => { await h.shutdown(); });

  const issueValid = async () =>
    h.client.issueGrant({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: { name: "Alice", email: "alice@example.com" },
      environment: "prod",
    });

  test("body mutation → body_hash_mismatch", async () => {
    const signed = await issueValid();
    const result = await h.client.verifyGrant({
      grant: signed.grant,
      signature: signed.signature,
      requestBody: { name: "Mallory", email: "mallory@example.com" },
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe("body_hash_mismatch");
  });

  test("path mutation → invalid_signature", async () => {
    const signed = await issueValid();
    const tampered: ExecutionGrant = { ...signed.grant, path: "/admin/wipe" };
    const result = await h.client.verifyGrant({
      grant: tampered,
      signature: signed.signature,
      requestBody: { name: "Alice", email: "alice@example.com" },
    });
    expect(result.valid).toBe(false);
    // Either body_hash_mismatch (since path is in canonical request) OR
    // invalid_signature. Both are acceptable defences.
    expect(["body_hash_mismatch", "invalid_signature"]).toContain(result.reason);
  });

  test("method mutation → rejected", async () => {
    const signed = await issueValid();
    const tampered: ExecutionGrant = { ...signed.grant, method: "DELETE" };
    const result = await h.client.verifyGrant({
      grant: tampered,
      signature: signed.signature,
      requestBody: { name: "Alice", email: "alice@example.com" },
    });
    expect(result.valid).toBe(false);
  });

  test("nonce mutation → invalid_signature", async () => {
    const signed = await issueValid();
    const tampered: ExecutionGrant = { ...signed.grant, nonce: "f".repeat(64) };
    const result = await h.client.verifyGrant({
      grant: tampered,
      signature: signed.signature,
      requestBody: { name: "Alice", email: "alice@example.com" },
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe("invalid_signature");
  });

  test("timestamp mutation (push expiresAt out) → invalid_signature", async () => {
    const signed = await issueValid();
    const tampered: ExecutionGrant = { ...signed.grant, expiresAt: signed.grant.expiresAt + 10_000 };
    const result = await h.client.verifyGrant({
      grant: tampered,
      signature: signed.signature,
      requestBody: { name: "Alice", email: "alice@example.com" },
    });
    expect(result.valid).toBe(false);
    expect(["invalid_signature", "expired_or_not_yet_valid"]).toContain(result.reason);
  });

  test("scope mutation → invalid_signature", async () => {
    const signed = await issueValid();
    const tampered: ExecutionGrant = { ...signed.grant, scope: "admin.user.delete" };
    const result = await h.client.verifyGrant({
      grant: tampered,
      signature: signed.signature,
      requestBody: { name: "Alice", email: "alice@example.com" },
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe("invalid_signature");
  });

  test("signature mutation → invalid_signature", async () => {
    const signed = await issueValid();
    const flipped = Buffer.from(signed.signature, "base64");
    flipped[0] = (flipped[0] ?? 0) ^ 0xff;
    const result = await h.client.verifyGrant({
      grant: signed.grant,
      signature: flipped.toString("base64"),
      requestBody: { name: "Alice", email: "alice@example.com" },
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe("invalid_signature");
  });
});
