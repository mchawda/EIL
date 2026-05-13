import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { isInfraReady, SAMPLE_POLICY, startHarness, type Harness } from "../harness.js";
import { canonicalizeGrant } from "@eil/canonicalizer";
import { signHmac } from "@eil/crypto";
import type { ExecutionGrant } from "@eil/core";

const itInfra = isInfraReady() ? describe : describe.skip;
let h: Harness;

itInfra("adversarial: expiry and not-yet-valid", () => {
  beforeAll(async () => { h = await startHarness(); });
  beforeEach(async () => { await h.reset(); await h.putPolicy(SAMPLE_POLICY); });
  afterAll(async () => { await h.shutdown(); });

  test("an already-expired grant is rejected", async () => {
    const signed = await h.client.issueGrant({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: { name: "Alice", email: "alice@example.com" },
      ttlSeconds: 1,
      environment: "prod",
    });

    // Wait > ttl + clock_skew
    await new Promise((r) => setTimeout(r, 7_000));

    const result = await h.client.verifyGrant({
      grant: signed.grant,
      signature: signed.signature,
      requestBody: { name: "Alice", email: "alice@example.com" },
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe("expired_or_not_yet_valid");
  }, 15_000);

  test("a grant whose claimed TTL exceeds the 30s hard cap is rejected even with a valid signature", async () => {
    // We synthesize a grant directly using DB-stored keys to test the
    // verifier's enforcement of MAX_GRANT_TTL_SECONDS independently from
    // the issuer's clamp.
    const tenantId = SAMPLE_POLICY.tenantId;

    // Trigger normal issuance once to seed a signing key for the tenant.
    const seed = await h.client.issueGrant({
      tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.read",
      method: "GET",
      path: "/crm/contacts/x",
      environment: "prod",
    });
    const keyId = seed.grant.keyId;
    const row = await h.prisma.signingKey.findUnique({ where: { tenantId_keyId: { tenantId, keyId } } });
    expect(row).not.toBeNull();
    const { decryptSecret } = await import("@eil/crypto");
    const secret = decryptSecret(row!.secretCiphertext, Buffer.from(process.env.KMS_MASTER_KEY!, "hex"));

    const now = Math.floor(Date.now() / 1000);
    const evil: ExecutionGrant = {
      grantId: "grt_evil",
      tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      bodyHash: "sha256:" + "0".repeat(64), // will mismatch on real body; that's fine — TTL check first
      issuedAt: now,
      expiresAt: now + 3600,
      nonce: "0".repeat(64),
      scope: "crm.contact.create",
      keyId,
    };
    const signature = signHmac(secret, canonicalizeGrant(evil));

    const result = await h.client.verifyGrant({
      grant: evil,
      signature,
      requestBody: {},
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe("expired_or_not_yet_valid");
  });
});
