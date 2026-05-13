/**
 * Integration tests for the new EIL v2 surface: hash-chained audit log,
 * Merkle evidence packages, and the approval flow.
 */
import { describe, test, expect, beforeAll, afterAll, beforeEach } from "bun:test";
import { isInfraReady, startHarness, SAMPLE_POLICY, type Harness } from "../harness.js";
import { ApprovalRequiredError } from "@eil/sdk";
import type { AgentPolicyDocument } from "@eil/core";

const maybe = isInfraReady() ? describe : describe.skip;

maybe("integration: audit chain + approvals + evidence", () => {
  let h: Harness;
  beforeAll(async () => {
    h = await startHarness();
  });
  beforeEach(async () => {
    await h.reset();
    await h.putPolicy(SAMPLE_POLICY);
  });
  afterAll(async () => {
    if (h) await h.shutdown();
  });

  test("hash-chained audit: chain verify passes after a few grants", async () => {
    for (let i = 0; i < 5; i++) {
      await h.client.issueGrant({
        tenantId: SAMPLE_POLICY.tenantId,
        agentId: SAMPLE_POLICY.agentId,
        tool: "crm",
        action: "contact.create",
        method: "POST",
        path: "/crm/contacts",
        requestBody: { name: `Bob ${i}` },
        environment: "prod",
      });
    }
    const res = await h.client.verifyAuditChain(SAMPLE_POLICY.tenantId);
    expect(res.ok).toBe(true);
    expect(res.count).toBeGreaterThanOrEqual(5);
  });

  test("chain tamper is detected: modifying a row hash → ok=false", async () => {
    await h.client.issueGrant({
      tenantId: SAMPLE_POLICY.tenantId,
      agentId: SAMPLE_POLICY.agentId,
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: { name: "Charlie" },
      environment: "prod",
    });
    // Postgres doesn't support LIMIT in UPDATE; use a subquery.
    await h.prisma.$executeRawUnsafe(
      `UPDATE "execution_audit_events"
       SET "tool" = 'tampered'
       WHERE id IN (
         SELECT id FROM "execution_audit_events"
         WHERE "tenant_id" = $1
         ORDER BY sequence ASC
         LIMIT 1
       )`,
      SAMPLE_POLICY.tenantId,
    );
    const res = await h.client.verifyAuditChain(SAMPLE_POLICY.tenantId);
    expect(res.ok).toBe(false);
    expect(res.reason).toBe("event_hash_mismatch");
  });

  test("merkle evidence package round-trips", async () => {
    const before = new Date();
    for (let i = 0; i < 3; i++) {
      await h.client.issueGrant({
        tenantId: SAMPLE_POLICY.tenantId,
        agentId: SAMPLE_POLICY.agentId,
        tool: "crm",
        action: "contact.create",
        method: "POST",
        path: "/crm/contacts",
        requestBody: { i },
        environment: "prod",
      });
    }
    const after = new Date(Date.now() + 1000);
    const pkg = await h.client.buildEvidence({
      tenantId: SAMPLE_POLICY.tenantId,
      periodStart: before,
      periodEnd: after,
      sign: true,
    });
    expect(pkg.leafCount).toBeGreaterThanOrEqual(3);
    expect(pkg.merkleRoot.startsWith("sha256:")).toBe(true);
    expect(typeof pkg.signature).toBe("string");

    const v = await h.client.verifyEvidence(pkg.id);
    expect(v.ok).toBe(true);
  });

  test("approval flow: require_approval → admin approve → grantFromApproval succeeds", async () => {
    const tenantId = SAMPLE_POLICY.tenantId;
    const agentId = SAMPLE_POLICY.agentId;
    const policyWithApproval: AgentPolicyDocument = {
      ...SAMPLE_POLICY,
      rules: [
        {
          id: "approval-on-create",
          scope: "crm.contact.create",
          effect: "require_approval",
          approval: { approverRoles: ["operator"], timeoutMinutes: 5 },
        },
      ],
    };
    await h.putPolicy(policyWithApproval);

    let caught: ApprovalRequiredError | undefined;
    try {
      await h.client.issueGrant({
        tenantId,
        agentId,
        tool: "crm",
        action: "contact.create",
        method: "POST",
        path: "/crm/contacts",
        requestBody: { name: "Approval Required Bob" },
        environment: "prod",
      });
    } catch (err) {
      if (err instanceof ApprovalRequiredError) caught = err;
    }
    expect(caught).toBeDefined();

    const decided = await h.client.approveRequest(
      tenantId,
      caught!.approvalRequestId,
      "OK by operator",
    );
    expect(decided.status).toBe("approved");

    const signed = await h.client.grantFromApproval(
      tenantId,
      caught!.approvalRequestId,
      { name: "Approval Required Bob" },
    );
    expect(signed.signature).toBeTruthy();
    expect(signed.grant.scope).toBe("crm.contact.create");
  });

  test("approval flow: deny → grantFromApproval rejected", async () => {
    const tenantId = SAMPLE_POLICY.tenantId;
    const policyWithApproval: AgentPolicyDocument = {
      ...SAMPLE_POLICY,
      rules: [
        { id: "needs-approval", scope: "crm.contact.create", effect: "require_approval" },
      ],
    };
    await h.putPolicy(policyWithApproval);

    let approvalId: string | undefined;
    try {
      await h.client.issueGrant({
        tenantId,
        agentId: SAMPLE_POLICY.agentId,
        tool: "crm",
        action: "contact.create",
        method: "POST",
        path: "/crm/contacts",
        requestBody: { name: "Will be denied" },
        environment: "prod",
      });
    } catch (err) {
      if (err instanceof ApprovalRequiredError) approvalId = err.approvalRequestId;
    }
    expect(approvalId).toBeDefined();

    const denied = await h.client.denyRequest(tenantId, approvalId!, "nope");
    expect(denied.status).toBe("denied");

    let threw = false;
    try {
      await h.client.grantFromApproval(tenantId, approvalId!);
    } catch (err) {
      threw = true;
      expect(String((err as Error).message)).toContain("403");
    }
    expect(threw).toBe(true);
  });

  test("approval flow: replay attempt — consuming an approval twice fails", async () => {
    const tenantId = SAMPLE_POLICY.tenantId;
    const policyWithApproval: AgentPolicyDocument = {
      ...SAMPLE_POLICY,
      rules: [{ id: "ap", scope: "crm.contact.create", effect: "require_approval" }],
    };
    await h.putPolicy(policyWithApproval);

    let approvalId: string | undefined;
    try {
      await h.client.issueGrant({
        tenantId,
        agentId: SAMPLE_POLICY.agentId,
        tool: "crm",
        action: "contact.create",
        method: "POST",
        path: "/crm/contacts",
        requestBody: { name: "single use" },
        environment: "prod",
      });
    } catch (err) {
      if (err instanceof ApprovalRequiredError) approvalId = err.approvalRequestId;
    }
    expect(approvalId).toBeDefined();
    await h.client.approveRequest(tenantId, approvalId!, "ok");

    await h.client.grantFromApproval(tenantId, approvalId!, { name: "single use" });

    let secondAttemptFailed = false;
    try {
      await h.client.grantFromApproval(tenantId, approvalId!, { name: "single use" });
    } catch (err) {
      secondAttemptFailed = true;
      expect(String((err as Error).message)).toContain("409");
    }
    expect(secondAttemptFailed).toBe(true);
  });

  test("approval flow: body-hash tamper at consume time is rejected", async () => {
    const tenantId = SAMPLE_POLICY.tenantId;
    const policyWithApproval: AgentPolicyDocument = {
      ...SAMPLE_POLICY,
      rules: [{ id: "ap", scope: "crm.contact.create", effect: "require_approval" }],
    };
    await h.putPolicy(policyWithApproval);

    let approvalId: string | undefined;
    try {
      await h.client.issueGrant({
        tenantId,
        agentId: SAMPLE_POLICY.agentId,
        tool: "crm",
        action: "contact.create",
        method: "POST",
        path: "/crm/contacts",
        requestBody: { name: "original" },
        environment: "prod",
      });
    } catch (err) {
      if (err instanceof ApprovalRequiredError) approvalId = err.approvalRequestId;
    }
    expect(approvalId).toBeDefined();
    await h.client.approveRequest(tenantId, approvalId!, "ok");

    let tamperRejected = false;
    try {
      await h.client.grantFromApproval(tenantId, approvalId!, { name: "tampered" });
    } catch (err) {
      tamperRejected = true;
      expect(String((err as Error).message)).toContain("409");
    }
    expect(tamperRejected).toBe(true);
  });
});
