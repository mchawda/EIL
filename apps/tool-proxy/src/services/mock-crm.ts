import type { ExecutionGrant } from "@eil/core";
import type { UpstreamResponse } from "./upstream-adapter.js";
import { z } from "zod";

/**
 * Demo upstream API: a mock CRM service that supports contact.create and
 * contact.read. Real adapters would call out to an external system using
 * proxy-held credentials (not shown to the agent).
 *
 * In-memory store, scoped per tenant so the demo can show isolation.
 */
const store = new Map<string, Map<string, { id: string; name: string; email: string }>>();

function tenantBucket(tenantId: string) {
  let bucket = store.get(tenantId);
  if (!bucket) {
    bucket = new Map();
    store.set(tenantId, bucket);
  }
  return bucket;
}

const CreateBody = z
  .object({
    name: z.string().min(1).max(256),
    email: z.string().email().max(256),
  })
  .strict();

export async function mockCrmHandler(grant: ExecutionGrant, body: unknown): Promise<UpstreamResponse> {
  const bucket = tenantBucket(grant.tenantId);

  if (grant.action === "contact.create") {
    const parsed = CreateBody.safeParse(body);
    if (!parsed.success) {
      return { status: 400, body: { error: "invalid_body", issues: parsed.error.issues } };
    }
    const id = `ctc_${Math.random().toString(36).slice(2, 12)}`;
    const record = { id, ...parsed.data };
    bucket.set(id, record);
    return { status: 201, body: { ok: true, contact: record } };
  }

  if (grant.action === "contact.read") {
    if (!grant.resource) {
      return { status: 400, body: { error: "missing_resource" } };
    }
    const found = bucket.get(grant.resource);
    if (!found) return { status: 404, body: { error: "not_found" } };
    return { status: 200, body: { ok: true, contact: found } };
  }

  return { status: 404, body: { error: "unknown_action", action: grant.action } };
}

/** Test/demo helper. Not exposed by the HTTP API. */
export function _resetMockCrm() {
  store.clear();
}
