import { describe, test, expect } from "bun:test";
import { canonicalizeJson, canonicalRequest, canonicalizeGrant } from "@eil/canonicalizer";
import type { ExecutionGrant } from "@eil/core";

describe("canonicalizeJson", () => {
  test("empty / null / undefined → {}", () => {
    expect(canonicalizeJson(undefined)).toBe("{}");
    expect(canonicalizeJson(null)).toBe("{}");
    expect(canonicalizeJson({})).toBe("{}");
  });

  test("keys are sorted", () => {
    expect(canonicalizeJson({ b: 2, a: 1 })).toBe('{"a":1,"b":2}');
    expect(canonicalizeJson({ z: 1, a: 1, m: 1 })).toBe('{"a":1,"m":1,"z":1}');
  });

  test("recursive sorting of nested objects", () => {
    expect(canonicalizeJson({ a: { y: 1, x: 2 } })).toBe('{"a":{"x":2,"y":1}}');
  });

  test("undefined object props are dropped", () => {
    expect(canonicalizeJson({ a: 1, b: undefined, c: 3 })).toBe('{"a":1,"c":3}');
  });

  test("undefined array items become null", () => {
    expect(canonicalizeJson({ a: [1, undefined, 3] })).toBe('{"a":[1,null,3]}');
  });

  test("non-finite numbers throw", () => {
    expect(() => canonicalizeJson({ a: Number.NaN })).toThrow();
    expect(() => canonicalizeJson({ a: Number.POSITIVE_INFINITY })).toThrow();
  });

  test("bigint throws", () => {
    expect(() => canonicalizeJson({ a: 1n })).toThrow();
  });

  test("strings are escaped properly", () => {
    expect(canonicalizeJson({ a: "he\"llo" })).toBe('{"a":"he\\"llo"}');
    expect(canonicalizeJson({ a: "\n" })).toBe('{"a":"\\n"}');
  });

  test("two semantically equal objects produce the same output regardless of key order", () => {
    const a = { foo: "bar", baz: { x: [1, 2], y: true } };
    const b = { baz: { y: true, x: [1, 2] }, foo: "bar" };
    expect(canonicalizeJson(a)).toBe(canonicalizeJson(b));
  });

  test("canonicalRequest binds method + path + body", () => {
    const a = canonicalRequest("post", "/x", { k: 1 });
    const b = canonicalRequest("POST", "/x", { k: 1 });
    expect(a).toBe(b);
    expect(canonicalRequest("POST", "/x", { k: 1 })).not.toBe(canonicalRequest("POST", "/y", { k: 1 }));
    expect(canonicalRequest("POST", "/x", { k: 1 })).not.toBe(canonicalRequest("GET", "/x", { k: 1 }));
  });
});

describe("canonicalizeGrant", () => {
  const baseGrant: ExecutionGrant = {
    grantId: "grt_001",
    tenantId: "t1",
    agentId: "a1",
    workflowId: "wf1",
    tool: "crm",
    action: "contact.create",
    resource: "customer:prospect",
    method: "POST",
    path: "/crm/contacts",
    bodyHash: "sha256:abc",
    issuedAt: 100,
    expiresAt: 130,
    nonce: "n",
    scope: "crm.contact.create",
    keyId: "kid_1",
  };

  test("emits fields in fixed order", () => {
    const s = canonicalizeGrant(baseGrant);
    const lines = s.split("\n");
    expect(lines[0]?.startsWith("grant_id=")).toBe(true);
    expect(lines[1]?.startsWith("tenant_id=")).toBe(true);
    expect(lines[2]?.startsWith("agent_id=")).toBe(true);
    expect(lines.at(-1)?.startsWith("key_id=")).toBe(true);
  });

  test("optional fields render as empty string when absent", () => {
    const { workflowId: _w, resource: _r, ...g } = baseGrant;
    const s = canonicalizeGrant(g as ExecutionGrant);
    expect(s).toContain("workflow_id=\n");
    expect(s).toContain("resource=\n");
  });

  test("method is uppercased in canonical form", () => {
    const s = canonicalizeGrant({ ...baseGrant, method: "post" });
    expect(s).toContain("method=POST");
  });

  test("changing any field changes the signing string", () => {
    const a = canonicalizeGrant(baseGrant);
    expect(a).not.toBe(canonicalizeGrant({ ...baseGrant, action: "contact.delete" }));
    expect(a).not.toBe(canonicalizeGrant({ ...baseGrant, nonce: "other" }));
    expect(a).not.toBe(canonicalizeGrant({ ...baseGrant, expiresAt: 999 }));
  });
});
