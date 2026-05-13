import { describe, test, expect } from "bun:test";
import {
  sha256,
  sha256Prefixed,
  signHmac,
  verifyHmac,
  constantTimeEqual,
  generateNonce,
  generateSecret,
  generateGrantId,
  encryptSecret,
  decryptSecret,
  loadMasterKey,
} from "@eil/crypto";
import { randomBytes } from "node:crypto";

describe("hash", () => {
  test("sha256 of empty string is well-known", () => {
    expect(sha256("")).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });

  test("sha256Prefixed has 'sha256:' prefix and 64 hex chars", () => {
    const h = sha256Prefixed("hello");
    expect(h.startsWith("sha256:")).toBe(true);
    expect(h.slice(7)).toMatch(/^[0-9a-f]{64}$/);
  });

  test("sha256 is deterministic and changes on input change", () => {
    expect(sha256("a")).toBe(sha256("a"));
    expect(sha256("a")).not.toBe(sha256("b"));
  });
});

describe("hmac", () => {
  const secret = Buffer.from("super-secret-key-1234567890abcdef", "utf8");

  test("signHmac produces base64 of 32 bytes", () => {
    const sig = signHmac(secret, "msg");
    expect(sig.length).toBeGreaterThanOrEqual(40); // 32 bytes b64 ≈ 44
  });

  test("verifyHmac returns true for matching, false for wrong", () => {
    const sig = signHmac(secret, "msg");
    expect(verifyHmac(secret, "msg", sig)).toBe(true);
    expect(verifyHmac(secret, "msg2", sig)).toBe(false);
    expect(verifyHmac(Buffer.from("other"), "msg", sig)).toBe(false);
  });

  test("verifyHmac is robust to garbage signature input", () => {
    expect(verifyHmac(secret, "msg", "")).toBe(false);
    expect(verifyHmac(secret, "msg", "not-base64-!!!")).toBe(false);
  });
});

describe("constantTimeEqual", () => {
  test("equal buffers → true", () => {
    expect(constantTimeEqual(Buffer.from("abc"), Buffer.from("abc"))).toBe(true);
  });
  test("different buffers → false", () => {
    expect(constantTimeEqual(Buffer.from("abc"), Buffer.from("abd"))).toBe(false);
  });
  test("different lengths → false (no throw)", () => {
    expect(constantTimeEqual(Buffer.from("a"), Buffer.from("ab"))).toBe(false);
  });
  test("strings compared by utf8 bytes", () => {
    expect(constantTimeEqual("hello", "hello")).toBe(true);
    expect(constantTimeEqual("hello", "world")).toBe(false);
  });
});

describe("nonce / id generation", () => {
  test("generateNonce returns 64 hex chars", () => {
    const n = generateNonce();
    expect(n).toMatch(/^[0-9a-f]{64}$/);
  });
  test("nonces are unique across many calls", () => {
    const set = new Set<string>();
    for (let i = 0; i < 1000; i++) set.add(generateNonce());
    expect(set.size).toBe(1000);
  });
  test("generateSecret returns 32 bytes", () => {
    expect(generateSecret().length).toBe(32);
  });
  test("generateGrantId starts with grt_", () => {
    expect(generateGrantId()).toMatch(/^grt_[0-9a-f]{32}$/);
  });
});

describe("kms (AES-256-GCM)", () => {
  const key = randomBytes(32);

  test("encrypt → decrypt round-trip", () => {
    const secret = Buffer.from("the signing secret");
    const ct = encryptSecret(secret, key);
    const back = decryptSecret(ct, key);
    expect(back.equals(secret)).toBe(true);
  });

  test("ciphertext is different each time (random IV)", () => {
    const secret = Buffer.from("same input");
    const a = encryptSecret(secret, key);
    const b = encryptSecret(secret, key);
    expect(a).not.toBe(b);
  });

  test("wrong master key fails to decrypt", () => {
    const ct = encryptSecret(Buffer.from("x"), key);
    const wrong = randomBytes(32);
    expect(() => decryptSecret(ct, wrong)).toThrow();
  });

  test("tampered ciphertext fails GCM auth", () => {
    const ct = encryptSecret(Buffer.from("hello"), key);
    const buf = Buffer.from(ct, "base64");
    buf[20] = (buf[20] ?? 0) ^ 0xff;
    const tampered = buf.toString("base64");
    expect(() => decryptSecret(tampered, key)).toThrow();
  });

  test("loadMasterKey rejects bad inputs", () => {
    expect(() => loadMasterKey(undefined)).toThrow();
    expect(() => loadMasterKey("")).toThrow();
    expect(() => loadMasterKey("not-hex")).toThrow();
    expect(() => loadMasterKey("aa")).toThrow();
  });

  test("loadMasterKey accepts well-formed hex", () => {
    const hex = "00".repeat(32);
    const buf = loadMasterKey(hex);
    expect(buf.length).toBe(32);
  });
});
