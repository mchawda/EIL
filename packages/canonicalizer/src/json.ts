/**
 * Deterministic JSON canonicalisation.
 *
 * Rules:
 *  - object keys sorted lexicographically by UTF-16 code unit (JS default)
 *  - no insignificant whitespace
 *  - undefined values dropped at top level and inside objects
 *  - undefined values inside arrays are encoded as null (JSON has no undefined)
 *  - non-finite numbers (NaN, +/-Infinity) are rejected — callers must
 *    sanitise upstream
 *  - empty / nullish input → empty object `{}` so that the hash for "no body"
 *    is a stable, well-defined value
 *
 * NOTE: This is intentionally simple. It is not RFC-8785 JCS, but it is
 * deterministic and sufficient for body-hash purposes within EIL. The same
 * algorithm runs on issuer and verifier.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === undefined || value === null) {
    return "{}";
  }
  return stringify(value);
}

function stringify(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "string") return JSON.stringify(value);
  if (t === "number") {
    if (!Number.isFinite(value as number)) {
      throw new TypeError("canonicalizeJson: non-finite number not allowed");
    }
    return JSON.stringify(value);
  }
  if (t === "boolean") return value ? "true" : "false";
  if (t === "bigint") {
    throw new TypeError("canonicalizeJson: bigint not supported");
  }
  if (t === "undefined") return "null";

  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (const item of value) {
      parts.push(item === undefined ? "null" : stringify(item));
    }
    return `[${parts.join(",")}]`;
  }

  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    const parts: string[] = [];
    for (const key of keys) {
      parts.push(`${JSON.stringify(key)}:${stringify(obj[key])}`);
    }
    return `{${parts.join(",")}}`;
  }

  throw new TypeError(`canonicalizeJson: unsupported type ${t}`);
}

/**
 * Produces the canonical request payload that gets fed into SHA-256 to
 * produce `bodyHash`. The format intentionally mixes method + path so that
 * a body alone (without method/path context) cannot be replayed against
 * a different endpoint.
 *
 *     <METHOD>\n<PATH>\n<CANONICAL_JSON_BODY>
 */
export function canonicalRequest(method: string, path: string, body: unknown): string {
  const m = method.toUpperCase();
  return `${m}\n${path}\n${canonicalizeJson(body)}`;
}
