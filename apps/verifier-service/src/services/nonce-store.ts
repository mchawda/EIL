import type Redis from "ioredis";

/**
 * Atomic nonce reservation backed by Redis. Uses SET NX EX so the check
 * and reservation happen in a single round trip — no race window where
 * two parallel verifications both see "not yet used".
 */
export class NonceStore {
  constructor(private readonly redis: Redis) {}

  private key(tenantId: string, nonce: string): string {
    return `nonce:${tenantId}:${nonce}`;
  }

  /**
   * Returns true if the nonce was successfully reserved (i.e. it was not
   * previously seen). Returns false if the nonce already existed (replay).
   */
  async reserve(tenantId: string, nonce: string, ttlSeconds: number): Promise<boolean> {
    const ttl = Math.max(1, Math.floor(ttlSeconds));
    const result = await this.redis.set(this.key(tenantId, nonce), "1", "EX", ttl, "NX");
    return result === "OK";
  }

  /** Test helper. Not used in normal flow. */
  async exists(tenantId: string, nonce: string): Promise<boolean> {
    return (await this.redis.exists(this.key(tenantId, nonce))) === 1;
  }
}
