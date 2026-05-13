import type { PrismaClient } from "@eil/db";
import type Redis from "ioredis";
import { decryptSecret } from "@eil/crypto";

export interface ResolvedKey {
  secret: Buffer;
  status: string;
}

/**
 * Resolves signing keys for verification. Combines DB lookup with a Redis
 * revocation cache so that recently-revoked keys are rejected within
 * milliseconds even before the DB row is consulted.
 */
export class KeyResolver {
  constructor(
    private readonly prisma: PrismaClient,
    private readonly redis: Redis,
    private readonly masterKey: Buffer,
  ) {}

  async isRevoked(tenantId: string, keyId: string): Promise<boolean> {
    const cached = await this.redis.get(`revoked_key:${tenantId}:${keyId}`);
    return cached !== null;
  }

  async resolve(tenantId: string, keyId: string): Promise<ResolvedKey | null> {
    const row = await this.prisma.signingKey.findUnique({
      where: { tenantId_keyId: { tenantId, keyId } },
    });
    if (!row) return null;
    return {
      secret: decryptSecret(row.secretCiphertext, this.masterKey),
      status: row.status,
    };
  }
}
