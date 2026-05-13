import type { PrismaClient } from "@eil/db";
import { decryptSecret, encryptSecret, generateSecret } from "@eil/crypto";
import { EILError, FailureReason } from "@eil/core";

export interface KeyManagerDeps {
  prisma: PrismaClient;
  masterKey: Buffer;
}

/**
 * Manages per-tenant HMAC signing keys. Secrets are AES-256-GCM encrypted
 * at rest with the KMS master key. They are NEVER persisted in plaintext.
 */
export class KeyManager {
  constructor(private readonly deps: KeyManagerDeps) {}

  /**
   * Get the active signing key for a tenant, creating one on first use.
   * Returns the decrypted secret (Buffer) plus the keyId.
   */
  async getActiveKey(tenantId: string): Promise<{ keyId: string; secret: Buffer }> {
    const existing = await this.deps.prisma.signingKey.findFirst({
      where: { tenantId, status: "ACTIVE" },
      orderBy: { createdAt: "desc" },
    });
    if (existing) {
      return {
        keyId: existing.keyId,
        secret: decryptSecret(existing.secretCiphertext, this.deps.masterKey),
      };
    }
    // Auto-provision a key on first issuance. Keeps DX simple; admins can
    // still pre-provision via createKey() for explicit rotation policies.
    return await this.createKey(tenantId);
  }

  /**
   * Look up a specific key by id. Used by the verifier to recompute the
   * signature with the original signing material.
   */
  async getKey(tenantId: string, keyId: string): Promise<{ secret: Buffer; status: string } | null> {
    const row = await this.deps.prisma.signingKey.findUnique({
      where: { tenantId_keyId: { tenantId, keyId } },
    });
    if (!row) return null;
    return {
      secret: decryptSecret(row.secretCiphertext, this.deps.masterKey),
      status: row.status,
    };
  }

  async createKey(tenantId: string, keyIdHint?: string): Promise<{ keyId: string; secret: Buffer }> {
    const secret = generateSecret();
    const ct = encryptSecret(secret, this.deps.masterKey);
    const keyId = keyIdHint ?? this.generateKeyId();
    await this.deps.prisma.signingKey.create({
      data: {
        tenantId,
        keyId,
        secretCiphertext: ct,
        algorithm: "HMAC-SHA256",
        status: "ACTIVE",
      },
    });
    return { keyId, secret };
  }

  async revokeKey(tenantId: string, keyId: string): Promise<void> {
    const updated = await this.deps.prisma.signingKey.updateMany({
      where: { tenantId, keyId, status: { not: "REVOKED" } },
      data: { status: "REVOKED", revokedAt: new Date() },
    });
    if (updated.count === 0) {
      throw new EILError(FailureReason.UNKNOWN_KEY, `key not found for tenant=${tenantId} keyId=${keyId}`);
    }
  }

  private generateKeyId(): string {
    const year = new Date().getUTCFullYear();
    const month = String(new Date().getUTCMonth() + 1).padStart(2, "0");
    const day = String(new Date().getUTCDate()).padStart(2, "0");
    const rand = Math.floor(Math.random() * 0xffff)
      .toString(16)
      .padStart(4, "0");
    return `kid_${year}${month}${day}_${rand}`;
  }
}
