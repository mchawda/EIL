import type { PrismaClient } from "@eil/db";
import { AgentPolicyDocumentSchema, type AgentPolicyDocument } from "@eil/core";

export class PolicyStore {
  constructor(private readonly prisma: PrismaClient) {}

  async get(tenantId: string, agentId: string): Promise<AgentPolicyDocument | null> {
    const row = await this.prisma.agentPolicy.findUnique({
      where: { tenantId_agentId: { tenantId, agentId } },
    });
    if (!row) return null;
    const parsed = AgentPolicyDocumentSchema.safeParse(row.policyJson);
    if (!parsed.success) {
      // Corrupted policy doc — treat as no policy (fail closed).
      return null;
    }
    return parsed.data;
  }

  async upsert(policy: AgentPolicyDocument): Promise<AgentPolicyDocument> {
    const validated = AgentPolicyDocumentSchema.parse(policy);
    await this.prisma.agentPolicy.upsert({
      where: { tenantId_agentId: { tenantId: validated.tenantId, agentId: validated.agentId } },
      update: { policyJson: validated as unknown as object, version: { increment: 1 } },
      create: {
        tenantId: validated.tenantId,
        agentId: validated.agentId,
        policyJson: validated as unknown as object,
        version: 1,
      },
    });
    return validated;
  }
}
