import type { ApprovalRequestRow, ScopeConstraints } from "@eil/core";
import type { PrismaClient } from "@eil/db";

export interface CreateApprovalInput {
  tenantId: string;
  agentId: string;
  workflowId?: string;
  tool: string;
  action: string;
  resource?: string;
  method: string;
  path: string;
  bodyHash: string;
  requestBody?: unknown;
  scope: string;
  reasonCodes: string[];
  constraints?: ScopeConstraints;
  requestedBy?: string;
  approverRoles: string[];
  timeoutMinutes: number;
}

/**
 * Persistence layer for approval requests. The issuer creates one of
 * these whenever the policy engine returns `require_approval`; an admin
 * approves or denies it via the admin API; then the agent calls
 * `/v1/grants/from-approval/:id` to mint a signed grant.
 */
export class ApprovalStore {
  constructor(private readonly prisma: PrismaClient) {}

  async create(input: CreateApprovalInput): Promise<ApprovalRequestRow> {
    const expiresAt = new Date(Date.now() + input.timeoutMinutes * 60 * 1000);
    const row = await this.prisma.approvalRequest.create({
      data: {
        tenantId: input.tenantId,
        agentId: input.agentId,
        workflowId: input.workflowId ?? null,
        tool: input.tool,
        action: input.action,
        resource: input.resource ?? null,
        method: input.method.toUpperCase(),
        path: input.path,
        bodyHash: input.bodyHash,
        ...(input.requestBody !== undefined ? { requestBody: input.requestBody as object } : {}),
        scope: input.scope,
        status: "PENDING",
        reasonCodes: input.reasonCodes,
        ...(input.constraints ? { constraints: input.constraints as object } : {}),
        requestedBy: input.requestedBy ?? null,
        expiresAt,
      },
    });
    return rowToApproval(row);
  }

  async get(tenantId: string, id: string): Promise<ApprovalRequestRow | null> {
    const row = await this.prisma.approvalRequest.findFirst({
      where: { id, tenantId },
    });
    return row ? rowToApproval(row) : null;
  }

  async list(
    tenantId: string,
    opts: { status?: ApprovalRequestRow["status"]; limit?: number } = {},
  ): Promise<ApprovalRequestRow[]> {
    const rows = await this.prisma.approvalRequest.findMany({
      where: {
        tenantId,
        ...(opts.status ? { status: opts.status.toUpperCase() as never } : {}),
      },
      orderBy: { createdAt: "desc" },
      take: opts.limit ?? 100,
    });
    return rows.map(rowToApproval);
  }

  async decide(
    tenantId: string,
    id: string,
    decision: "approved" | "denied",
    decidedBy: string,
    rationale: string,
  ): Promise<ApprovalRequestRow> {
    const now = new Date();
    const updated = await this.prisma.approvalRequest.updateMany({
      where: { id, tenantId, status: "PENDING" },
      data: {
        status: decision === "approved" ? "APPROVED" : "DENIED",
        decidedBy,
        decidedAt: now,
        rationale,
      },
    });
    if (updated.count === 0) {
      throw new Error("approval_not_pending");
    }
    const row = await this.prisma.approvalRequest.findUniqueOrThrow({ where: { id } });
    return rowToApproval(row);
  }

  async markConsumed(
    tenantId: string,
    id: string,
    grantId: string,
  ): Promise<ApprovalRequestRow> {
    const updated = await this.prisma.approvalRequest.updateMany({
      where: { id, tenantId, status: "APPROVED" },
      data: { status: "CONSUMED", consumedGrantId: grantId, consumedAt: new Date() },
    });
    if (updated.count === 0) {
      throw new Error("approval_not_approvable");
    }
    const row = await this.prisma.approvalRequest.findUniqueOrThrow({ where: { id } });
    return rowToApproval(row);
  }

  async expirePending(tenantId: string): Promise<number> {
    const res = await this.prisma.approvalRequest.updateMany({
      where: {
        tenantId,
        status: "PENDING",
        expiresAt: { lt: new Date() },
      },
      data: { status: "EXPIRED" },
    });
    return res.count;
  }
}

function rowToApproval(row: {
  id: string;
  tenantId: string;
  agentId: string;
  workflowId: string | null;
  tool: string;
  action: string;
  resource: string | null;
  method: string;
  path: string;
  bodyHash: string;
  requestBody: unknown;
  scope: string;
  status: string;
  reasonCodes: string[];
  constraints: unknown;
  rationale: string | null;
  requestedBy: string | null;
  decidedBy: string | null;
  decidedAt: Date | null;
  expiresAt: Date;
  consumedGrantId: string | null;
  consumedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}): ApprovalRequestRow {
  return {
    id: row.id,
    tenantId: row.tenantId,
    agentId: row.agentId,
    workflowId: row.workflowId ?? undefined,
    tool: row.tool,
    action: row.action,
    resource: row.resource ?? undefined,
    method: row.method,
    path: row.path,
    bodyHash: row.bodyHash,
    requestBody: row.requestBody ?? undefined,
    scope: row.scope,
    status: row.status.toLowerCase() as ApprovalRequestRow["status"],
    reasonCodes: row.reasonCodes,
    constraints: (row.constraints as ScopeConstraints | null) ?? undefined,
    rationale: row.rationale ?? undefined,
    requestedBy: row.requestedBy ?? undefined,
    decidedBy: row.decidedBy ?? undefined,
    decidedAt: row.decidedAt ?? undefined,
    expiresAt: row.expiresAt,
    consumedGrantId: row.consumedGrantId ?? undefined,
    consumedAt: row.consumedAt ?? undefined,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}
