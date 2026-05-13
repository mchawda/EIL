import type {
  AgentPolicyDocument,
  ApprovalRequestRow,
  AuditEvent,
  AuditChainVerifyResult,
  IssueGrantInput,
  ScopeConstraints,
  SignedGrant,
  VerifyGrantInput,
  VerifyResult,
} from "@eil/core";
import { buildEILHeaders } from "./headers.js";

/** Result of an issuance request; mirrors the HTTP envelope. */
export type IssueGrantResult =
  | ({ status: "signed"; constraints?: ScopeConstraints; matchedScope?: string; severity?: string } & SignedGrant)
  | {
      status: "pending_approval";
      approval: {
        approvalRequestId: string;
        tenantId: string;
        agentId: string;
        tool: string;
        action: string;
        scope: string;
        bodyHash: string;
        expiresAt: string;
        reasonCodes: string[];
        constraints?: ScopeConstraints;
      };
    };

export class ApprovalRequiredError extends Error {
  readonly approvalRequestId: string;
  readonly expiresAt: string;
  readonly reasonCodes: string[];
  constructor(approvalRequestId: string, expiresAt: string, reasonCodes: string[]) {
    super(`approval required: ${approvalRequestId}`);
    this.approvalRequestId = approvalRequestId;
    this.expiresAt = expiresAt;
    this.reasonCodes = reasonCodes;
  }
}

export interface EILClientOptions {
  issuerUrl: string;
  verifierUrl: string;
  toolProxyUrl?: string;
  adminApiKey?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: unknown;
  admin?: boolean;
}

export class EILClient {
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;
  public readonly issuerUrl: string;
  public readonly verifierUrl: string;
  public readonly toolProxyUrl: string | undefined;
  private readonly adminApiKey: string | undefined;

  constructor(opts: EILClientOptions) {
    this.issuerUrl = stripTrailingSlash(opts.issuerUrl);
    this.verifierUrl = stripTrailingSlash(opts.verifierUrl);
    this.toolProxyUrl = opts.toolProxyUrl ? stripTrailingSlash(opts.toolProxyUrl) : undefined;
    this.adminApiKey = opts.adminApiKey;
    this.fetchFn = opts.fetch ?? globalThis.fetch;
    this.timeoutMs = opts.timeoutMs ?? 5000;
  }

  /**
   * Request a signed execution grant from the issuer.
   *
   * NOTE: Throws `ApprovalRequiredError` when the issuer returns
   * `pending_approval` (HTTP 202). Use `requestGrant()` to handle the
   * union explicitly.
   */
  async issueGrant(input: IssueGrantInput): Promise<SignedGrant> {
    const result = await this.requestGrant(input);
    if (result.status === "pending_approval") {
      throw new ApprovalRequiredError(
        result.approval.approvalRequestId,
        result.approval.expiresAt,
        result.approval.reasonCodes,
      );
    }
    return { grant: result.grant, signature: result.signature };
  }

  /**
   * Lower-level: returns the full issuance envelope. Lets callers
   * distinguish between an immediately-signed grant and a pending
   * approval request without exception flow.
   */
  async requestGrant(input: IssueGrantInput): Promise<IssueGrantResult> {
    const res = await this.req(`${this.issuerUrl}/v1/grants/issue`, {
      method: "POST",
      body: input,
    });
    return res as IssueGrantResult;
  }

  /**
   * Materialise a signed grant from an approved approval request.
   */
  async grantFromApproval(
    tenantId: string,
    approvalId: string,
    requestBody?: unknown,
  ): Promise<SignedGrant> {
    const res = await this.req(`${this.issuerUrl}/v1/grants/from-approval/${encode(approvalId)}`, {
      method: "POST",
      body: { tenantId, requestBody },
    });
    const r = res as { grant: SignedGrant["grant"]; signature: string };
    return { grant: r.grant, signature: r.signature };
  }

  // ─── Approvals admin ───────────────────────────────────────────────
  async listApprovals(
    tenantId: string,
    opts: { status?: ApprovalRequestRow["status"]; limit?: number } = {},
  ): Promise<ApprovalRequestRow[]> {
    const params = new URLSearchParams();
    params.set("tenantId", tenantId);
    if (opts.status) params.set("status", opts.status);
    if (opts.limit) params.set("limit", String(opts.limit));
    const res = await this.req(`${this.issuerUrl}/v1/approvals?${params.toString()}`, { admin: true });
    return (res as { items: ApprovalRequestRow[] }).items;
  }

  async approveRequest(tenantId: string, approvalId: string, rationale: string): Promise<ApprovalRequestRow> {
    return (await this.req(`${this.issuerUrl}/v1/approvals/${encode(approvalId)}/approve`, {
      method: "POST",
      body: { rationale },
      admin: true,
      headers: { "x-eil-tenant": tenantId },
    })) as ApprovalRequestRow;
  }

  async denyRequest(tenantId: string, approvalId: string, rationale: string): Promise<ApprovalRequestRow> {
    return (await this.req(`${this.issuerUrl}/v1/approvals/${encode(approvalId)}/deny`, {
      method: "POST",
      body: { rationale },
      admin: true,
      headers: { "x-eil-tenant": tenantId },
    })) as ApprovalRequestRow;
  }

  // ─── Audit chain + evidence ─────────────────────────────────────────
  async verifyAuditChain(tenantId: string): Promise<AuditChainVerifyResult> {
    const params = new URLSearchParams({ tenantId });
    return (await this.req(`${this.verifierUrl}/v1/audit/chain/verify?${params.toString()}`, {
      admin: true,
    })) as AuditChainVerifyResult;
  }

  async buildEvidence(input: {
    tenantId: string;
    periodStart: Date | string;
    periodEnd: Date | string;
    eventType?: string;
    sign?: boolean;
  }): Promise<{
    id: string;
    merkleRoot: string;
    signature?: string;
    signingPublicKey?: string;
    leafCount: number;
    firstSequence: string;
    lastSequence: string;
  }> {
    const body = {
      tenantId: input.tenantId,
      periodStart: typeof input.periodStart === "string" ? input.periodStart : input.periodStart.toISOString(),
      periodEnd: typeof input.periodEnd === "string" ? input.periodEnd : input.periodEnd.toISOString(),
      eventType: input.eventType,
      sign: input.sign ?? true,
    };
    return (await this.req(`${this.verifierUrl}/v1/audit/evidence`, {
      method: "POST",
      body,
      admin: true,
    })) as never;
  }

  async verifyEvidence(packageId: string): Promise<{ ok: boolean; reason?: string }> {
    return (await this.req(`${this.verifierUrl}/v1/audit/evidence/${encode(packageId)}/verify`, {
      admin: true,
    })) as never;
  }

  /** Verify a signed grant against the verifier service. */
  async verifyGrant(input: VerifyGrantInput): Promise<VerifyResult> {
    const res = await this.req(`${this.verifierUrl}/v1/grants/verify`, {
      method: "POST",
      body: input,
    });
    return res as VerifyResult;
  }

  /**
   * High-level helper: issue a grant for a tool call, then forward the
   * call through the tool-proxy with the signed grant headers attached.
   *
   * Returns the proxied upstream response body.
   */
  async invoke<T = unknown>(
    input: IssueGrantInput & { proxyPath?: string },
  ): Promise<{ status: number; data: T; signed: SignedGrant }> {
    if (!this.toolProxyUrl) {
      throw new Error("EILClient: toolProxyUrl is not configured");
    }
    const signed = await this.issueGrant(input);
    const proxyPath = input.proxyPath ?? "/v1/execute";
    const url = `${this.toolProxyUrl}${proxyPath}`;
    const headers = {
      "content-type": "application/json",
      ...buildEILHeaders(signed),
    };
    const res = await this.fetchWithTimeout(url, {
      method: input.method,
      headers,
      body: input.requestBody === undefined ? undefined : JSON.stringify(input.requestBody),
    });
    const data = (await res.json().catch(() => ({}))) as T;
    return { status: res.status, data, signed };
  }

  // ─── Admin: policies ────────────────────────────────────────────────
  async getPolicy(tenantId: string, agentId: string): Promise<AgentPolicyDocument | null> {
    const res = await this.req(`${this.issuerUrl}/v1/policies/${encode(tenantId)}/${encode(agentId)}`, {
      admin: true,
    });
    return (res as { policy: AgentPolicyDocument | null }).policy;
  }

  async putPolicy(policy: AgentPolicyDocument): Promise<AgentPolicyDocument> {
    const res = await this.req(`${this.issuerUrl}/v1/policies/${encode(policy.tenantId)}/${encode(policy.agentId)}`, {
      method: "PUT",
      body: policy,
      admin: true,
    });
    return (res as { policy: AgentPolicyDocument }).policy;
  }

  // ─── Admin: keys ────────────────────────────────────────────────────
  async createKey(tenantId: string, keyId: string): Promise<{ keyId: string }> {
    const res = await this.req(`${this.issuerUrl}/v1/keys`, {
      method: "POST",
      body: { tenantId, keyId },
      admin: true,
    });
    return res as { keyId: string };
  }

  async revokeKey(tenantId: string, keyId: string): Promise<{ ok: true }> {
    const res = await this.req(`${this.issuerUrl}/v1/keys/revoke`, {
      method: "POST",
      body: { tenantId, keyId },
      admin: true,
    });
    return res as { ok: true };
  }

  // ─── Admin: audit ───────────────────────────────────────────────────
  async searchAudit(query: {
    tenantId: string;
    agentId?: string;
    status?: string;
    limit?: number;
  }): Promise<{ events: AuditEvent[] }> {
    const params = new URLSearchParams();
    params.set("tenantId", query.tenantId);
    if (query.agentId) params.set("agentId", query.agentId);
    if (query.status) params.set("status", query.status);
    if (query.limit) params.set("limit", String(query.limit));
    const res = await this.req(`${this.verifierUrl}/v1/audit/events?${params.toString()}`, {
      admin: true,
    });
    return res as { events: AuditEvent[] };
  }

  // ─── Internals ──────────────────────────────────────────────────────
  private async req(url: string, opts: RequestOptions = {}): Promise<unknown> {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json",
      ...(opts.headers ?? {}),
    };
    if (opts.admin && this.adminApiKey) {
      headers["x-eil-admin-key"] = this.adminApiKey;
    }
    const res = await this.fetchWithTimeout(url, {
      method: opts.method ?? "GET",
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    });
    const text = await res.text();
    let parsed: unknown = undefined;
    try {
      parsed = text.length > 0 ? JSON.parse(text) : undefined;
    } catch {
      parsed = text;
    }
    if (!res.ok) {
      throw new Error(`EIL ${res.status} ${res.statusText} :: ${text.slice(0, 500)}`);
    }
    return parsed;
  }

  private async fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      return await this.fetchFn(url, { ...init, signal: controller.signal });
    } finally {
      clearTimeout(timeout);
    }
  }
}

function stripTrailingSlash(s: string): string {
  return s.endsWith("/") ? s.slice(0, -1) : s;
}
function encode(s: string): string {
  return encodeURIComponent(s);
}
