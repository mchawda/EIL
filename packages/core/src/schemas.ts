import { z } from "zod";

const HEX_64 = /^[0-9a-f]{64}$/i;
const BASE64URLISH = /^[A-Za-z0-9+/=_-]+$/;

export const ExecutionGrantSchema = z
  .object({
    grantId: z.string().min(1).max(128),
    tenantId: z.string().min(1).max(128),
    agentId: z.string().min(1).max(128),
    workflowId: z.string().min(1).max(128).optional(),
    tool: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[a-z0-9][a-z0-9._-]*$/, "tool must be lowercase id"),
    action: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[a-z0-9][a-z0-9._-]*$/, "action must be lowercase id"),
    resource: z.string().min(1).max(256).optional(),
    method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]),
    path: z.string().min(1).max(2048).startsWith("/"),
    bodyHash: z.string().regex(/^sha256:[0-9a-f]{64}$/, "bodyHash must be sha256:<hex>"),
    issuedAt: z.number().int().positive(),
    expiresAt: z.number().int().positive(),
    nonce: z.string().regex(HEX_64, "nonce must be 32-byte hex"),
    scope: z.string().min(1).max(256),
    keyId: z.string().min(1).max(128),
  })
  .strict();

export const SignedGrantSchema = z
  .object({
    grant: ExecutionGrantSchema,
    signature: z.string().min(1).max(512).regex(BASE64URLISH),
  })
  .strict();

export const IssueGrantInputSchema = z
  .object({
    tenantId: z.string().min(1).max(128),
    agentId: z.string().min(1).max(128),
    workflowId: z.string().min(1).max(128).optional(),
    tool: z.string().min(1).max(64),
    action: z.string().min(1).max(64),
    resource: z.string().min(1).max(256).optional(),
    method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]),
    path: z.string().min(1).max(2048).startsWith("/"),
    requestBody: z.unknown().optional(),
    ttlSeconds: z.number().int().positive().max(3600).optional(),
    environment: z.string().min(1).max(64).optional(),
  })
  .strict();

export const VerifyGrantInputSchema = z
  .object({
    grant: ExecutionGrantSchema,
    signature: z.string().min(1).max(512).regex(BASE64URLISH),
    requestBody: z.unknown().optional(),
    expectedTenantId: z.string().min(1).max(128).optional(),
    expectedAgentId: z.string().min(1).max(128).optional(),
    clockSkewSeconds: z.number().int().min(0).max(60).optional(),
  })
  .strict();

const RISK_LEVEL = z.enum(["low", "medium", "high", "critical"]);
const CLASSIFICATION = z.enum(["public", "internal", "confidential", "restricted", "regulated"]);

export const ScopeConstraintsSchema = z
  .object({
    rateLimitPerMinute: z.number().int().positive().max(1_000_000).optional(),
    maxPayloadBytes: z.number().int().positive().max(64 * 1024 * 1024).optional(),
    redactFields: z.array(z.string().min(1).max(256)).optional(),
    resourceFilters: z.record(z.string(), z.array(z.string()).min(1)).optional(),
    metadata: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

export const PolicyRuleSchema = z
  .object({
    id: z.string().min(1).max(128).optional(),
    scope: z.string().min(1).max(256),
    effect: z.enum(["allow", "allow_with_constraints", "require_approval", "deny"]),
    when: z
      .object({
        environments: z.array(z.string().min(1).max(64)).optional(),
        methods: z
          .array(z.enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]))
          .optional(),
        minRiskLevel: RISK_LEVEL.optional(),
        maxRiskLevel: RISK_LEVEL.optional(),
        resourceAttributes: z.record(z.string(), z.array(z.string()).min(1)).optional(),
        dataClassificationIn: z.array(CLASSIFICATION).optional(),
      })
      .optional(),
    constraints: ScopeConstraintsSchema.optional(),
    severity: RISK_LEVEL.optional(),
    approval: z
      .object({
        approverRoles: z.array(z.string().min(1).max(64)).optional(),
        timeoutMinutes: z.number().int().positive().max(7 * 24 * 60).optional(),
      })
      .optional(),
  })
  .strict();

export const AgentPolicyDocumentSchema = z
  .object({
    tenantId: z.string().min(1).max(128),
    agentId: z.string().min(1).max(128),
    allowedScopes: z.array(z.string().min(1).max(256)).min(0),
    deniedScopes: z.array(z.string().min(1).max(256)).optional(),
    conditions: z
      .object({
        environments: z.array(z.string().min(1).max(64)).optional(),
        maxTtlSeconds: z.number().int().positive().max(3600).optional(),
        allowedTools: z.array(z.string().min(1).max(64)).optional(),
        allowedMethods: z
          .array(z.enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]))
          .optional(),
      })
      .optional(),
    rules: z.array(PolicyRuleSchema).optional(),
    metadata: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

export type ExecutionGrantValidated = z.infer<typeof ExecutionGrantSchema>;
export type SignedGrantValidated = z.infer<typeof SignedGrantSchema>;
export type IssueGrantInputValidated = z.infer<typeof IssueGrantInputSchema>;
export type VerifyGrantInputValidated = z.infer<typeof VerifyGrantInputSchema>;
export type AgentPolicyDocumentValidated = z.infer<typeof AgentPolicyDocumentSchema>;
