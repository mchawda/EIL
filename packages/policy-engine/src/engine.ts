import type {
  AgentPolicyDocument,
  MatchedRuleRef,
  PolicyDecision,
  PolicyDecisionInput,
  PolicyDecisionOutcome,
  PolicyRule,
  ScopeConstraints,
} from "@eil/core";
import { DEFAULTS, FailureReason } from "@eil/core";

const RISK_RANK: Record<NonNullable<PolicyDecisionInput["riskLevel"]>, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

/**
 * Compact scope string used externally and in audit logs.
 *
 *   tool=crm, action=contact.create  →  "crm.contact.create"
 */
export function scopeFor(tool: string, action: string): string {
  return `${tool}.${action}`;
}

/**
 * Trailing-wildcard scope match.
 *   pattern "crm.*"           matches "crm.contact.create"
 *   pattern "crm.contact.*"   matches "crm.contact.create"
 *   pattern "crm.contact.create" matches only itself
 *   pattern "*"               matches everything (use sparingly)
 */
export function scopeMatches(pattern: string, scope: string): boolean {
  if (pattern === scope) return true;
  if (pattern === "*") return true;
  if (pattern.endsWith(".*")) {
    const prefix = pattern.slice(0, -2);
    return scope === prefix || scope.startsWith(`${prefix}.`);
  }
  return false;
}

const OUTCOME_RANK: Record<PolicyDecisionOutcome, number> = {
  allow: 0,
  allow_with_constraints: 1,
  require_approval: 2,
  deny: 3,
};

function defaultSeverity(effect: PolicyRule["effect"]): "low" | "medium" | "high" | "critical" {
  switch (effect) {
    case "deny":
      return "high";
    case "require_approval":
      return "medium";
    default:
      return "low";
  }
}

function ruleApplies(rule: PolicyRule, input: PolicyDecisionInput, scope: string): boolean {
  if (!scopeMatches(rule.scope, scope)) return false;
  const when = rule.when ?? {};
  if (when.environments && when.environments.length > 0) {
    const env = input.environment ?? "production";
    if (!when.environments.includes(env)) return false;
  }
  if (when.methods && when.methods.length > 0 && input.method) {
    if (!when.methods.includes(input.method.toUpperCase() as never)) return false;
  }
  if (when.dataClassificationIn && when.dataClassificationIn.length > 0) {
    if (!input.dataClassification || !when.dataClassificationIn.includes(input.dataClassification)) {
      return false;
    }
  }
  if (when.minRiskLevel) {
    if (!input.riskLevel) return false;
    if (RISK_RANK[input.riskLevel] < RISK_RANK[when.minRiskLevel]) return false;
  }
  if (when.maxRiskLevel) {
    if (!input.riskLevel) return false;
    if (RISK_RANK[input.riskLevel] > RISK_RANK[when.maxRiskLevel]) return false;
  }
  if (when.resourceAttributes) {
    const attrs = input.resourceAttributes ?? {};
    for (const [key, allowed] of Object.entries(when.resourceAttributes)) {
      const actual = attrs[key];
      if (actual === undefined || actual === null) return false;
      if (!allowed.includes(String(actual))) return false;
    }
  }
  return true;
}

function mergeConstraints(into: ScopeConstraints, from: ScopeConstraints | undefined): void {
  if (!from) return;
  if (from.rateLimitPerMinute !== undefined) {
    into.rateLimitPerMinute = Math.min(
      into.rateLimitPerMinute ?? Number.POSITIVE_INFINITY,
      from.rateLimitPerMinute,
    );
  }
  if (from.maxPayloadBytes !== undefined) {
    into.maxPayloadBytes = Math.min(
      into.maxPayloadBytes ?? Number.POSITIVE_INFINITY,
      from.maxPayloadBytes,
    );
  }
  if (from.redactFields) {
    const set = new Set([...(into.redactFields ?? []), ...from.redactFields]);
    into.redactFields = Array.from(set).sort();
  }
  if (from.resourceFilters) {
    into.resourceFilters = { ...(into.resourceFilters ?? {}), ...from.resourceFilters };
  }
  if (from.metadata) {
    into.metadata = { ...(into.metadata ?? {}), ...from.metadata };
  }
}

/**
 * Pure policy evaluation. No I/O — load the policy doc outside and pass it
 * in. This makes the engine trivially testable and DB-agnostic.
 *
 * v2 semantics:
 *   1. Coarse v1 checks: tenant/agent match, environments, allowed tools,
 *      allowed methods, allowed/denied scopes. A v1 failure short-circuits
 *      to deny — these are guard-rails the policy author always wants.
 *   2. v2 rule evaluation: every rule whose `scope` and `when` match is
 *      collected. The strongest decision wins (deny > require_approval >
 *      allow_with_constraints > allow). All matched constraints are
 *      merged (rate limits → min, payload size → min, redact_fields →
 *      union, resource_filters → union).
 *   3. If no v2 rule matches but v1 allow-list matched, return allow.
 *
 * Constraints attached to denied / unapproved rules are *not* propagated
 * to the agent — they only affect allow* outcomes.
 */
export function evaluatePolicy(
  policy: AgentPolicyDocument | null,
  input: PolicyDecisionInput,
): PolicyDecision {
  if (!policy) {
    return baseDeny("no_policy_found", "no_policy_found");
  }

  if (policy.tenantId !== input.tenantId || policy.agentId !== input.agentId) {
    return baseDeny(FailureReason.TENANT_MISMATCH, FailureReason.TENANT_MISMATCH);
  }

  const conditions = policy.conditions ?? {};
  const maxTtl = Math.min(
    conditions.maxTtlSeconds ?? DEFAULTS.MAX_GRANT_TTL_SECONDS,
    DEFAULTS.MAX_GRANT_TTL_SECONDS,
  );

  if (conditions.environments && conditions.environments.length > 0) {
    const env = input.environment ?? "production";
    if (!conditions.environments.includes(env)) {
      return baseDeny("environment_not_allowed", "environment_not_allowed");
    }
  }

  if (conditions.allowedTools && conditions.allowedTools.length > 0) {
    if (!conditions.allowedTools.includes(input.tool)) {
      return baseDeny("tool_not_allowed", "tool_not_allowed");
    }
  }

  if (conditions.allowedMethods && input.method) {
    if (!conditions.allowedMethods.includes(input.method.toUpperCase() as never)) {
      return baseDeny(FailureReason.INVALID_METHOD, FailureReason.INVALID_METHOD);
    }
  }

  const scope = scopeFor(input.tool, input.action);

  if (policy.deniedScopes && policy.deniedScopes.length > 0) {
    for (const pattern of policy.deniedScopes) {
      if (scopeMatches(pattern, scope)) {
        return {
          ...baseDeny(FailureReason.POLICY_DENIED, FailureReason.POLICY_DENIED),
          matchedScope: pattern,
        };
      }
    }
  }

  let coarseMatch: string | undefined;
  for (const pattern of policy.allowedScopes) {
    if (scopeMatches(pattern, scope)) {
      coarseMatch = pattern;
      break;
    }
  }

  // v2 rules
  const matchedRules: MatchedRuleRef[] = [];
  let outcome: PolicyDecisionOutcome = "allow";
  let mergedConstraints: ScopeConstraints = {};
  let topSeverity: "low" | "medium" | "high" | "critical" = "low";
  let approval: PolicyDecision["approval"];
  const reasonCodes: string[] = [];
  let topMatchScope: string | undefined = coarseMatch;

  for (const rule of policy.rules ?? []) {
    if (!ruleApplies(rule, input, scope)) continue;
    const severity = rule.severity ?? defaultSeverity(rule.effect);
    matchedRules.push({
      ruleId: rule.id,
      scope: rule.scope,
      effect: rule.effect,
      severity,
    });
    topMatchScope = rule.scope;

    if (rule.effect === "deny") {
      const decision: PolicyDecision = {
        allow: false,
        outcome: "deny",
        reason: FailureReason.POLICY_DENIED,
        reasonCodes: [FailureReason.POLICY_DENIED, ...reasonCodes, rule.id ?? rule.scope],
        effectiveTtlSeconds: 0,
        matchedScope: rule.scope,
        constraints: {},
        severity,
        matchedRules,
      };
      return decision;
    }

    // After the deny guard, `rule.effect` is one of the non-deny outcomes.
    const effect: Exclude<PolicyRule["effect"], "deny"> = rule.effect;
    if (OUTCOME_RANK[effect] > OUTCOME_RANK[outcome]) {
      outcome = effect;
    }
    if (RISK_RANK[severity] > RISK_RANK[topSeverity]) topSeverity = severity;

    mergeConstraints(mergedConstraints, rule.constraints);
    reasonCodes.push(rule.id ?? rule.scope);

    if (effect === "require_approval") {
      approval = {
        approverRoles: rule.approval?.approverRoles ?? ["operator"],
        timeoutMinutes: rule.approval?.timeoutMinutes ?? 60,
      };
    }
  }

  // If we hit constraints from rules but had no allow* rule explicitly, lift
  // to allow_with_constraints. (The author probably wanted constraints to
  // apply even to the bare allow-list grant.)
  if (outcome === "allow" && hasAnyConstraint(mergedConstraints)) {
    outcome = "allow_with_constraints";
  }

  // If no v2 rules matched and there's no coarse allow-list hit either,
  // deny by default.
  if (matchedRules.length === 0 && !coarseMatch) {
    return baseDeny(FailureReason.SCOPE_MISMATCH, FailureReason.SCOPE_MISMATCH);
  }

  // Enforce payload-size constraint at policy-evaluate time if known —
  // saves a round-trip if the body is already too big.
  if (
    mergedConstraints.maxPayloadBytes !== undefined &&
    input.payloadBytes !== undefined &&
    input.payloadBytes > mergedConstraints.maxPayloadBytes
  ) {
    return {
      allow: false,
      outcome: "deny",
      reason: "payload_too_large",
      reasonCodes: ["payload_too_large"],
      effectiveTtlSeconds: 0,
      matchedScope: topMatchScope,
      constraints: mergedConstraints,
      severity: "high",
      matchedRules,
    };
  }

  const requested = input.requestedTtlSeconds ?? DEFAULTS.GRANT_TTL_SECONDS;
  // `outcome` cannot be "deny" here: every "deny" branch above early-returns.
  const effectiveTtl = Math.max(1, Math.min(requested, maxTtl));

  return {
    allow: outcome === "allow" || outcome === "allow_with_constraints",
    outcome,
    reason: "ok",
    reasonCodes: reasonCodes.length > 0 ? reasonCodes : [outcome],
    effectiveTtlSeconds: effectiveTtl,
    matchedScope: topMatchScope,
    constraints: mergedConstraints,
    severity: topSeverity,
    matchedRules,
    approval,
  };
}

function hasAnyConstraint(c: ScopeConstraints): boolean {
  return (
    c.rateLimitPerMinute !== undefined ||
    c.maxPayloadBytes !== undefined ||
    (c.redactFields !== undefined && c.redactFields.length > 0) ||
    (c.resourceFilters !== undefined && Object.keys(c.resourceFilters).length > 0)
  );
}

function baseDeny(reason: string, reasonCode: string): PolicyDecision {
  return {
    allow: false,
    outcome: "deny",
    reason,
    reasonCodes: [reasonCode],
    effectiveTtlSeconds: 0,
    constraints: {},
    severity: "high",
    matchedRules: [],
  };
}
