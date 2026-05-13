-- v2 migration: hash-chained audit log, approval flow, evidence packages.
--
-- IMPORTANT: This migration must run against a *clean* execution_audit_events
-- table because event_hash/sequence are NOT NULL. The earlier v1 schema had
-- no such columns; existing rows would violate the constraint. Truncate
-- before applying, or back-fill rows in a separate maintenance script.

-- CreateEnum
CREATE TYPE "ApprovalStatus" AS ENUM ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CONSUMED');

-- CreateEnum
CREATE TYPE "EvidencePackageStatus" AS ENUM ('ACTIVE', 'REVOKED');

-- AlterEnum (each ADD VALUE must be committed before being used; safe inside one migration file because Prisma commits per statement)
ALTER TYPE "AuditEventType" ADD VALUE 'APPROVAL_REQUESTED';
ALTER TYPE "AuditEventType" ADD VALUE 'APPROVAL_GRANTED';
ALTER TYPE "AuditEventType" ADD VALUE 'APPROVAL_DENIED';
ALTER TYPE "AuditEventType" ADD VALUE 'APPROVAL_EXPIRED';
ALTER TYPE "AuditEventType" ADD VALUE 'GRANT_FROM_APPROVAL';
ALTER TYPE "AuditEventType" ADD VALUE 'EVIDENCE_BUILT';
ALTER TYPE "AuditEventType" ADD VALUE 'EVIDENCE_VERIFIED';

-- AlterTable
ALTER TABLE "execution_audit_events"
    ADD COLUMN "event_hash" TEXT NOT NULL,
    ADD COLUMN "prev_hash" TEXT,
    ADD COLUMN "sequence" BIGINT NOT NULL,
    ADD COLUMN "severity" TEXT;

-- CreateTable
CREATE TABLE "audit_chain_head" (
    "tenant_id" TEXT NOT NULL,
    "last_sequence" BIGINT NOT NULL DEFAULT 0,
    "last_event_hash" TEXT,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "audit_chain_head_pkey" PRIMARY KEY ("tenant_id")
);

-- CreateTable
CREATE TABLE "approval_requests" (
    "id" UUID NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "agent_id" TEXT NOT NULL,
    "workflow_id" TEXT,
    "tool" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "resource" TEXT,
    "method" TEXT NOT NULL,
    "path" TEXT NOT NULL,
    "body_hash" TEXT NOT NULL,
    "request_body" JSONB,
    "scope" TEXT NOT NULL,
    "status" "ApprovalStatus" NOT NULL DEFAULT 'PENDING',
    "reason_codes" TEXT[],
    "constraints" JSONB,
    "rationale" TEXT,
    "requested_by" TEXT,
    "decided_by" TEXT,
    "decided_at" TIMESTAMP(3),
    "expires_at" TIMESTAMP(3) NOT NULL,
    "consumed_grant_id" TEXT,
    "consumed_at" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "approval_requests_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "audit_evidence_packages" (
    "id" UUID NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "period_start" TIMESTAMP(3) NOT NULL,
    "period_end" TIMESTAMP(3) NOT NULL,
    "event_type_filter" TEXT,
    "leaf_count" INTEGER NOT NULL,
    "first_sequence" BIGINT NOT NULL,
    "last_sequence" BIGINT NOT NULL,
    "merkle_root" TEXT NOT NULL,
    "signing_public_key" TEXT,
    "signature" TEXT,
    "status" "EvidencePackageStatus" NOT NULL DEFAULT 'ACTIVE',
    "metadata" JSONB,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "audit_evidence_packages_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "approval_requests_tenant_id_status_created_at_idx" ON "approval_requests"("tenant_id", "status", "created_at");
CREATE INDEX "approval_requests_tenant_id_agent_id_status_idx" ON "approval_requests"("tenant_id", "agent_id", "status");
CREATE INDEX "audit_evidence_packages_tenant_id_created_at_idx" ON "audit_evidence_packages"("tenant_id", "created_at");
CREATE INDEX "audit_evidence_packages_tenant_id_period_start_period_end_idx" ON "audit_evidence_packages"("tenant_id", "period_start", "period_end");

-- CreateIndex
CREATE UNIQUE INDEX "uq_audit_tenant_sequence" ON "execution_audit_events"("tenant_id", "sequence");
CREATE UNIQUE INDEX "uq_audit_tenant_event_hash" ON "execution_audit_events"("tenant_id", "event_hash");
