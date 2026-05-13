-- CreateEnum
CREATE TYPE "KeyStatus" AS ENUM ('ACTIVE', 'REVOKED', 'EXPIRED');

-- CreateEnum
CREATE TYPE "VerificationStatus" AS ENUM ('SUCCESS', 'DENIED', 'REJECTED', 'ERROR');

-- CreateEnum
CREATE TYPE "AuditEventType" AS ENUM ('GRANT_ISSUED', 'GRANT_DENIED', 'GRANT_VERIFIED', 'GRANT_REJECTED', 'REQUEST_EXECUTED', 'REQUEST_FAILED', 'KEY_REVOKED', 'KEY_ROTATED', 'POLICY_UPDATED');

-- CreateTable
CREATE TABLE "signing_keys" (
    "id" UUID NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "key_id" TEXT NOT NULL,
    "secret_ciphertext" TEXT NOT NULL,
    "algorithm" TEXT NOT NULL DEFAULT 'HMAC-SHA256',
    "status" "KeyStatus" NOT NULL DEFAULT 'ACTIVE',
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "rotated_at" TIMESTAMP(3),
    "expires_at" TIMESTAMP(3),
    "revoked_at" TIMESTAMP(3),

    CONSTRAINT "signing_keys_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "agent_policies" (
    "id" UUID NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "agent_id" TEXT NOT NULL,
    "policy_json" JSONB NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 1,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "agent_policies_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "execution_audit_events" (
    "id" UUID NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "grant_id" TEXT NOT NULL,
    "agent_id" TEXT NOT NULL,
    "workflow_id" TEXT,
    "tool" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "resource" TEXT,
    "scope" TEXT,
    "key_id" TEXT,
    "request_hash" TEXT NOT NULL,
    "event_type" "AuditEventType" NOT NULL,
    "verification_status" "VerificationStatus" NOT NULL,
    "verification_reason" TEXT,
    "executed" BOOLEAN NOT NULL DEFAULT false,
    "upstream_status_code" INTEGER,
    "metadata" JSONB,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "execution_audit_events_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "signing_keys_tenant_id_status_idx" ON "signing_keys"("tenant_id", "status");

-- CreateIndex
CREATE UNIQUE INDEX "signing_keys_tenant_id_key_id_key" ON "signing_keys"("tenant_id", "key_id");

-- CreateIndex
CREATE INDEX "agent_policies_tenant_id_idx" ON "agent_policies"("tenant_id");

-- CreateIndex
CREATE UNIQUE INDEX "agent_policies_tenant_id_agent_id_key" ON "agent_policies"("tenant_id", "agent_id");

-- CreateIndex
CREATE INDEX "execution_audit_events_tenant_id_created_at_idx" ON "execution_audit_events"("tenant_id", "created_at");

-- CreateIndex
CREATE INDEX "execution_audit_events_tenant_id_agent_id_created_at_idx" ON "execution_audit_events"("tenant_id", "agent_id", "created_at");

-- CreateIndex
CREATE INDEX "execution_audit_events_tenant_id_grant_id_idx" ON "execution_audit_events"("tenant_id", "grant_id");

-- CreateIndex
CREATE INDEX "execution_audit_events_tenant_id_event_type_created_at_idx" ON "execution_audit_events"("tenant_id", "event_type", "created_at");
