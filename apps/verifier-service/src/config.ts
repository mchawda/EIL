import { z } from "zod";

const Env = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  VERIFIER_PORT: z.coerce.number().int().min(1).max(65535).default(4002),
  VERIFIER_HOST: z.string().default("0.0.0.0"),
  DATABASE_URL: z.string().min(1),
  REDIS_URL: z.string().min(1),
  KMS_MASTER_KEY: z.string().min(1),
  ADMIN_API_KEY: z.string().min(1),
  GRANT_CLOCK_SKEW_SECONDS: z.coerce.number().int().min(0).max(60).default(5),
  EVIDENCE_PRIVATE_KEY_PEM: z.string().min(1).optional(),
  EVIDENCE_PUBLIC_KEY_PEM: z.string().min(1).optional(),
  LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace"]).default("info"),
});

export type Config = z.infer<typeof Env>;

export function loadConfig(): Config {
  const parsed = Env.safeParse(process.env);
  if (!parsed.success) {
    console.error("Invalid verifier-service configuration:");
    for (const issue of parsed.error.issues) {
      console.error(`  - ${issue.path.join(".")}: ${issue.message}`);
    }
    throw new Error("verifier-service: invalid configuration");
  }
  return parsed.data;
}
