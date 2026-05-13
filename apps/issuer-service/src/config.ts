import { z } from "zod";

const Env = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  ISSUER_PORT: z.coerce.number().int().min(1).max(65535).default(4001),
  ISSUER_HOST: z.string().default("0.0.0.0"),
  DATABASE_URL: z.string().min(1),
  REDIS_URL: z.string().min(1),
  KMS_MASTER_KEY: z.string().min(1),
  ADMIN_API_KEY: z.string().min(1),
  GRANT_MAX_TTL_SECONDS: z.coerce.number().int().positive().default(30),
  GRANT_DEFAULT_TTL_SECONDS: z.coerce.number().int().positive().default(30),
  LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace"]).default("info"),
});

export type Config = z.infer<typeof Env>;

export function loadConfig(): Config {
  const parsed = Env.safeParse(process.env);
  if (!parsed.success) {
    console.error("Invalid environment configuration:");
    for (const issue of parsed.error.issues) {
      console.error(`  - ${issue.path.join(".")}: ${issue.message}`);
    }
    throw new Error("issuer-service: invalid configuration");
  }
  return parsed.data;
}
