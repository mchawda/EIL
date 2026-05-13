import { z } from "zod";

const Env = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  TOOL_PROXY_PORT: z.coerce.number().int().min(1).max(65535).default(4003),
  TOOL_PROXY_HOST: z.string().default("0.0.0.0"),
  VERIFIER_URL: z.string().url(),
  DATABASE_URL: z.string().min(1),
  LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace"]).default("info"),
});

export type Config = z.infer<typeof Env>;

export function loadConfig(): Config {
  const parsed = Env.safeParse(process.env);
  if (!parsed.success) {
    console.error("Invalid tool-proxy configuration:");
    for (const issue of parsed.error.issues) {
      console.error(`  - ${issue.path.join(".")}: ${issue.message}`);
    }
    throw new Error("tool-proxy: invalid configuration");
  }
  return parsed.data;
}
