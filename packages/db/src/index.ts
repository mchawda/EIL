/**
 * Workspace-internal re-export of the generated Prisma 7 client.
 *
 * Apps import `PrismaClient` and enum types from `@eil/db` instead of
 * reaching into `prisma/generated/...` with brittle relative paths.
 */
export { PrismaClient } from "../../../prisma/generated/client/client.js";
export type * from "../../../prisma/generated/client/client.js";

import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient as _PrismaClient } from "../../../prisma/generated/client/client.js";

export interface CreatePrismaOptions {
  databaseUrl: string;
  log?: ("error" | "warn" | "info" | "query")[];
}

/**
 * Standard factory used by all three services. Centralises adapter
 * construction so we never end up with subtly different connection
 * settings across processes.
 */
export function createPrisma(opts: CreatePrismaOptions): _PrismaClient {
  const adapter = new PrismaPg({ connectionString: opts.databaseUrl });
  return new _PrismaClient({ adapter, log: opts.log ?? ["error"] });
}
