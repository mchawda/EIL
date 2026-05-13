import { createPrisma, type PrismaClient } from "@eil/db";

let prisma: PrismaClient | undefined;

export function getPrisma(): PrismaClient {
  if (!prisma) {
    const url = process.env.DATABASE_URL;
    if (!url) throw new Error("DATABASE_URL is not set");
    prisma = createPrisma({
      databaseUrl: url,
      log: process.env.NODE_ENV === "production" ? ["error"] : ["error", "warn"],
    });
  }
  return prisma;
}

export async function shutdownPrisma(): Promise<void> {
  if (prisma) {
    await prisma.$disconnect();
    prisma = undefined;
  }
}

export type { PrismaClient };
