import Redis from "ioredis";

let client: Redis | undefined;

export function getRedis(url: string): Redis {
  if (!client) {
    client = new Redis(url, {
      lazyConnect: false,
      enableAutoPipelining: true,
      maxRetriesPerRequest: 3,
    });
    client.on("error", (err) => {
      console.error("[redis] error:", err.message);
    });
  }
  return client;
}

export async function shutdownRedis(): Promise<void> {
  if (client) {
    await client.quit().catch(() => undefined);
    client = undefined;
  }
}
