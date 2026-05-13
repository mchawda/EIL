import type { ExecutionGrant } from "@eil/core";

export interface UpstreamResponse {
  status: number;
  body: unknown;
}

/**
 * Routes a verified grant to a concrete upstream. The proxy holds the
 * upstream credentials — the agent never sees them. In v1 we ship one
 * built-in mock (`mock-crm`) so the demo flow is self-contained.
 *
 * Register additional adapters by calling `register("tool-name", handler)`.
 */
export class UpstreamAdapter {
  private readonly handlers = new Map<
    string,
    (grant: ExecutionGrant, body: unknown) => Promise<UpstreamResponse>
  >();

  register(tool: string, handler: (grant: ExecutionGrant, body: unknown) => Promise<UpstreamResponse>): void {
    this.handlers.set(tool, handler);
  }

  hasAdapter(tool: string): boolean {
    return this.handlers.has(tool);
  }

  async dispatch(grant: ExecutionGrant, body: unknown): Promise<UpstreamResponse> {
    const handler = this.handlers.get(grant.tool);
    if (!handler) {
      return {
        status: 502,
        body: { error: "no_adapter", message: `no upstream adapter registered for tool=${grant.tool}` },
      };
    }
    return handler(grant, body);
  }
}
