export {
  EILClient,
  ApprovalRequiredError,
  type EILClientOptions,
  type IssueGrantResult,
} from "./client.js";
export {
  buildEILHeaders,
  parseEILHeaders,
  encodeGrantHeader,
  decodeGrantHeader,
} from "./headers.js";
export { fastifyEILPlugin, type FastifyEILPluginOptions } from "./fastify-plugin.js";
