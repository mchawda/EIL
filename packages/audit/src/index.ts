export { AuditLogger, canonicalisePayload } from "./logger.js";
export { merkleRoot, merkleProof, verifyMerkleProof } from "./merkle.js";
export type { MerkleProof } from "./merkle.js";
export {
  buildEvidencePackage,
  verifyEvidencePackage,
  generateEvidenceKeyPair,
} from "./evidence.js";
export type { BuildEvidenceInput } from "./evidence.js";
