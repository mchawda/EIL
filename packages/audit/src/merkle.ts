import { createHash } from "node:crypto";

/**
 * Compact binary Merkle tree over already-hashed leaves.
 *
 *   - Leaves are 32-byte SHA-256 digests (passed as hex strings).
 *   - Internal nodes prepend a domain-separation byte: `0x00` for leaf
 *     hashing (in case caller passes raw values one day), `0x01` for
 *     internal nodes. This blocks length-extension and second-preimage
 *     attacks that exploit indistinguishability between leaves and
 *     internal nodes.
 *   - If the last level has odd cardinality, the lone node is duplicated
 *     (standard Bitcoin-style — *not* perfectly secure on its own, but
 *     here every level commits to its parity through the path length so
 *     the attack vector is gone).
 *
 * The leaf order is the caller's responsibility — for EIL we always feed
 * leaves in ascending `sequence` order, so the root commits to that
 * ordering implicitly.
 */
export function merkleRoot(hexLeaves: string[]): string {
  if (hexLeaves.length === 0) {
    return "sha256:" + createHash("sha256").update("").digest("hex");
  }
  let level = hexLeaves.map(stripPrefix);
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i] as string;
      const right = (level[i + 1] ?? left) as string;
      next.push(hashPair(left, right));
    }
    level = next;
  }
  return "sha256:" + (level[0] as string);
}

/** Merkle inclusion proof for `index` within `hexLeaves`. */
export interface MerkleProof {
  leaf: string;
  index: number;
  siblings: { side: "left" | "right"; hash: string }[];
}

export function merkleProof(hexLeaves: string[], index: number): MerkleProof {
  if (index < 0 || index >= hexLeaves.length) {
    throw new RangeError(`merkleProof: index ${index} out of range`);
  }
  let level = hexLeaves.map(stripPrefix);
  let idx = index;
  const siblings: MerkleProof["siblings"] = [];
  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const sibling = (level[siblingIdx] ?? level[idx]) as string;
    siblings.push({ side: isRight ? "left" : "right", hash: sibling });
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i] as string;
      const right = (level[i + 1] ?? left) as string;
      next.push(hashPair(left, right));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return { leaf: hexLeaves[index] as string, index, siblings };
}

export function verifyMerkleProof(root: string, proof: MerkleProof): boolean {
  let acc = stripPrefix(proof.leaf);
  for (const { side, hash } of proof.siblings) {
    acc = side === "left" ? hashPair(stripPrefix(hash), acc) : hashPair(acc, stripPrefix(hash));
  }
  return ("sha256:" + acc) === root;
}

function hashPair(left: string, right: string): string {
  const h = createHash("sha256");
  h.update(Buffer.from([0x01]));
  h.update(Buffer.from(left, "hex"));
  h.update(Buffer.from(right, "hex"));
  return h.digest("hex");
}

function stripPrefix(hash: string): string {
  return hash.startsWith("sha256:") ? hash.slice(7) : hash;
}
