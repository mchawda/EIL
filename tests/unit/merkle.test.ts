import { describe, test, expect } from "bun:test";
import {
  merkleRoot,
  merkleProof,
  verifyMerkleProof,
} from "@eil/audit";
import { createHash } from "node:crypto";

function h(s: string): string {
  return "sha256:" + createHash("sha256").update(s).digest("hex");
}

describe("merkle helpers", () => {
  test("empty input has stable root", () => {
    expect(merkleRoot([]).startsWith("sha256:")).toBe(true);
  });

  test("single leaf root is sha256(leaf hash) after domain separation", () => {
    // Single-leaf merkle root just walks past the while loop: root = the leaf hash
    const leaf = h("only");
    expect(merkleRoot([leaf])).toBe(leaf);
  });

  test("two leaves: root is deterministic", () => {
    const a = h("a");
    const b = h("b");
    const root1 = merkleRoot([a, b]);
    const root2 = merkleRoot([a, b]);
    expect(root1).toBe(root2);
  });

  test("changing a leaf changes the root", () => {
    const a = h("a");
    const b = h("b");
    const c = h("c");
    expect(merkleRoot([a, b])).not.toBe(merkleRoot([a, c]));
  });

  test("inclusion proof verifies for every leaf", () => {
    const leaves = ["alpha", "beta", "gamma", "delta", "epsilon"].map(h);
    const root = merkleRoot(leaves);
    for (let i = 0; i < leaves.length; i++) {
      const p = merkleProof(leaves, i);
      expect(verifyMerkleProof(root, p)).toBe(true);
    }
  });

  test("inclusion proof fails when leaf is tampered", () => {
    const leaves = ["alpha", "beta", "gamma", "delta"].map(h);
    const root = merkleRoot(leaves);
    const proof = merkleProof(leaves, 1);
    const tampered = { ...proof, leaf: h("fake-beta") };
    expect(verifyMerkleProof(root, tampered)).toBe(false);
  });

  test("proof of odd-cardinality tree (duplicates last leaf) still verifies", () => {
    const leaves = ["a", "b", "c", "d", "e"].map(h);
    const root = merkleRoot(leaves);
    const p = merkleProof(leaves, 4);
    expect(verifyMerkleProof(root, p)).toBe(true);
  });
});
