import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { encodePoP, encodeUserOp, keccak, operationDomain, pkHash, popDigest, signingDigest } from "./digest.ts";
import { phase2 } from "./fixtures.ts";

test("Ethereum Keccak and Phase 2 ABI reconcile byte for byte", () => {
  assert.equal(keccak(Buffer.alloc(0)).toString("hex"), phase2.keccakEmpty);
  for (const { operation, domain } of phase2.domains) {
    assert.equal(keccak(Buffer.from(operationDomain(operation))).toString("hex"), domain);
  }
  for (const { material, pkHash: expected } of phase2.pkHashes) {
    assert.equal(keccak(Buffer.from(material, "hex")).toString("hex"), expected);
  }
  assert.equal(encodeUserOp(phase2.userOp.request).toString("hex"), phase2.userOp.encoding);
  assert.equal(signingDigest(phase2.userOp.request).toString("hex"), phase2.userOp.digest);
  for (const { request, encoding, digest } of phase2.pops) {
    assert.equal(encodePoP(request).toString("hex"), encoding);
    assert.equal(popDigest(request).toString("hex"), digest);
  }
  const golden = JSON.parse(readFileSync(new URL(
    "../../../crypto/ml-dsa-rs/tests/fixtures/phase4-golden.json", import.meta.url,
  ), "utf8")) as { publicKey: string; pkHash: string; digest: string };
  assert.equal(pkHash(Buffer.from(golden.publicKey, "hex")).toString("hex"), golden.pkHash);
  assert.equal(phase2.userOp.digest, golden.digest);
});

test("digest constructors reject incompatible fields", () => {
  assert.throws(() => encodeUserOp({ ...phase2.userOp.request, validUntil: 1 }), TypeError);
  assert.throws(() => encodeUserOp({ ...phase2.userOp.request, validAfter: 2 ** 48 }), TypeError);
  assert.throws(() => encodeUserOp({ ...phase2.userOp.request, chainId: "abcd" }), TypeError);
  for (const operation of [0, 5]) {
    assert.throws(() => encodePoP({ ...phase2.pops[0]!.request, operation: operation as never }), TypeError);
  }
});
