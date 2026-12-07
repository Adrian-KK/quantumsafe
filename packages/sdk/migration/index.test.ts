import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { pkHash, popDigest, signingDigest } from "../signer/digest.ts";
import { ML_DSA_44, Mode, SIGNATURE_BYTES } from "../types/index.ts";
import type { KeyInfo } from "../types/index.ts";
import { bytes, hex, selector, word } from "../userop/abi.ts";
import { getUserOpHash } from "../userop/index.ts";
import { createLocalEcdsaSigner } from "../wallet/ecdsa.ts";
import { account, factory, gas, point, snapshot, zeroAddress } from "./fixtures.test-helper.ts";
import { MigrationOrchestrator } from "./index.ts";
import type { MigrationSigner } from "./index.ts";

function harness(t: TestContext) {
  const secret = secp256k1.utils.randomSecretKey();
  const owner = createLocalEcdsaSigner(secret);
  secret.fill(0);
  t.after(owner.destroy);

  const events: string[] = [];
  const signer = { address: owner.address, signDigest(digest: Uint8Array) {
    events.push("ECDSA");
    return owner.signDigest(digest);
  } };
  const key = (value: number): KeyInfo => {
    const publicKey = Buffer.alloc(1312, value);
    return { keyHandle: randomBytes(16).toString("hex"), publicKey, pkHash: pkHash(publicKey), algorithm: ML_DSA_44 };
  };
  const active = key(7);
  const replacement = key(8);
  const mock: MigrationSigner = {
    async getKey(handle) {
      events.push("getKey");
      const result = [active, replacement].find((info) => info.keyHandle === handle);
      assert.ok(result);
      return result;
    },
    async signPoP(_, request) {
      events.push("PoP");
      return { digest: popDigest(request), signature: Buffer.alloc(SIGNATURE_BYTES, 2),
        confirmation: { ...request, operation: String(request.operation) } };
    },
    async signUserOp(_, request) {
      events.push("ML-DSA");
      return { digest: signingDigest(request), signature: Buffer.alloc(SIGNATURE_BYTES, 3),
        confirmation: { ...request, operation: String(request.operation) } };
    },
  };
  return { events, signer, active, replacement, mock };
}

test("all migration steps refresh the snapshot before signing and hash the final callData", async (t) => {
  const { events, signer, active, replacement, mock } = harness(t);
  const keyHash = hex(active.pkHash);
  const owner = signer.address;
  let state = snapshot(Mode.Legacy, owner, keyHash, 0n, false);
  let block = state.blockNumber;
  const reader = { async readSnapshot(a: string, entryPoint: string) {
    assert.equal(a, account);
    assert.equal(entryPoint, point);
    events.push("read");
    block++;
    return { ...state, blockNumber: block, blockHash: hex(word(block)) };
  } };
  const workflow = new MigrationOrchestrator(reader, mock, account, point);
  const legacy = { gas, ecdsa: signer };
  const hybrid = { ...legacy, mldsaKeyHandle: active.keyHandle };
  const pq = { gas, mldsaKeyHandle: active.keyHandle };
  const nextKey = { algorithm: ML_DSA_44, keyHandle: replacement.keyHandle } as const;
  const cases = [
    [Mode.Legacy, false, 0, () => workflow.prepareAT("A", active.keyHandle, legacy), ["ECDSA"]],
    [Mode.Legacy, false, 0, () => workflow.prepareAT("T", active.keyHandle, legacy), ["ECDSA"]],
    [Mode.Legacy, false, 1, () => workflow.registerCandidate(active.keyHandle, legacy), ["PoP", "ECDSA"]],
    [Mode.Legacy, true, 2, () => workflow.migrateLegacyToHybrid(active.keyHandle, legacy), ["PoP", "ECDSA"]],
    [Mode.Hybrid, true, 4, () => workflow.configureGuardian(2, nextKey, hybrid), ["PoP", "ECDSA", "ML-DSA"]],
    [Mode.Hybrid, true, 2, () => workflow.migrateHybridToPQ(hybrid), ["ECDSA", "ML-DSA"]],
    [Mode.PostQuantum, true, 3, () => workflow.rotateKey(nextKey, pq), ["PoP", "ML-DSA"]],
  ] as const;
  for (const [index, [mode, ready, operation, run, signers]] of cases.entries()) {
    state = snapshot(mode, mode === Mode.PostQuantum ? zeroAddress : owner, keyHash, BigInt(index), ready);
    events.length = 0;
    const signed = await run();
    assert.equal(events[0], "read");
    assert.deepEqual(events.filter((event) => !["getKey", "read"].includes(event)), signers);
    assert.equal(events[events.indexOf(signers[0]!) - 1], "read");
    if (events.includes("PoP")) assert.equal(events[events.indexOf("PoP") + 1], "read");
    assert.equal(signed.snapshot.blockNumber, block);
    assert.equal(signed.userOperation.nonce, BigInt(index));
    const callData = bytes(signed.userOperation.callData);
    assert.equal(callData[35], operation);
    if (index < 2) {
      assert.equal(hex(callData.subarray(4 + 192 + 12, 4 + 192 + 32)), factory);
      assert.ok(callData.includes(selector(index === 0 ? "registerA(uint8,bytes)" : "registerT(uint8,bytes)")));
    }
    assert.equal(signed.userOpHash, getUserOpHash(signed.userOperation, point, state.chainId));
  }
});

test("changed chain state prevents signing a PoP or authorization from a stale snapshot", async (t) => {
  const { events, signer, active, mock } = harness(t);
  for (const changedAt of [2, 3]) {
    let reads = 0;
    events.length = 0;
    const workflow = new MigrationOrchestrator({
      async readSnapshot() {
        events.push("read");
        return snapshot(Mode.Legacy, signer.address, hex(active.pkHash), ++reads < changedAt ? 0n : 1n, false);
      },
    }, mock, account, point);
    await assert.rejects(workflow.registerCandidate(active.keyHandle, { gas, ecdsa: signer }), /state changed/u);
    assert.equal(events.includes("PoP"), changedAt === 3);
    assert.ok(!events.includes("ECDSA"));
  }
});

test("a mismatched active ML-DSA handle fails before authorization", async (t) => {
  const { events, signer, active, replacement, mock } = harness(t);
  const workflow = new MigrationOrchestrator({
    async readSnapshot() { return snapshot(Mode.Hybrid, signer.address, hex(active.pkHash), 0n); },
  }, mock, account, point);
  await assert.rejects(workflow.migrateHybridToPQ({ gas, ecdsa: signer, mldsaKeyHandle: replacement.keyHandle }),
    /handle does not match/u);
  assert.deepEqual(events, ["getKey"]);
});

test("migration rejects a ready key with an unsupported parameter set before signing", async (t) => {
  const { events, signer, active, mock } = harness(t);
  const state = snapshot(Mode.Hybrid, signer.address, hex(active.pkHash), 0n);
  const workflow = new MigrationOrchestrator({
    async readSnapshot() { return { ...state, registry: { ...state.registry, paramSet: 1 } }; },
  }, mock, account, point);
  await assert.rejects(workflow.migrateHybridToPQ({ gas, ecdsa: signer, mldsaKeyHandle: active.keyHandle }),
    /no ready ML-DSA key/u);
  assert.deepEqual(events, []);
});
