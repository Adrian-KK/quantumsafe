import assert from "node:assert/strict";
import { test } from "node:test";
import { PQCSignerClient } from "../signer/index.ts";
import { startDaemon } from "../signer/test-daemon.ts";
import { ML_DSA_44, Mode, Operation } from "../types/index.ts";
import { bigEndian, bytes, hex, word } from "../userop/abi.ts";
import { popDigest, signingDigest } from "../userop/index.ts";
import { account, gas, keyId, point, snapshot, zeroAddress } from "./fixtures.test-helper.ts";
import { MigrationOrchestrator } from "./index.ts";

function readTail(data: Buffer, index: number) {
  const offset = Number(bigEndian(data.subarray(index * 32, (index + 1) * 32)));
  const length = Number(bigEndian(data.subarray(offset, offset + 32)));
  return data.subarray(offset + 32, offset + 32 + length);
}

test("real local Rust signer produces a verified replacement PoP and PQ authorization", { timeout: 45_000 }, async () => {
  const daemon = await startDaemon();
  try {
    const client = new PQCSignerClient(daemon.host, daemon.tokenFile);
    await client.health();
    const active = await client.createKey();
    const replacement = await client.createKey();
    const state = snapshot(Mode.PostQuantum, zeroAddress, hex(active.pkHash), 7n);
    const order: string[] = [];
    const orchestrator = new MigrationOrchestrator({
      async readSnapshot() { order.push("snapshot"); return state; },
    }, {
      getKey: client.getKey.bind(client),
      async signPoP(handle, request) { order.push("PoP"); return client.signPoP(handle, request); },
      async signUserOp(handle, request) { order.push("authorization"); return client.signUserOp(handle, request); },
    }, account, point);
    const signed = await orchestrator.rotateKey({ algorithm: ML_DSA_44, keyHandle: replacement.keyHandle },
      { gas, mldsaKeyHandle: active.keyHandle });
    assert.deepEqual(order, ["snapshot", "snapshot", "PoP", "snapshot", "authorization"]);
    assert.deepEqual(signed.snapshot, state);
    const proof = readTail(readTail(bytes(signed.userOperation.callData).subarray(4), 4), 6);
    const auth = readTail(bytes(signed.userOperation.signature).subarray(32), 7);
    const common = {
      operation: Operation.Rotate, chainId: word(state.chainId).toString("hex"), account: account.slice(2),
      policyEpoch: word(state.registry.policyEpoch).subarray(24).toString("hex"),
    };
    assert.equal(await client.verify(replacement.publicKey, popDigest({
      ...common, pkHash: Buffer.from(replacement.pkHash).toString("hex"), targetKeyId: keyId.slice(2),
      targetKeyVersion: word(state.registry.keyVersion).subarray(24).toString("hex"),
    }), proof), true);
    assert.equal(await client.verify(active.publicKey, signingDigest({
      ...common, entryPoint: point.slice(2), userOpHash: signed.userOpHash.slice(2), version: 1,
      mode: Mode.PostQuantum, keyId: keyId.slice(2), validAfter: 0, validUntil: 0,
    }), auth), true);
  } finally {
    await daemon.stop();
  }
});
