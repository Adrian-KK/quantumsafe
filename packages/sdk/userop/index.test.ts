import assert from "node:assert/strict";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import type { RpcUserOperation } from "../types/index.ts";
import { encodeManagementCall, encodeSignatureEnvelope, fromRpcUserOperation, toRpcUserOperation } from "./index.ts";
import { EMPTY, hex, rpcQuantity, word, ZERO_WORD } from "./abi.ts";

const address = hex(Buffer.alloc(20, 1));
const basic: RpcUserOperation = {
  sender: address, nonce: "0x0", callData: "0x1234", callGasLimit: "0x222",
  verificationGasLimit: "0x333", preVerificationGas: "0x444", maxFeePerGas: "0x555",
  maxPriorityFeePerGas: "0x666", signature: EMPTY,
};

test("rpcQuantity rejects negative values and formats nonnegative values", () => {
  assert.throws(() => rpcQuantity(-1n), RangeError);
  assert.equal(rpcQuantity(0n), "0x0");
  assert.equal(rpcQuantity(16n), "0x10");
});

test("v0.7 minimal and expanded RPC operations round-trip", () => {
  const expanded: RpcUserOperation = {
    ...basic, factory: address, factoryData: "0xbeef", paymaster: address,
    paymasterVerificationGasLimit: "0x111", paymasterPostOpGasLimit: "0x222", paymasterData: EMPTY,
  };
  for (const rpc of [basic, expanded]) {
    const packed = fromRpcUserOperation(rpc);
    assert.deepEqual(toRpcUserOperation(packed), rpc);
    assert.deepEqual(fromRpcUserOperation(toRpcUserOperation(packed)), packed);
  }
  assert.equal(fromRpcUserOperation(expanded).accountGasLimits,
    hex(Buffer.concat([word(0x333).subarray(16), word(0x222).subarray(16)])));
});

test("v0.7 conversion rejects incomplete groups, malformed values and overflow", () => {
  for (const overrides of [
    { factory: address }, { factoryData: EMPTY }, { paymaster: address },
    { sender: "0x00" }, { nonce: "0x00" }, { signature: "0xa" }, { callData: "0xgg" },
    { callGasLimit: `0x${(1n << 128n).toString(16)}` }, { network: "unexpected" },
  ]) {
    assert.throws(() => fromRpcUserOperation({ ...basic, ...overrides } as RpcUserOperation));
  }
  const packed = fromRpcUserOperation(basic);
  assert.throws(() => toRpcUserOperation({ ...packed, paymasterAndData: address }));
  assert.throws(() => toRpcUserOperation({ ...packed, initCode: "0x12" }));
  assert.throws(() => toRpcUserOperation({ ...packed, nonce: -1n }));
});

test("management and envelope encoders enforce Solidity field widths and recovery bytes", () => {
  assert.throws(() => encodeManagementCall(
    { expectedMode: 1, expectedKeyId: ZERO_WORD, expectedEpoch: 1n << 64n },
    { operation: 0, to: address, value: 0n, data: EMPTY },
  ), /uint64/u);
  const envelope = {
    version: 1 as const, mode: 1 as const, keyId: ZERO_WORD, policyEpoch: 0n,
    validAfter: 7, validUntil: 6, ecdsaSignature: hex(Buffer.alloc(65)), mldsaSignature: EMPTY,
  };
  assert.throws(() => encodeSignatureEnvelope(envelope), /SignatureEnvelope/u);
  assert.throws(() => encodeSignatureEnvelope({ ...envelope, validUntil: 8 }), /recovery byte/u);
});

test("signature envelopes reject high-s ECDSA signatures", () => {
  const halfOrder = secp256k1.Point.Fn.ORDER / 2n;
  const envelope = {
    version: 1 as const, mode: 1 as const, keyId: ZERO_WORD, policyEpoch: 1n,
    validAfter: 0, validUntil: 0, mldsaSignature: EMPTY,
  };
  const signature = (s: bigint) => hex(Buffer.concat([word(1), word(s), Uint8Array.of(27)]));
  assert.doesNotThrow(() => encodeSignatureEnvelope({ ...envelope, ecdsaSignature: signature(halfOrder) }));
  assert.throws(() => encodeSignatureEnvelope({ ...envelope, ecdsaSignature: signature(halfOrder + 1n) }), /low-s/u);
});
