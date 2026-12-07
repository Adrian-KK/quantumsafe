import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { Mode, Operation, PopRequest, RpcHex } from "../types/index.ts";
import { bigEndian, bytes, EMPTY, hex, word, ZERO_WORD } from "./abi.ts";
import { encodeManagementCall, encodeSignatureEnvelope, getUserOpHash, packGasBudget, popDigest, signingDigest } from "./index.ts";
import type { ManagementOperation } from "./index.ts";

interface Vector {
  operation: Operation;
  mode: Mode;
  nonce: number;
  epoch: number;
  callData: RpcHex;
  signature: RpcHex;
  userOpHash: RpcHex;
  signingDigest: RpcHex;
  popDigest: RpcHex;
  verificationGas: number;
  callGas: number;
  preVerificationGas: number;
  materialBytes: number;
  popBytes: number;
}

const source = readFileSync(new URL("../../../contracts/test/fixtures/phase6-migration.json", import.meta.url));
const fixture = JSON.parse(source.toString("utf8")) as {
  chainId: number;
  entryPoint: RpcHex;
  recipient: RpcHex;
  accounts: Record<string, { address: RpcHex; keyId: RpcHex; cases: Record<string, Vector> }>;
};

function compare(actual: RpcHex, expected: RpcHex, label: string) {
  const a = bytes(actual);
  const b = bytes(expected);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] !== b[i]) assert.fail(`${label} byte offset ${i}: got ${a[i]}, expected ${b[i]}`);
  }
}

// The fixture stores raw Solidity encodings. Read individual input words/tails
// independently from the SDK encoder and compare its entire output to the fixture.
function at(data: Buffer, index: number) {
  return data.subarray(index * 32, (index + 1) * 32);
}

function numberAt(data: Buffer, index: number) {
  return bigEndian(at(data, index));
}

function tail(data: Buffer, index: number) {
  const offset = Number(numberAt(data, index));
  const size = Number(bigEndian(data.subarray(offset, offset + 32)));
  return hex(data.subarray(offset + 32, offset + 32 + size));
}

function keyFields(body: Buffer, atIndex: number) {
  return {
    newAlgorithm: Number(numberAt(body, atIndex)),
    newKeyHash: hex(at(body, atIndex + 1)),
    newKeyMaterial: tail(body, atIndex + 2),
    newKeyPoP: tail(body, atIndex + 3),
  };
}

function input(vector: Vector): ManagementOperation {
  const body = bytes(tail(bytes(vector.callData).subarray(4), 4));
  switch (vector.operation) {
    case 0:
      return { operation: 0, to: fixture.recipient, value: 1n, data: EMPTY };
    case 1: {
      const fields = keyFields(body, 2);
      return { operation: 1, candidateKeyId: hex(at(body, 0)), expectedCandidateVersion: numberAt(body, 1),
        ...fields, newPublicKey: fields.newKeyMaterial };
    }
    case 2:
      return { operation: 2, fromMode: Number(numberAt(body, 0)), toMode: Number(numberAt(body, 1)),
        targetKeyId: hex(at(body, 2)), targetKeyVersion: numberAt(body, 3), targetKeyHash: hex(at(body, 4)),
        guardianSetVersion: numberAt(body, 5), newKeyPoP: tail(body, 6) };
    case 3:
      return { operation: 3, targetSlot: Number(numberAt(body, 0)), currentKeyHash: hex(at(body, 1)),
        expectedPQKeyVersion: numberAt(body, 2), ...keyFields(body, 3) };
    case 4:
      return { operation: 4, expectedGuardianSetVersion: numberAt(body, 0),
        guardianIndex: Number(numberAt(body, 1)), ...keyFields(body, 2) };
  }
}

function popFields(op: ManagementOperation, keyId: RpcHex) {
  switch (op.operation) {
    case 0: return;
    case 1: return [op.newKeyHash, op.candidateKeyId, op.expectedCandidateVersion] as const;
    case 2: return op.fromMode === 1 ? [op.targetKeyHash, op.targetKeyId, op.targetKeyVersion] as const : undefined;
    case 3: return [op.newKeyHash, op.targetSlot === 1 ? ZERO_WORD : keyId, op.expectedPQKeyVersion] as const;
    case 4: return [op.newKeyHash, hex(word(op.guardianIndex)), op.expectedGuardianSetVersion] as const;
  }
}

test("Phase 6 vectors match byte-for-byte across all 72 account cases", () => {
  assert.equal(createHash("sha256").update(source).digest("hex"),
    ["accff3edd3fff23dc0e977dc0c2fcc290", "b6f1e60d3d67baf257a4ca51f61cbce"].join(""));
  const chainId = BigInt(fixture.chainId);
  const operations = new Set();
  let count = 0;
  let popCount = 0;
  for (const [label, account] of Object.entries(fixture.accounts)) {
    for (const [name, vector] of Object.entries(account.cases)) {
      const id = `${label}/${name}`;
      const op = input(vector);
      operations.add(op.operation);
      count++;
      const keyId = vector.mode === 1 ? ZERO_WORD : account.keyId;
      const policyEpoch = BigInt(vector.epoch);
      const callData = encodeManagementCall({
        expectedMode: vector.mode, expectedKeyId: keyId, expectedEpoch: policyEpoch,
      }, op);
      compare(callData, vector.callData, `${id} calldata`);

      const encoded = bytes(vector.signature).subarray(32);
      const envelope = {
        version: 1 as const, mode: vector.mode, keyId, policyEpoch, validAfter: 0, validUntil: 0,
        ecdsaSignature: tail(encoded, 6), mldsaSignature: tail(encoded, 7),
      };
      const signature = encodeSignatureEnvelope(envelope);
      compare(signature, vector.signature, `${id} signature`);
      const packed = {
        sender: account.address, nonce: BigInt(vector.nonce), initCode: EMPTY, callData, paymasterAndData: EMPTY, signature,
        ...packGasBudget({ verificationGasLimit: BigInt(vector.verificationGas), callGasLimit: BigInt(vector.callGas),
          preVerificationGas: BigInt(vector.preVerificationGas), maxPriorityFeePerGas: 1_000_000_000n,
          maxFeePerGas: 2_000_000_000n }),
      };
      const hash = getUserOpHash(packed, fixture.entryPoint, chainId);
      compare(hash, vector.userOpHash, `${id} UserOp hash`);
      const common = {
        chainId: word(chainId).toString("hex"), account: bytes(account.address, 20).toString("hex"),
        policyEpoch: word(policyEpoch, 64).subarray(24).toString("hex"),
      };
      compare(hex(signingDigest({
        ...common, operation: op.operation, entryPoint: bytes(fixture.entryPoint, 20).toString("hex"),
        userOpHash: bytes(hash, 32).toString("hex"), version: envelope.version, mode: envelope.mode,
        keyId: bytes(keyId, 32).toString("hex"), validAfter: 0, validUntil: 0,
      })), vector.signingDigest, `${id} signing digest`);

      const fields = popFields(op, keyId);
      if (fields && op.operation !== 0) {
        const [hash, target, version] = fields;
        const request: PopRequest = {
          ...common, operation: op.operation, pkHash: bytes(hash, 32).toString("hex"),
          targetKeyId: bytes(target, 32).toString("hex"), targetKeyVersion: word(version, 64).subarray(24).toString("hex"),
        };
        compare(hex(popDigest(request)), vector.popDigest, `${id} PoP digest`);
        popCount++;
      } else {
        compare(ZERO_WORD, vector.popDigest, `${id} absent PoP digest`);
      }
    }
  }
  assert.equal(count, 72);
  assert.ok(popCount > 0);
  assert.deepEqual([...operations].sort(), [0, 1, 2, 3, 4]);
});
