import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { snapshot, zeroAddress } from "../migration/fixtures.test-helper.ts";
import { MigrationOrchestrator } from "../migration/index.ts";
import type { ReplacementKey, SigningOptions } from "../migration/index.ts";
import { ECDSA_SECP256K1, ML_DSA_44, Mode, Operation } from "../types/index.ts";
import type { PopRequest, RpcHex } from "../types/index.ts";
import type { GuardianState, WalletSnapshot } from "../wallet/state.ts";
import { bigEndian, bytes, EMPTY, hex, word, ZERO_WORD } from "./abi.ts";
import { encodeManagementCall, encodeSignatureEnvelope, getUserOpHash, packGasBudget, popDigest, signingDigest } from "./index.ts";
import type { ManagementOperation } from "./index.ts";

interface Vector {
  operation: Exclude<Operation, 5>;
  mode: Mode;
  nonce: number;
  epoch: number;
  keyVersionBefore: number;
  guardianVersionBefore: number;
  expected: string;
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
const sourceSha256 = readFileSync(new URL("./phase6-migration.sha256", import.meta.url), "utf8").trim();
const fixture = JSON.parse(source.toString("utf8")) as {
  chainId: number;
  entryPoint: RpcHex;
  recipient: RpcHex;
  keys: Record<string, { material: RpcHex; pkHash: RpcHex; algorithm: number }>;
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

function input(vector: Vector): Exclude<ManagementOperation, { operation: 5 }> {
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

function gasBudget(vector: Vector): SigningOptions["gas"] {
  return {
    verificationGasLimit: BigInt(vector.verificationGas), callGasLimit: BigInt(vector.callGas),
    preVerificationGas: BigInt(vector.preVerificationGas), maxPriorityFeePerGas: 1_000_000_000n,
    maxFeePerGas: 2_000_000_000n,
  };
}

test("Phase 6 vectors match byte-for-byte across all 72 account cases", () => {
  assert.equal(createHash("sha256").update(source).digest("hex"), sourceSha256);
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
        ...packGasBudget(gasBudget(vector)),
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

// Public key labels and guardian choices come from the Phase 6 fixture journey.
// The calldata is used only to retrieve the precomputed replacement proof.
const managementCases: Record<string, { owner?: string; replacement?: string; guardianIndex?: number }> = {
  register: { owner: "owner1", replacement: "key1" },
  legacyToHybrid: { owner: "owner1", replacement: "key1" },
  hybridToPQ: { owner: "owner2" },
  legacyECDSARotate: { owner: "owner1", replacement: "owner2" },
  hybridECDSARotate: { owner: "owner1", replacement: "owner2" },
  hybridMLDSARotate: { owner: "owner2", replacement: "key2" },
  pqMLDSARotate: { replacement: "key3" },
  legacyMLDSAGuardian: { owner: "owner1", replacement: "g2", guardianIndex: 2 },
  legacyGuardian: { owner: "owner1", replacement: "guardian", guardianIndex: 2 },
  hybridECDSAGuardian: { owner: "owner1", replacement: "guardianAlt", guardianIndex: 2 },
  hybridGuardian0: { owner: "owner2", replacement: "g0", guardianIndex: 0 },
  hybridGuardian1: { owner: "owner2", replacement: "g1", guardianIndex: 1 },
  hybridGuardian2: { owner: "owner2", replacement: "g2", guardianIndex: 2 },
  pqGuardian: { replacement: "g3", guardianIndex: 0 },
};

function fixtureHandle(label: string) {
  return Buffer.from(label).toString("hex").padStart(32, "0");
}

function fixtureGuardian(label?: string): GuardianState {
  const key = label === undefined ? undefined : fixture.keys[label]!;
  return {
    configured: key !== undefined, algorithm: key?.algorithm ?? 0, pkHash: key?.pkHash ?? ZERO_WORD,
    ecdsaAddress: key?.algorithm === ECDSA_SECP256K1 ? key.material : zeroAddress,
    aCodeHash: ZERO_WORD, tCodeHash: ZERO_WORD,
  };
}

test("Phase 6 successful management vectors match through MigrationOrchestrator", async () => {
  const keysByHandle = new Map(Object.entries(fixture.keys).map(([label, key]) => [fixtureHandle(label), key]));
  for (const [label, account] of Object.entries(fixture.accounts)) {
    const supported = Object.entries(account.cases)
      .filter(([, vector]) => vector.expected === "success" && vector.operation !== Operation.Execute)
      .map(([name]) => name);
    assert.deepEqual(supported.sort(), Object.keys(managementCases).sort(), `${label} management coverage`);

    for (const [name, { owner, replacement, guardianIndex }] of Object.entries(managementCases)) {
      const id = `${label}/${name}`;
      const vector = account.cases[name]!;
      const active = vector.keyVersionBefore === 0 ? undefined : `key${vector.keyVersionBefore}`;
      const ownerAddress = owner === undefined ? zeroAddress : fixture.keys[owner]!.material;
      const activeHash = active === undefined ? ZERO_WORD : fixture.keys[active]!.pkHash;
      const base = snapshot(vector.mode, ownerAddress, activeHash, BigInt(vector.nonce), active !== undefined);
      const guardianVersion = vector.guardianVersionBefore;
      const state: WalletSnapshot = {
        ...base, account: hex(bytes(account.address, 20)), entryPoint: hex(bytes(fixture.entryPoint, 20)),
        chainId: BigInt(fixture.chainId), derivedKeyId: account.keyId,
        registry: { ...base.registry, keyId: active === undefined ? ZERO_WORD : account.keyId,
          keyVersion: BigInt(vector.keyVersionBefore), policyEpoch: BigInt(vector.epoch) },
        guardianSetVersion: BigInt(guardianVersion),
        guardians: [fixtureGuardian(guardianVersion >= 2 ? "g0" : undefined),
          fixtureGuardian(guardianVersion >= 3 ? "g1" : undefined),
          fixtureGuardian(guardianVersion >= 4 ? "g2" : guardianVersion >= 1 ? "guardian" : undefined)],
      };

      const op = input(vector);
      assert.ok("newKeyPoP" in op);
      const envelope = bytes(vector.signature).subarray(32);
      const signature = (kind: "PoP" | "authorization", digest: Uint8Array, proof: RpcHex) => {
        compare(hex(digest), kind === "PoP" ? vector.popDigest : vector.signingDigest, `${id} ${kind} digest`);
        return bytes(proof);
      };
      const signingKey = replacement === undefined ? undefined : fixture.keys[replacement]!;
      const key: ReplacementKey | undefined = signingKey === undefined ? undefined :
        signingKey.algorithm === ECDSA_SECP256K1
          ? { algorithm: ECDSA_SECP256K1, signer: { address: signingKey.material,
            signDigest: (digest) => signature("PoP", digest, op.newKeyPoP) } }
          : { algorithm: ML_DSA_44, keyHandle: fixtureHandle(replacement!) };
      const options: SigningOptions = {
        gas: gasBudget(vector),
        ...(owner !== undefined && { ecdsa: { address: ownerAddress,
          signDigest: (digest: Uint8Array) => signature("authorization", digest, tail(envelope, 6)) } }),
        ...(active !== undefined && { mldsaKeyHandle: fixtureHandle(active) }),
      };
      const orchestrator = new MigrationOrchestrator({ async readSnapshot() { return state; } }, {
        async getKey(keyHandle) {
          const metadata = keysByHandle.get(keyHandle);
          assert.ok(metadata && metadata.algorithm === ML_DSA_44, `${id} ML-DSA fixture key`);
          return { keyHandle, algorithm: ML_DSA_44, publicKey: bytes(metadata.material), pkHash: bytes(metadata.pkHash) };
        },
        async signPoP(handle, request) {
          assert.equal(handle, fixtureHandle(replacement!), `${id} proof key`);
          const digest = popDigest(request);
          return { digest, signature: signature("PoP", digest, op.newKeyPoP),
            confirmation: { ...request, operation: name } };
        },
        async signUserOp(handle, request) {
          assert.equal(handle, options.mldsaKeyHandle, `${id} authorization key`);
          const digest = signingDigest(request);
          return { digest, signature: signature("authorization", digest, tail(envelope, 7)),
            confirmation: { ...request, operation: name } };
        },
      }, state.account, state.entryPoint);

      const signed = await (() => {
        switch (op.operation) {
          case Operation.Register: return orchestrator.registerCandidate(fixtureHandle(replacement!), options);
          case Operation.Migrate: return vector.mode === Mode.Legacy
            ? orchestrator.migrateLegacyToHybrid(fixtureHandle(replacement!), options)
            : orchestrator.migrateHybridToPQ(options);
          case Operation.Rotate: return orchestrator.rotateKey(key!, options);
          case Operation.GuardianConfig: return orchestrator.configureGuardian(guardianIndex!, key!, options);
        }
      })();
      compare(signed.userOperation.callData, vector.callData, `${id} orchestrated calldata`);
      compare(signed.userOpHash, vector.userOpHash, `${id} orchestrated UserOp hash`);
      compare(signed.userOperation.signature, vector.signature, `${id} orchestrated signature envelope`);
    }
  }
});
