import { keccak } from "../signer/digest.ts";
import { ECDSA_SECP256K1, ML_DSA_44, Mode, Operation, PUBLIC_KEY_BYTES, SIGNATURE_BYTES } from "../types/index.ts";
import type { PackedUserOperation, RpcHex, RpcUserOperation } from "../types/index.ts";
import { assertCanonicalEcdsa } from "../wallet/ecdsa.ts";
import { addressWord, bigEndian, bytes, dynamic, EMPTY, hex, quantity, rpcQuantity, selector, tuple, uint, word, ZERO_WORD } from "./abi.ts";

export type { PackedUserOperation, RpcUserOperation } from "../types/index.ts";
export { popDigest, signingDigest } from "../signer/digest.ts";

export interface GasBudget {
  verificationGasLimit: bigint;
  callGasLimit: bigint;
  preVerificationGas: bigint;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
}

function pair(high: bigint, low: bigint): RpcHex {
  return hex(Buffer.concat([word(high, 128).subarray(16), word(low, 128).subarray(16)]));
}

export function packGasBudget(budget: GasBudget): Pick<PackedUserOperation, "accountGasLimits" | "gasFees" | "preVerificationGas"> {
  return {
    accountGasLimits: pair(budget.verificationGasLimit, budget.callGasLimit),
    gasFees: pair(budget.maxPriorityFeePerGas, budget.maxFeePerGas),
    preVerificationGas: uint(budget.preVerificationGas),
  };
}

const rpcRequired = [
  "sender", "nonce", "callData", "callGasLimit", "verificationGasLimit",
  "preVerificationGas", "maxFeePerGas", "maxPriorityFeePerGas", "signature",
] as const;
const factoryFields = ["factory", "factoryData"] as const;
const paymasterFields = ["paymaster", "paymasterVerificationGasLimit", "paymasterPostOpGasLimit", "paymasterData"] as const;
const packedFields = ["sender", "nonce", "initCode", "callData", "accountGasLimits", "preVerificationGas",
  "gasFees", "paymasterAndData", "signature"] as const;

function validateFields(value: unknown, required: readonly string[], optional: readonly string[] = []): void {
  if (typeof value !== "object" || value === null || Array.isArray(value) ||
    required.some((key) => !Object.hasOwn(value, key)) ||
    Object.keys(value).some((key) => !required.includes(key) && !optional.includes(key))) {
    throw new TypeError("Invalid UserOperation fields");
  }
}

function groupPresent(value: RpcUserOperation, fields: readonly (keyof RpcUserOperation)[]): boolean {
  const present = fields.filter((field) => Object.hasOwn(value, field)).length;
  if (present !== 0 && present !== fields.length) throw new TypeError("Incomplete UserOperation field group");
  return present !== 0;
}

export function fromRpcUserOperation(op: RpcUserOperation): PackedUserOperation {
  validateFields(op, rpcRequired, [...factoryFields, ...paymasterFields]);
  const initCode = groupPresent(op, factoryFields)
    ? hex(Buffer.concat([bytes(op.factory, 20), bytes(op.factoryData)])) : EMPTY;
  const paymasterAndData = groupPresent(op, paymasterFields)
    ? hex(Buffer.concat([
      bytes(op.paymaster, 20),
      bytes(pair(quantity(op.paymasterVerificationGasLimit, 128), quantity(op.paymasterPostOpGasLimit, 128))),
      bytes(op.paymasterData),
    ])) : EMPTY;
  return {
    sender: hex(bytes(op.sender, 20)),
    nonce: quantity(op.nonce),
    initCode,
    callData: hex(bytes(op.callData)),
    ...packGasBudget({
      verificationGasLimit: quantity(op.verificationGasLimit, 128),
      callGasLimit: quantity(op.callGasLimit, 128),
      preVerificationGas: quantity(op.preVerificationGas),
      maxPriorityFeePerGas: quantity(op.maxPriorityFeePerGas, 128),
      maxFeePerGas: quantity(op.maxFeePerGas, 128),
    }),
    paymasterAndData,
    signature: hex(bytes(op.signature)),
  };
}

function splitPacked(value: RpcHex, min: number): Buffer {
  const input = bytes(value);
  if (input.length !== 0 && input.length < min) throw new TypeError("Truncated packed UserOperation field");
  return input;
}

export function toRpcUserOperation(op: PackedUserOperation): RpcUserOperation {
  validateFields(op, packedFields);
  const limits = bytes(op.accountGasLimits, 32);
  const fees = bytes(op.gasFees, 32);
  const factory = splitPacked(op.initCode, 20);
  const paymaster = splitPacked(op.paymasterAndData, 52);
  return {
    sender: hex(bytes(op.sender, 20)),
    nonce: rpcQuantity(uint(op.nonce)),
    callData: hex(bytes(op.callData)),
    verificationGasLimit: rpcQuantity(bigEndian(limits.subarray(0, 16))),
    callGasLimit: rpcQuantity(bigEndian(limits.subarray(16))),
    preVerificationGas: rpcQuantity(uint(op.preVerificationGas)),
    maxPriorityFeePerGas: rpcQuantity(bigEndian(fees.subarray(0, 16))),
    maxFeePerGas: rpcQuantity(bigEndian(fees.subarray(16))),
    signature: hex(bytes(op.signature)),
    ...(factory.length && { factory: hex(factory.subarray(0, 20)), factoryData: hex(factory.subarray(20)) }),
    ...(paymaster.length && {
      paymaster: hex(paymaster.subarray(0, 20)),
      paymasterVerificationGasLimit: rpcQuantity(bigEndian(paymaster.subarray(20, 36))),
      paymasterPostOpGasLimit: rpcQuantity(bigEndian(paymaster.subarray(36, 52))),
      paymasterData: hex(paymaster.subarray(52)),
    }),
  };
}

export function getUserOpHash(op: PackedUserOperation, entryPoint: RpcHex, chainId: bigint): RpcHex {
  const packedHash = keccak(tuple(
    addressWord(op.sender), word(op.nonce), keccak(splitPacked(op.initCode, 20)),
    keccak(bytes(op.callData)), bytes(op.accountGasLimits, 32), word(op.preVerificationGas),
    bytes(op.gasFees, 32), keccak(splitPacked(op.paymasterAndData, 52)),
  ));
  return hex(keccak(tuple(packedHash, addressWord(entryPoint), word(chainId))));
}

export interface ManagementHeader {
  expectedMode: number;
  expectedKeyId: RpcHex;
  expectedEpoch: bigint;
}

export interface NewKeyMaterial {
  newAlgorithm: number;
  newKeyHash: RpcHex;
  newKeyMaterial: RpcHex;
  newKeyPoP: RpcHex;
}

export type ManagementOperation =
  | { operation: 0; to: RpcHex; value: bigint; data: RpcHex }
  | { operation: 1; candidateKeyId: RpcHex; expectedCandidateVersion: bigint; newPublicKey: RpcHex } &
    Omit<NewKeyMaterial, "newKeyMaterial">
  | { operation: 2; fromMode: number; toMode: number; targetKeyId: RpcHex; targetKeyVersion: bigint;
      targetKeyHash: RpcHex; guardianSetVersion: bigint; newKeyPoP: RpcHex }
  | { operation: 3; targetSlot: number; currentKeyHash: RpcHex; expectedPQKeyVersion: bigint } & NewKeyMaterial
  | { operation: 5; queuedDigest: RpcHex; recoveryNonce: bigint }
  | { operation: 4; expectedGuardianSetVersion: bigint; guardianIndex: number } & NewKeyMaterial;

function keyFields(algorithm: number, hash: RpcHex, material: RpcHex, proof: RpcHex) {
  if (algorithm !== ECDSA_SECP256K1 && algorithm !== ML_DSA_44) throw new TypeError("Unsupported key algorithm");
  const ecdsa = algorithm === ECDSA_SECP256K1;
  return [
    word(algorithm, 16), bytes(hash, 32), dynamic(bytes(material, ecdsa ? 20 : PUBLIC_KEY_BYTES)),
    dynamic(bytes(proof, ecdsa ? 65 : SIGNATURE_BYTES)),
  ] as const;
}

function managementPayload(op: ManagementOperation): Buffer {
  switch (op.operation) {
    case Operation.Execute:
      return tuple(addressWord(op.to), word(op.value), dynamic(bytes(op.data)));
    case Operation.Register:
      if (op.newAlgorithm !== ML_DSA_44) throw new TypeError("Candidate must use ML-DSA-44");
      return tuple(bytes(op.candidateKeyId, 32), word(op.expectedCandidateVersion, 64),
        ...keyFields(op.newAlgorithm, op.newKeyHash, op.newPublicKey, op.newKeyPoP));
    case Operation.Migrate: {
      const legacyToHybrid = op.fromMode === Mode.Legacy && op.toMode === Mode.Hybrid;
      if (!legacyToHybrid && !(op.fromMode === Mode.Hybrid && op.toMode === Mode.PostQuantum)) {
        throw new TypeError("Invalid migration route");
      }
      return tuple(word(op.fromMode, 8), word(op.toMode, 8), bytes(op.targetKeyId, 32), word(op.targetKeyVersion, 64),
        bytes(op.targetKeyHash, 32), word(op.guardianSetVersion, 64),
        dynamic(bytes(op.newKeyPoP, legacyToHybrid ? SIGNATURE_BYTES : 0)));
    }
    case Operation.Rotate:
      if (!(op.targetSlot === 1 && op.newAlgorithm === ECDSA_SECP256K1) &&
        !(op.targetSlot === 2 && op.newAlgorithm === ML_DSA_44)) throw new TypeError("Invalid rotation slot");
      return tuple(word(op.targetSlot, 8), bytes(op.currentKeyHash, 32), word(op.expectedPQKeyVersion, 64),
        ...keyFields(op.newAlgorithm, op.newKeyHash, op.newKeyMaterial, op.newKeyPoP));
    case Operation.RecoveryCancel:
      return tuple(bytes(op.queuedDigest, 32), word(op.recoveryNonce, 64));
    case Operation.GuardianConfig:
      return tuple(word(op.expectedGuardianSetVersion, 64), word(op.guardianIndex, 8),
        ...keyFields(op.newAlgorithm, op.newKeyHash, op.newKeyMaterial, op.newKeyPoP));
    default:
      throw new TypeError("Unknown management operation");
  }
}

const executeUserOp = selector("executeUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)");

export function encodeManagementCall(header: ManagementHeader, op: ManagementOperation): RpcHex {
  return hex(Buffer.concat([executeUserOp, tuple(word(op.operation, 8), word(header.expectedMode, 8),
    bytes(header.expectedKeyId, 32), word(header.expectedEpoch, 64), dynamic(managementPayload(op)))]));
}

export interface SignatureEnvelope {
  version: 1;
  mode: Mode;
  keyId: RpcHex;
  policyEpoch: bigint;
  validAfter: number;
  validUntil: number;
  ecdsaSignature: RpcHex;
  mldsaSignature: RpcHex;
}

export function encodeSignatureEnvelope(envelope: SignatureEnvelope): RpcHex {
  const { version, mode, keyId, policyEpoch, validAfter, validUntil } = envelope;
  const key = bytes(keyId, 32);
  if (version !== 1 || ![1, 2, 3].includes(mode) ||
    (mode === Mode.Legacy) !== (hex(key) === ZERO_WORD) || (validUntil !== 0 && validAfter > validUntil)) {
    throw new TypeError("Invalid SignatureEnvelope fields");
  }
  const ecdsa = bytes(envelope.ecdsaSignature, mode === Mode.PostQuantum ? 0 : 65);
  const mldsa = bytes(envelope.mldsaSignature, mode === Mode.Legacy ? 0 : SIGNATURE_BYTES);
  if (ecdsa.length) assertCanonicalEcdsa(ecdsa);
  const encoded = tuple(word(version), word(mode), key, word(policyEpoch, 64), word(validAfter, 48),
    word(validUntil, 48), dynamic(ecdsa), dynamic(mldsa));
  return hex(Buffer.concat([word(32), encoded]));
}
