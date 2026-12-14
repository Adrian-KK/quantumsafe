import type { RpcHex } from "../types/index.ts";
import { bigEndian, bytes, hex, selector } from "../userop/abi.ts";

const accountErrors = {
  "CandidateKeyUnchanged()": "The candidate key has not changed",
  "CandidateVersionMismatch()": "The candidate key version has changed",
  "DuplicateGuardianKey()": "The guardian key is already in use",
  "ExecutionFailed()": "The account's execution call failed",
  "GuardianSetVersionMismatch()": "The guardian set version has changed",
  "InvalidCandidateKeyId()": "The candidate key ID does not belong to this account",
  "InvalidEntryPoint()": "The EntryPoint address is invalid",
  "InvalidEnvelope()": "The signature envelope is invalid",
  "InvalidGuardianIndex()": "The guardian index is out of bounds",
  "InvalidKeyFactory()": "The ML-DSA key factory is invalid",
  "InvalidMLDSAValidator()": "The ML-DSA validator address is invalid",
  "InvalidManagementPayload()": "The management payload is invalid",
  "InvalidOwner()": "The initial ECDSA owner is invalid",
  "InvalidPrecomputedData(address)": "The ML-DSA precomputed data is invalid",
  "InvalidProofOfPossession()": "The new key's proof of possession failed",
  "InvalidPublicKeyHash()": "The public key does not match its hash",
  "InvalidPublicKeyLength()": "The public key has an invalid length",
  "InvalidReplacementKey()": "The replacement key is invalid or unchanged",
  "InvalidSelector()": "The management call has an invalid selector",
  "InvalidSignatureLength()": "The ML-DSA signature has an invalid length",
  "MigrationTargetMismatch()": "The migration target does not match the registered key",
  "NoIndependentPoP()": "This operation has no independent proof of possession",
  "NonCanonicalABI()": "The call or signature uses noncanonical ABI encoding",
  "OnlyEntryPoint()": "Only the configured EntryPoint can call this method",
  "PQGuardianRequired()": "This mode requires an ML-DSA guardian",
  "PQGuardiansNotReady()": "The required ML-DSA guardians are not ready",
  "PQKeyNotReady()": "The ML-DSA key is not ready",
  "PolicySnapshotMismatch()": "The account's mode, key ID or epoch has changed",
  "InvalidRecoveryDelay()": "Recovery delay is outside the allowed range",
  "InvalidRecoveryVersion()": "The recovery request version is unsupported",
  "RecoveryModeMismatch()": "Recovery mode must match the current policy",
  "RecoveryTargetMismatch()": "Invalid recovery slot or algorithm for this mode",
  "RecoverySnapshotMismatch()": "The recovery authorization snapshot has changed",
  "InvalidRecoveryWindow()": "The recovery window is invalid or inactive",
  "InsufficientRecoveryWindow()": "The queue would leave less than one day for execution",
  "RecoveryAlreadyQueued()": "A recovery is already queued",
  "RecoveryNotQueued()": "No recovery is queued",
  "RecoveryDigestMismatch()": "The request does not match the queue",
  "RecoveryTooEarly()": "The recovery delay has not elapsed",
  "RecoveryNotExpired()": "The queued recovery has not expired",
  "DuplicateRecoveryApproval()": "This guardian has already voted",
  "InvalidGuardianApproval()": "Guardian signature verification failed",
  "InvalidRecoveryMaterial()": "Replacement material does not match the request",
  "InvalidRecoveryPoP()": "Replacement key proof of possession failed",
  "RecoveryNotImplemented()": "On-chain recovery is not implemented",
  "ReentrancyGuardReentrantCall()": "The account rejected a reentrant call",
  "RotationTargetMismatch()": "The rotation target does not match the current key",
  "SelfCall()": "The account cannot execute a call to itself",
  "UnknownOperation(uint8)": "Unknown management operation",
  "UnsupportedMode(uint8)": "This operation is unsupported in the account mode",
  "ZeroKeyId()": "The derived key ID is zero",
} as const;

const bySelector = new Map(Object.entries(accountErrors).map(([signature, message]) =>
  [hex(selector(signature)), { signature, message }] as const,
));

const entryPointErrors: Readonly<Record<string, string>> = {
  AA21: "The account did not pay the required prefund",
  AA22: "The account signature is outside its validity window",
  AA23: "Account validation reverted",
  AA24: "Account signature verification failed",
  AA25: "The account nonce is invalid",
  AA26: "Account validation exceeded verificationGasLimit",
};

const rpcErrors: Readonly<Record<number, string>> = {
  [-32700]: "JSON-RPC parse error",
  [-32600]: "Invalid JSON-RPC request",
  [-32601]: "JSON-RPC method not found",
  [-32602]: "Invalid UserOperation or RPC parameters",
  [-32603]: "Internal JSON-RPC error",
  [-32500]: "EntryPoint validation rejected the UserOperation",
  [-32501]: "Paymaster validation rejected the UserOperation",
  [-32502]: "ERC-7562 validation rule violation",
  [-32503]: "UserOperation is outside its validity window",
  [-32504]: "Paymaster or entity is throttled or banned",
  [-32505]: "Paymaster or entity stake or unstake delay is too low",
  [-32506]: "Unsupported signature aggregator",
  [-32507]: "UserOperation signature check failed",
  [-32508]: "Paymaster deposit is insufficient for pending UserOperations",
  [-32521]: "UserOperation execution reverted",
};

export interface DecodedRevert {
  selector: RpcHex;
  message: string;
  signature?: string;
  args?: readonly (number | RpcHex)[];
  reason?: string;
  opIndex?: bigint;
  inner?: DecodedRevert;
}

export function object(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined;
}

const failedOp = hex(selector("FailedOp(uint256,string)"));
const failedOpWithRevert = hex(selector("FailedOpWithRevert(uint256,string,bytes)"));
const errorString = hex(selector("Error(string)"));

function tail(body: Buffer, index: number, headSize: number): Buffer | undefined {
  if (body.length < headSize) return;
  const offset = bigEndian(body.subarray(index * 32, (index + 1) * 32));
  if (offset < BigInt(headSize) || offset % 32n !== 0n || offset > BigInt(body.length - 32)) return;
  const start = Number(offset) + 32;
  const size = bigEndian(body.subarray(start - 32, start));
  if (size > BigInt(body.length - start)) return;
  return body.subarray(start, start + Number(size));
}

export function decodeRevert(value: unknown): DecodedRevert | undefined {
  return decodeRevertAt(value, 0);
}

function decodeRevertAt(value: unknown, depth: number): DecodedRevert | undefined {
  if (depth > 8 || typeof value !== "string" || !/^0x(?:[\da-fA-F]{2}){4,}$/u.test(value)) return;
  const data = bytes(value);
  const code = hex(data.subarray(0, 4));
  const body = data.subarray(4);
  const known = bySelector.get(code);
  if (known) {
    const result: DecodedRevert = { selector: code, ...known };
    if (known.signature.endsWith("(uint8)") && body.length === 32) {
      const arg = bigEndian(body);
      if (arg <= 255n) {
        result.args = [Number(arg)];
        result.message += ` (${arg})`;
      }
    } else if (known.signature.endsWith("(address)") && body.length === 32 && bigEndian(body.subarray(0, 12)) === 0n) {
      const arg = hex(body.subarray(12));
      result.args = [arg];
      result.message += ` (${arg})`;
    }
    return result;
  }

  if (code === failedOp || code === failedOpWithRevert || code === errorString) {
    const wrapped = code !== errorString;
    const hasInner = code === failedOpWithRevert;
    const headSize = hasInner ? 96 : wrapped ? 64 : 32;
    const reason = tail(body, wrapped ? 1 : 0, headSize)?.toString("utf8");
    if (reason !== undefined) {
      const result: DecodedRevert = { selector: code, message: reason, reason };
      if (wrapped) result.opIndex = bigEndian(body.subarray(0, 32));
      const inner = hasInner ? tail(body, 2, headSize) : undefined;
      const decodedInner = inner && decodeRevertAt(hex(inner), depth + 1);
      if (decodedInner) result.inner = decodedInner;
      return result;
    }
  }
  return { selector: code, message: `Contract reverted (${code})` };
}

function findRevert(value: unknown, depth = 0): DecodedRevert | undefined {
  if (depth > 8) return;
  const fields = object(value);
  if (!fields) return decodeRevert(value);
  for (const key of ["data", "revertData", "revert_data", "inner", "originalError", "reason"]) {
    const found = findRevert(fields[key], depth + 1);
    if (found) return found;
  }
}

export interface DecodedRpcError {
  code: number;
  message: string;
  originalMessage: string;
  data: unknown;
  entryPointCode?: string;
  revert?: DecodedRevert;
}

export function decodeBundlerError(error: { code: number; message: string; data?: unknown }): DecodedRpcError {
  const revert = findRevert(error.data) ??
    decodeRevert(error.message.match(/\b(?:data|revert data)\s*[:=]\s*(0x[\da-fA-F]+)/iu)?.[1]);
  const reason = revert?.reason ?? object(error.data)?.reason;
  const aa = error.message.match(/\bAA2[1-6]\b/u)?.[0] ??
    (typeof reason === "string" ? reason.match(/\bAA2[1-6]\b/u)?.[0] : undefined);
  const summary = (aa && entryPointErrors[aa]) ?? rpcErrors[error.code] ?? "RPC request failed";
  const nested = revert?.inner ?? revert;
  const detail = nested && nested.message !== error.message ? `; ${nested.message}` : "";
  return {
    code: error.code, originalMessage: error.message, data: error.data,
    message: `${summary} [${error.code}]${aa ? ` [${aa}]` : ""}: ${error.message}${detail}`,
    ...(aa && { entryPointCode: aa }),
    ...(revert && { revert }),
  };
}
