import { keccak_256 } from "@noble/hashes/sha3.js";
import type { PopRequest, UserOpRequest } from "../types/index.ts";
import { PUBLIC_KEY_BYTES } from "../types/index.ts";

export const DOMAINS = [
  "QuantumSafe.UserOp.v1",
  "QuantumSafe.Register.v1",
  "QuantumSafe.Migrate.v1",
  "QuantumSafe.Rotate.v1",
  "QuantumSafe.GuardianConfig.v1",
  "QuantumSafe.RecoveryCancel.v1",
] as const;

const text = new TextEncoder();
const zeroKey = "00".repeat(32);
const maxU48 = 2 ** 48 - 1;

export function decodeHex(value: unknown, size: number): Buffer {
  if (typeof value !== "string" || value.length !== 2 * size || /[^0-9a-f]/u.test(value)) {
    throw new TypeError("Invalid hexadecimal value or byte length");
  }
  return Buffer.from(value, "hex");
}

function word(bytes: Uint8Array): Buffer {
  const output = Buffer.alloc(32);
  output.set(bytes, 32 - bytes.length);
  return output;
}

function integer(value: number): Buffer {
  const output = Buffer.alloc(32);
  output.writeBigUInt64BE(BigInt(value), 24);
  return output;
}

export function operationDomain(operation: number): string {
  const label = DOMAINS[operation];
  if (label === undefined) throw new TypeError("Unknown operation");
  return label;
}

export function keccak(bytes: Uint8Array): Buffer {
  return Buffer.from(keccak_256(bytes));
}

export function pkHash(publicKey: Uint8Array): Buffer {
  if (publicKey.byteLength !== PUBLIC_KEY_BYTES) throw new TypeError("Invalid public key length");
  return keccak(publicKey);
}

function u48(value: number): boolean {
  return Number.isInteger(value) && value >= 0 && value <= maxU48;
}

export function encodeUserOp(request: UserOpRequest): Buffer {
  const keyId = decodeHex(request.keyId, 32);
  if (request.version !== 1 || ![1, 2, 3].includes(request.mode)
    || (request.mode === 1) !== (request.keyId === zeroKey)
    || !u48(request.validAfter) || !u48(request.validUntil)
    || (request.validUntil !== 0 && request.validAfter > request.validUntil)) {
    throw new TypeError("Invalid UserOp digest fields");
  }
  return Buffer.concat([
    keccak(text.encode(operationDomain(request.operation))),
    decodeHex(request.chainId, 32),
    word(decodeHex(request.account, 20)),
    word(decodeHex(request.entryPoint, 20)),
    decodeHex(request.userOpHash, 32),
    integer(request.version),
    integer(request.mode),
    keyId,
    word(decodeHex(request.policyEpoch, 8)),
    integer(request.validAfter),
    integer(request.validUntil),
  ]);
}

export function signingDigest(request: UserOpRequest): Buffer {
  return keccak(encodeUserOp(request));
}

export function encodePoP(request: PopRequest): Buffer {
  if (![1, 2, 3, 4].includes(request.operation)) throw new TypeError("Operation has no independent PoP");
  return Buffer.concat([
    keccak(text.encode(operationDomain(request.operation) + ".PoP")),
    decodeHex(request.chainId, 32),
    word(decodeHex(request.account, 20)),
    decodeHex(request.pkHash, 32),
    decodeHex(request.targetKeyId, 32),
    word(decodeHex(request.targetKeyVersion, 8)),
    word(decodeHex(request.policyEpoch, 8)),
  ]);
}

export function popDigest(request: PopRequest): Buffer {
  return keccak(encodePoP(request));
}
