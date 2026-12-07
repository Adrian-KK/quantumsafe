import { decodeHex, keccak } from "../signer/digest.ts";
import type { RpcHex } from "../types/index.ts";

export const EMPTY: RpcHex = "0x";
export const ZERO_WORD = hex(Buffer.alloc(32));

export function hex(bytes: Uint8Array): RpcHex {
  return `0x${Buffer.from(bytes).toString("hex")}`;
}

export function bytes(value: unknown, size?: number): Buffer {
  if (typeof value !== "string" || !/^0x(?:[0-9a-fA-F]{2})*$/u.test(value)) {
    throw new TypeError("Invalid RPC byte string");
  }
  return decodeHex(value.slice(2).toLowerCase(), size ?? (value.length - 2) / 2);
}

export function uint(value: bigint | number, bits = 256): bigint {
  if (typeof value !== "bigint" && (typeof value !== "number" || !Number.isSafeInteger(value))) {
    throw new TypeError("Invalid ABI integer");
  }
  const integer = BigInt(value);
  if (integer < 0n || integer >= 1n << BigInt(bits)) throw new RangeError(`Integer exceeds uint${bits}`);
  return integer;
}

export function quantity(value: unknown, bits = 256): bigint {
  if (typeof value !== "string" || !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/u.test(value)) {
    throw new TypeError("Invalid RPC quantity");
  }
  return uint(BigInt(value), bits);
}

export function rpcQuantity(value: bigint): RpcHex {
  if (value < 0n) throw new RangeError("RPC quantity cannot be negative");
  return `0x${value.toString(16)}`;
}

export function bigEndian(input: Uint8Array): bigint {
  return BigInt(hex(input));
}

export function word(value: bigint | number, bits = 256): Buffer {
  return decodeHex(uint(value, bits).toString(16).padStart(64, "0"), 32);
}

export function addressWord(address: RpcHex): Buffer {
  return Buffer.concat([Buffer.alloc(12), bytes(address, 20)]);
}

export function selector(signature: string): Buffer {
  return keccak(Buffer.from(signature)).subarray(0, 4);
}

export type AbiField = Buffer | { readonly dynamic: Buffer };
export function dynamic(value: Buffer): AbiField {
  return { dynamic: value };
}

export function tuple(...fields: AbiField[]): Buffer {
  let offset = fields.length * 32;
  const tails: Buffer[] = [];
  const head = fields.map((field) => {
    if (Buffer.isBuffer(field)) {
      if (field.length !== 32) throw new TypeError("Invalid ABI word");
      return field;
    }
    const value = field.dynamic;
    const tail = Buffer.concat([word(value.length), value, Buffer.alloc((32 - value.length % 32) % 32)]);
    const pointer = word(offset);
    offset += tail.length;
    tails.push(tail);
    return pointer;
  });
  return Buffer.concat([...head, ...tails]);
}

export function words(value: unknown, count: number): Buffer[] {
  const input = bytes(value, count * 32);
  return Array.from({ length: count }, (_, i) => input.subarray(i * 32, (i + 1) * 32));
}
