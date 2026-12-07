import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak } from "../signer/digest.ts";
import type { RpcHex } from "../types/index.ts";
import { bigEndian, hex, word } from "../userop/abi.ts";

const order = secp256k1.Point.Fn.ORDER;
const halfOrder = order / 2n;

export interface EcdsaSigner {
  readonly address: RpcHex;
  signDigest(digest: Uint8Array): Uint8Array;
}

function readSignature(signature: Uint8Array, requireCanonicalV: boolean) {
  if (signature.length !== 65) throw new TypeError("Expected a 65-byte ECDSA signature");
  const v = signature[64]!;
  const parity = v === 27 || v === 28 ? v - 27 : v;
  if (requireCanonicalV ? v !== 27 && v !== 28 : parity !== 0 && parity !== 1) {
    throw new TypeError("Invalid ECDSA recovery byte");
  }
  const r = bigEndian(signature.subarray(0, 32));
  const s = bigEndian(signature.subarray(32, 64));
  if (r === 0n || r >= order || s === 0n || s >= order) throw new TypeError("Invalid ECDSA signature scalar");
  return { s, parity };
}

/** Check the scalar bounds, low-s form, and Ethereum v required by the on-chain validator. */
export function assertCanonicalEcdsa(signature: Uint8Array): void {
  const { s } = readSignature(signature, true);
  if (s > halfOrder) throw new TypeError("ECDSA signature must use low-s form");
}

/** Normalize Ethereum r || s || v, flipping the recovery parity when s is reflected. */
export function normalizeEcdsaSignature(signature: Uint8Array): Buffer {
  const { s, parity } = readSignature(signature, false);
  const high = s > halfOrder;
  return Buffer.concat([
    signature.subarray(0, 32), word(high ? order - s : s), Uint8Array.of(27 + (high ? parity ^ 1 : parity)),
  ]);
}

function fromPublicKey(publicKey: Uint8Array): RpcHex {
  const uncompressed = secp256k1.Point.fromBytes(publicKey).toBytes(false);
  return hex(keccak(uncompressed.subarray(1)).subarray(12));
}

export function recoverEcdsaAddress(digest: Uint8Array, signature: Uint8Array): RpcHex {
  if (digest.length !== 32) throw new TypeError("Expected a 32-byte signing digest");
  const canonical = normalizeEcdsaSignature(signature);
  const recovered = Buffer.concat([Uint8Array.of(canonical[64]! - 27), canonical.subarray(0, 64)]);
  return fromPublicKey(secp256k1.recoverPublicKey(recovered, digest, { prehash: false }));
}

/** The caller owns the input buffer. The signer keeps only an in-memory copy until destroy(). */
export function createLocalEcdsaSigner(secret: Uint8Array): EcdsaSigner & { destroy(): void } {
  let ownedSecret: Buffer | undefined = Buffer.from(secret);
  let address: RpcHex;
  try {
    address = fromPublicKey(secp256k1.getPublicKey(ownedSecret));
  } catch {
    ownedSecret.fill(0);
    throw new TypeError("Invalid local secp256k1 key");
  }
  return Object.freeze({
    address,
    signDigest(digest: Uint8Array) {
      if (digest.length !== 32) throw new TypeError("Expected a 32-byte signing digest");
      if (!ownedSecret) throw new Error("Local ECDSA signer was destroyed");
      const signature = secp256k1.sign(digest, ownedSecret, { format: "recovered", prehash: false, lowS: true });
      return normalizeEcdsaSignature(Buffer.concat([signature.subarray(1), signature.subarray(0, 1)]));
    },
    destroy() {
      ownedSecret?.fill(0);
      ownedSecret = undefined;
    },
  });
}
