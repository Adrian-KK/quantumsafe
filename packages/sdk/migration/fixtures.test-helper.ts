import { ML_DSA_44, Mode } from "../types/index.ts";
import type { RpcHex } from "../types/index.ts";
import { hex, word, ZERO_WORD } from "../userop/abi.ts";
import type { GuardianState, WalletSnapshot } from "../wallet/state.ts";
import type { SigningOptions } from "./index.ts";

export const account = hex(Buffer.alloc(20, 1));
export const point = hex(Buffer.alloc(20, 2));
export const factory = hex(Buffer.alloc(20, 3));
export const keyId = hex(word(4));
export const zeroAddress = hex(Buffer.alloc(20));

export const gas: SigningOptions["gas"] = {
  verificationGasLimit: 3_500_000n, callGasLimit: 4_500_000n, preVerificationGas: 160_000n,
  maxPriorityFeePerGas: 1_000_000_000n, maxFeePerGas: 2_000_000_000n,
};

export function snapshot(mode: Mode, owner: RpcHex, hash: RpcHex, nonce: bigint, ready = true): WalletSnapshot {
  const guardians = [11, 12, 13].map((index): GuardianState => ({
    pkHash: hex(word(index)), algorithm: ML_DSA_44, configured: true, ecdsaAddress: zeroAddress,
    aCodeHash: hex(word(14)), tCodeHash: hex(word(15)),
  }));
  return {
    account, entryPoint: point, chainId: 31337n, blockHash: hex(word(nonce + 1n)), blockNumber: nonce + 1n,
    registry: { mode, ecdsaSigner: owner, keyId: ready ? keyId : ZERO_WORD, publicKeyHash: ready ? hash : ZERO_WORD,
      policyEpoch: nonce + 1n, keyVersion: ready ? 1n : 0n, paramSet: 0, ready },
    derivedKeyId: keyId, mldsaKeyFactory: factory, precomputedCodeHashes: { a: hex(word(16)), t: hex(word(17)) },
    guardianSetVersion: 3n, guardians: [guardians[0]!, guardians[1]!, guardians[2]!],
    nonce, deposit: 250n, ethBalance: 100n,
  };
}
