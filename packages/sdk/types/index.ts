export const ML_DSA_44 = 0x0101;
export const ECDSA_SECP256K1 = 0x0001;
export const PUBLIC_KEY_BYTES = 1312;
export const EXPANDED_SECRET_KEY_BYTES = 2560;
export const SIGNATURE_BYTES = 2420;

export const Operation = { Execute: 0, Register: 1, Migrate: 2, Rotate: 3, GuardianConfig: 4, RecoveryCancel: 5 } as const;
export type Operation = (typeof Operation)[keyof typeof Operation];
export const Mode = { Legacy: 1, Hybrid: 2, PostQuantum: 3 } as const;
export type Mode = (typeof Mode)[keyof typeof Mode];

/** Fixed-width, lowercase hexadecimal without a 0x prefix. */
export type Hex = string;
export type KeyHandle = Hex;

/** 0x-prefixed Ethereum RPC bytes or quantity, validated at the SDK boundary. */
export type RpcHex = `0x${string}`;

export interface PackedUserOperation {
  sender: RpcHex;
  nonce: bigint;
  initCode: RpcHex;
  callData: RpcHex;
  accountGasLimits: RpcHex;
  preVerificationGas: bigint;
  gasFees: RpcHex;
  paymasterAndData: RpcHex;
  signature: RpcHex;
}

export interface RpcUserOperation {
  sender: RpcHex;
  nonce: RpcHex;
  factory?: RpcHex;
  factoryData?: RpcHex;
  callData: RpcHex;
  callGasLimit: RpcHex;
  verificationGasLimit: RpcHex;
  preVerificationGas: RpcHex;
  maxFeePerGas: RpcHex;
  maxPriorityFeePerGas: RpcHex;
  paymaster?: RpcHex;
  paymasterVerificationGasLimit?: RpcHex;
  paymasterPostOpGasLimit?: RpcHex;
  paymasterData?: RpcHex;
  signature: RpcHex;
}

export interface UserOpRequest {
  operation: Operation;
  chainId: Hex;
  account: Hex;
  entryPoint: Hex;
  userOpHash: Hex;
  version: 1;
  mode: Mode;
  keyId: Hex;
  policyEpoch: Hex;
  validAfter: number;
  validUntil: number;
}

export interface PopRequest {
  operation: Exclude<Operation, 0 | 5>;
  chainId: Hex;
  account: Hex;
  pkHash: Hex;
  targetKeyId: Hex;
  targetKeyVersion: Hex;
  policyEpoch: Hex;
}

export interface KeyInfo {
  keyHandle: KeyHandle;
  publicKey: Uint8Array;
  pkHash: Uint8Array;
  algorithm: typeof ML_DSA_44;
}

export type UserOpConfirmation =
  Omit<UserOpRequest, "operation"> & { operation: string };
export type PopConfirmation = Omit<PopRequest, "operation"> & { operation: string };

export interface SignatureResult<Confirmation> {
  digest: Uint8Array;
  signature: Uint8Array;
  confirmation: Confirmation;
}
