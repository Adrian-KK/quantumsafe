import { isDeepStrictEqual } from "node:util";
import { decodeHex, keccak, pkHash } from "../signer/digest.ts";
import type { PQCSignerClient } from "../signer/index.ts";
import { ECDSA_SECP256K1, ML_DSA_44, Mode, Operation, PUBLIC_KEY_BYTES, SIGNATURE_BYTES } from "../types/index.ts";
import type { KeyHandle, PackedUserOperation, PopRequest, RpcHex, UserOpRequest } from "../types/index.ts";
import { bytes, dynamic, EMPTY, hex, selector, tuple, uint, word, ZERO_WORD } from "../userop/abi.ts";
import {
  encodeManagementCall, encodeSignatureEnvelope, getUserOpHash, packGasBudget, popDigest, signingDigest,
} from "../userop/index.ts";
import type { GasBudget, ManagementOperation, NewKeyMaterial } from "../userop/index.ts";
import { normalizeEcdsaSignature, recoverEcdsaAddress } from "../wallet/ecdsa.ts";
import type { EcdsaSigner } from "../wallet/ecdsa.ts";
import type { WalletSnapshot, WalletStateReader } from "../wallet/state.ts";

export type MigrationSigner = Pick<PQCSignerClient, "getKey" | "signPoP" | "signUserOp">;
export type MigrationStateReader = Pick<WalletStateReader, "readSnapshot">;

export type ReplacementKey =
  | { algorithm: typeof ML_DSA_44; keyHandle: KeyHandle }
  | { algorithm: typeof ECDSA_SECP256K1; signer: EcdsaSigner };

export interface SigningOptions {
  gas: GasBudget;
  ecdsa?: EcdsaSigner;
  mldsaKeyHandle?: KeyHandle;
  validAfter?: number;
  validUntil?: number;
}

export interface SignedMigrationStep {
  userOperation: PackedUserOperation;
  userOpHash: RpcHex;
  snapshot: WalletSnapshot;
}

function fixedHex(value: bigint, size: number) {
  return word(value, size * 8).subarray(32 - size).toString("hex");
}

function raw(value: RpcHex, size: number) {
  return bytes(value, size).toString("hex");
}

function digestContext(snapshot: WalletSnapshot) {
  return {
    chainId: fixedHex(snapshot.chainId, 32), account: raw(snapshot.account, 20),
    policyEpoch: fixedHex(snapshot.registry.policyEpoch, 8),
  };
}

function signerProof(signer: EcdsaSigner, expected: RpcHex, digest: Uint8Array): RpcHex {
  if (hex(bytes(signer.address, 20)) !== expected) throw new TypeError("ECDSA signer address does not match the account or replacement key");
  const proof = normalizeEcdsaSignature(signer.signDigest(digest));
  if (recoverEcdsaAddress(digest, proof) !== expected) throw new TypeError("ECDSA signature does not match the expected address");
  return hex(proof);
}

function matchingDigest(result: { digest: Uint8Array; signature: Uint8Array }, expected: Uint8Array): RpcHex {
  if (!Buffer.from(result.digest).equals(expected) || result.signature.length !== SIGNATURE_BYTES) {
    throw new TypeError("ML-DSA service returned a mismatched digest or signature length");
  }
  return hex(result.signature);
}

function hasReadyKey(snapshot: WalletSnapshot) {
  const { ready, keyVersion, keyId, publicKeyHash, paramSet } = snapshot.registry;
  if (!ready || keyVersion === 0n || keyId === ZERO_WORD || publicKeyHash === ZERO_WORD || paramSet !== 0) {
    throw new Error("The account has no ready ML-DSA key");
  }
}

function signingState(snapshot: WalletSnapshot) {
  const { account, entryPoint, chainId, registry, guardianSetVersion, guardians, nonce,
    derivedKeyId, mldsaKeyFactory, precomputedCodeHashes } = snapshot;
  return { account, entryPoint, chainId, registry, guardianSetVersion, guardians, nonce,
    derivedKeyId, mldsaKeyFactory, precomputedCodeHashes };
}

/** Permissionless public preparation, usable before the wallet can sign again. */
export function encodeRegisterAT(part: "A" | "T", material: RpcHex) {
  if (part !== "A" && part !== "T") throw new TypeError("Expected preparation part A or T");
  return hex(Buffer.concat([
    selector(part === "A" ? "registerA(uint8,bytes)" : "registerT(uint8,bytes)"),
    tuple(word(0), dynamic(bytes(material, PUBLIC_KEY_BYTES))),
  ]));
}

export class MigrationOrchestrator {
  readonly #wallet: MigrationStateReader;
  readonly #signer: MigrationSigner;
  readonly #account: RpcHex;
  readonly #entryPoint: RpcHex;
  readonly #nonceKey: bigint;

  constructor(wallet: MigrationStateReader, signer: MigrationSigner, account: RpcHex, entryPoint: RpcHex, nonceKey = 0n) {
    this.#wallet = wallet;
    this.#signer = signer;
    this.#account = hex(bytes(account, 20));
    this.#entryPoint = hex(bytes(entryPoint, 20));
    this.#nonceKey = uint(nonceKey, 192);
  }

  async #snapshot(): Promise<WalletSnapshot> {
    const state = await this.#wallet.readSnapshot(this.#account, this.#entryPoint, this.#nonceKey);
    if (state.account !== this.#account || state.entryPoint !== this.#entryPoint) {
      throw new Error("Wallet snapshot does not match this account and EntryPoint");
    }
    return state;
  }

  async #fresh(basedOn: WalletSnapshot): Promise<WalletSnapshot> {
    const latest = await this.#snapshot();
    if (latest.blockNumber < basedOn.blockNumber || !isDeepStrictEqual(signingState(latest), signingState(basedOn))) {
      throw new Error("On-chain signing state changed during preparation. Rebuild the operation.");
    }
    return latest;
  }

  async #key(handle: KeyHandle) {
    decodeHex(handle, 16);
    const key = await this.#signer.getKey(handle);
    const material = Buffer.from(key.publicKey);
    const hash = pkHash(material);
    if (key.keyHandle !== handle || key.algorithm !== ML_DSA_44 || !hash.equals(key.pkHash)) {
      throw new TypeError("The signing service returned inconsistent key metadata");
    }
    return { material: hex(material), hash: hex(hash) };
  }

  async #proof(
    basedOn: WalletSnapshot, operation: PopRequest["operation"], key: ReplacementKey,
    target: RpcHex, version: bigint, expectedHash?: RpcHex,
  ): Promise<NewKeyMaterial> {
    const { material, hash } = key.algorithm === ML_DSA_44
      ? await this.#key(key.keyHandle)
      : { material: hex(bytes(key.signer.address, 20)), hash: hex(keccak(bytes(key.signer.address, 20))) };
    if (expectedHash !== undefined && hash !== expectedHash) throw new TypeError("The proof key does not match the registered key");
    const snapshot = await this.#fresh(basedOn);
    const request: PopRequest = {
      ...digestContext(snapshot), operation, pkHash: raw(hash, 32),
      targetKeyId: raw(target, 32), targetKeyVersion: fixedHex(version, 8),
    };
    const digest = popDigest(request);
    const proof = key.algorithm === ML_DSA_44
      ? matchingDigest(await this.#signer.signPoP(key.keyHandle, request), digest)
      : signerProof(key.signer, material, digest);
    return { newAlgorithm: key.algorithm, newKeyHash: hash, newKeyMaterial: material, newKeyPoP: proof };
  }

  async #build(
    options: SigningOptions, prepare: (snapshot: WalletSnapshot) => ManagementOperation | Promise<ManagementOperation>,
  ): Promise<SignedMigrationStep> {
    const initial = await this.#snapshot();
    const gas = packGasBudget(options.gas);
    const { ecdsa, mldsaKeyHandle, validAfter = 0, validUntil = 0 } = options;
    uint(validAfter, 48);
    uint(validUntil, 48);
    if (validUntil !== 0 && validAfter > validUntil) throw new TypeError("Invalid signature validity window");
    const mode = initial.registry.mode;
    if (mode !== Mode.PostQuantum && !ecdsa) throw new TypeError("An ECDSA authorizer is required");
    if (mode !== Mode.Legacy) {
      hasReadyKey(initial);
      if (!mldsaKeyHandle || (await this.#key(mldsaKeyHandle)).hash !== initial.registry.publicKeyHash) {
        throw new TypeError("The active ML-DSA key handle does not match the account");
      }
    }
    const operation = await prepare(initial);
    const snapshot = await this.#fresh(initial);
    const keyId = mode === Mode.Legacy ? ZERO_WORD : snapshot.registry.keyId;
    const callData = encodeManagementCall({
      expectedMode: mode, expectedKeyId: keyId, expectedEpoch: snapshot.registry.policyEpoch,
    }, operation);
    const unsigned: PackedUserOperation = {
      sender: snapshot.account, nonce: snapshot.nonce, initCode: EMPTY, callData, paymasterAndData: EMPTY,
      signature: EMPTY, ...gas,
    };
    const userOpHash = getUserOpHash(unsigned, snapshot.entryPoint, snapshot.chainId);
    const authorization: UserOpRequest = {
      ...digestContext(snapshot), operation: operation.operation, entryPoint: raw(snapshot.entryPoint, 20),
      userOpHash: raw(userOpHash, 32), version: 1, mode, keyId: raw(keyId, 32), validAfter, validUntil,
    };
    const digest = signingDigest(authorization);
    const ecdsaSignature = mode === Mode.PostQuantum ? EMPTY : signerProof(ecdsa!, snapshot.registry.ecdsaSigner, digest);
    const mldsaSignature = mode === Mode.Legacy
      ? EMPTY : matchingDigest(await this.#signer.signUserOp(mldsaKeyHandle!, authorization), digest);
    const signature = encodeSignatureEnvelope({
      version: 1, mode, keyId, policyEpoch: snapshot.registry.policyEpoch, validAfter, validUntil,
      ecdsaSignature, mldsaSignature,
    });
    return { userOperation: { ...unsigned, signature }, userOpHash, snapshot };
  }

  /** Prepare A and T with separate EXECUTE operations. Submit and confirm one before building the other. */
  prepareAT(part: "A" | "T", handle: KeyHandle, options: SigningOptions): Promise<SignedMigrationStep> {
    return this.#build(options, async (snapshot) => {
      const { material } = await this.#key(handle);
      const data = encodeRegisterAT(part, material);
      return { operation: Operation.Execute, to: snapshot.mldsaKeyFactory, value: 0n, data };
    });
  }

  registerCandidate(handle: KeyHandle, options: SigningOptions): Promise<SignedMigrationStep> {
    return this.#build(options, async (snapshot) => {
      if (snapshot.registry.mode !== Mode.Legacy) throw new Error("Candidates are registered in Legacy mode");
      const candidateKeyId = snapshot.derivedKeyId;
      const expectedCandidateVersion = snapshot.registry.keyVersion;
      const fields = await this.#proof(snapshot, Operation.Register, { algorithm: ML_DSA_44, keyHandle: handle },
        candidateKeyId, expectedCandidateVersion);
      return { operation: Operation.Register, candidateKeyId, expectedCandidateVersion, ...fields,
        newPublicKey: fields.newKeyMaterial };
    });
  }

  migrateLegacyToHybrid(handle: KeyHandle, options: SigningOptions): Promise<SignedMigrationStep> {
    return this.#migrate(Mode.Legacy, Mode.Hybrid, options, handle);
  }

  migrateHybridToPQ(options: SigningOptions): Promise<SignedMigrationStep> {
    return this.#migrate(Mode.Hybrid, Mode.PostQuantum, options);
  }

  #migrate(fromMode: Mode, toMode: Mode, options: SigningOptions, handle?: KeyHandle): Promise<SignedMigrationStep> {
    return this.#build(options, async (snapshot) => {
      if (snapshot.registry.mode !== fromMode) throw new Error("The account is not in the source migration mode");
      hasReadyKey(snapshot);
      const { keyId: targetKeyId, keyVersion: targetKeyVersion, publicKeyHash: targetKeyHash } = snapshot.registry;
      const { guardianSetVersion } = snapshot;
      if (fromMode === Mode.Hybrid) {
        const hashes = snapshot.guardians.map((guardian) => guardian.pkHash);
        if (guardianSetVersion === 0n || snapshot.guardians.some((guardian) =>
          !guardian.configured || guardian.algorithm !== ML_DSA_44 || guardian.pkHash === ZERO_WORD ||
          guardian.pkHash === targetKeyHash) || new Set(hashes).size !== 3) {
          throw new Error("Three distinct ML-DSA guardians are required before PQ migration");
        }
      }
      const newKeyPoP = handle === undefined ? EMPTY : (await this.#proof(snapshot, Operation.Migrate,
        { algorithm: ML_DSA_44, keyHandle: handle }, targetKeyId, targetKeyVersion, targetKeyHash)).newKeyPoP;
      return { operation: Operation.Migrate, fromMode, toMode, targetKeyId, targetKeyVersion, targetKeyHash,
        guardianSetVersion, newKeyPoP };
    });
  }

  configureGuardian(guardianIndex: number, key: ReplacementKey, options: SigningOptions): Promise<SignedMigrationStep> {
    return this.#build(options, async (snapshot) => {
      if (uint(guardianIndex, 8) >= 3n) throw new RangeError("Guardian index must be 0, 1 or 2");
      if (snapshot.registry.mode === Mode.PostQuantum && key.algorithm !== ML_DSA_44) {
        throw new Error("PQ mode requires ML-DSA guardians");
      }
      const expectedGuardianSetVersion = snapshot.guardianSetVersion;
      const fields = await this.#proof(snapshot, Operation.GuardianConfig, key, hex(word(guardianIndex)),
        expectedGuardianSetVersion);
      return { operation: Operation.GuardianConfig, guardianIndex, expectedGuardianSetVersion, ...fields };
    });
  }

  rotateKey(key: ReplacementKey, options: SigningOptions): Promise<SignedMigrationStep> {
    return this.#build(options, async (snapshot) => {
      const { mode, publicKeyHash, keyId, ecdsaSigner, keyVersion: expectedPQKeyVersion } = snapshot.registry;
      const pq = key.algorithm === ML_DSA_44;
      if ((mode === Mode.Legacy && pq) || (mode === Mode.PostQuantum && !pq)) {
        throw new Error("This key slot cannot be rotated in the current account mode");
      }
      const targetSlot = pq ? 2 : 1;
      const currentKeyHash = pq ? publicKeyHash : hex(keccak(bytes(ecdsaSigner, 20)));
      const fields = await this.#proof(snapshot, Operation.Rotate, key, pq ? keyId : ZERO_WORD, expectedPQKeyVersion);
      return { operation: Operation.Rotate, targetSlot, currentKeyHash, expectedPQKeyVersion, ...fields };
    });
  }
}
