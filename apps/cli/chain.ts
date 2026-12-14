import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { BundlerClient, LoopbackRpcClient, RpcError, RpcTransportError, decodeRevert } from "../../packages/sdk/bundler/index.ts";
import type { OperationReceipt } from "../../packages/sdk/bundler/index.ts";
import { MigrationOrchestrator } from "../../packages/sdk/migration/index.ts";
import type { SignedMigrationStep, SigningOptions } from "../../packages/sdk/migration/index.ts";
import { PQCSignerClient } from "../../packages/sdk/signer/index.ts";
import { ML_DSA_44, Mode, Operation } from "../../packages/sdk/types/index.ts";
import type { PackedUserOperation, RpcHex, UserOpRequest } from "../../packages/sdk/types/index.ts";
import { addressWord, bigEndian, bytes, EMPTY, hex, quantity, rpcQuantity, selector, word, words, ZERO_WORD } from "../../packages/sdk/userop/abi.ts";
import { encodeManagementCall, encodeSignatureEnvelope, getUserOpHash, packGasBudget, signingDigest } from "../../packages/sdk/userop/index.ts";
import type { GasBudget } from "../../packages/sdk/userop/index.ts";
import { WalletStateReader } from "../../packages/sdk/wallet/index.ts";
import type { EcdsaSigner, WalletSnapshot } from "../../packages/sdk/wallet/index.ts";
import { address, CliError, hash, knownFactory, rememberFactory } from "./local.ts";
import type { Profile, StorageMode } from "./local.ts";

export const entryPoint = "0x0000000071727de22e5e9d8baf0edac6f37da032";
export const chainId = 31337n;
export const modeName = { [Mode.Legacy]: "LEGACY", [Mode.Hybrid]: "HYBRID", [Mode.PostQuantum]: "POST_QUANTUM" } as const;
const modeNumber = { A: 0n, B: 1n };
const timeout = 150_000;

export function calldata(signature: string, ...args: Buffer[]): RpcHex {
  return hex(Buffer.concat([selector(signature), ...args]));
}

const abiAddress = (response: unknown) => address(hex(words(response, 1)[0]!.subarray(12)));

const safeReason = (value: string) => value.replace(/(?:0x)?[a-f0-9]{64,}/giu, "[redacted hex]")
  .replace(/[\p{C}]/gu, " ").slice(0, 300);

export function networkError(error: unknown) {
  if (error instanceof RpcTransportError) return new CliError(error.code, error.message);
  if (!(error instanceof RpcError)) return error;
  const { code, entryPointCode, revert, originalMessage } = error.decoded;
  const inner = revert?.inner ?? revert;
  const reason = safeReason(inner?.signature ? `${inner.message}. ${originalMessage}` : originalMessage);
  return new CliError(entryPointCode ?? inner?.signature ?? String(code), reason, {
    rpcCode: code, rpcMethod: error.method, ...(inner?.signature && { revert: inner.signature }),
  });
}

export function transition(s: WalletSnapshot) {
  return {
    mode: modeName[s.registry.mode], policyEpoch: s.registry.policyEpoch,
    keyVersion: s.registry.keyVersion, guardianSetVersion: s.guardianSetVersion,
  };
}

export function publicStatus(s: WalletSnapshot) {
  const { registry, guardians, precomputedCodeHashes, account, chainId, entryPoint, blockNumber, nonce, deposit, ethBalance } = s;
  return {
    account, chainId, entryPoint, blockNumber, ...transition(s), ecdsaSigner: registry.ecdsaSigner,
    keyId: registry.keyId, pkHash: registry.publicKeyHash, ready: registry.ready, precomputedCodeHashes,
    guardians: guardians.map((g, index) => ({
      index, ...g, algorithmName: !g.configured ? "UNCONFIGURED" : g.algorithm === ML_DSA_44 ? "ML-DSA-44" : "ECDSA",
    })),
    pqGuardiansReady: guardians.every((g) => g.configured && g.algorithm === ML_DSA_44 &&
      g.pkHash !== ZERO_WORD && g.pkHash !== registry.publicKeyHash) &&
      new Set(guardians.map((g) => g.pkHash)).size === guardians.length,
    nonce, deposit, ethBalance,
  };
}

export class Chain {
  readonly rpc: LoopbackRpcClient;
  readonly bundler: BundlerClient;
  readonly wallet: WalletStateReader;

  constructor(rpc: string, bundler: string) {
    this.rpc = new LoopbackRpcClient(rpc, timeout);
    this.bundler = new BundlerClient(bundler, timeout);
    this.wallet = new WalletStateReader(this.rpc);
  }

  async assertLocal() {
    const [id, version, code] = await Promise.all([
      this.rpc.call("eth_chainId", []), this.rpc.call("web3_clientVersion", []),
      this.rpc.call("eth_getCode", [entryPoint, "latest"]),
    ]);
    if (quantity(id) !== chainId || typeof version !== "string" || !/^anvil\//iu.test(version) || code === EMPTY) {
      throw new CliError("LOCAL_ANVIL_REQUIRED", "Start local Anvil on chain 31337 with the EntryPoint v0.7 fixture.");
    }
  }

  async assertBundler() {
    if (!(await this.bundler.supportedEntryPoints()).includes(entryPoint)) {
      throw new CliError("ENTRYPOINT", "The local Bundler must support EntryPoint v0.7.");
    }
  }

  async read(account: RpcHex) {
    const read = async () => {
      const snapshot = await this.wallet.readSnapshot(account, entryPoint);
      if (snapshot.chainId !== chainId) throw new CliError("CHAIN_MISMATCH", "Expected local chain 31337.");
      return snapshot;
    };
    for (const retryDelay of [100, 400]) {
      try {
        return await read();
      } catch (error) {
        if (!(error instanceof RpcTransportError) || error.code !== "network") throw error;
        await delay(retryDelay);
      }
    }
    return read();
  }

  async call(to: RpcHex, signature: string, ...args: Buffer[]) {
    return this.rpc.call("eth_call", [{ to, data: calldata(signature, ...args) }, "latest"]);
  }

  async accountConfig(account: RpcHex) {
    const [mode, validator] = await Promise.all([
      this.call(account, "storageMode()"), this.call(account, "mldsaValidator()"),
    ]);
    const index = bigEndian(words(mode, 1)[0]!);
    if (index !== 0n && index !== 1n) throw new CliError("INVALID_MODE", "The account storage mode is unsupported.");
    return { storageMode: index === 0n ? "A" as const : "B" as const, validator: abiAddress(validator) };
  }

  async factoryConfig(factory: RpcHex, mode: StorageMode) {
    const [point, storage, validator] = await Promise.all([
      this.call(factory, "entryPoint()"), this.call(factory, "storageMode()"), this.call(factory, "mldsaValidator()"),
    ]);
    if (abiAddress(point) !== entryPoint || bigEndian(words(storage, 1)[0]!) !== modeNumber[mode]) {
      throw new CliError("FACTORY_MISMATCH", "The factory does not match EntryPoint and storage mode.");
    }
    return abiAddress(validator);
  }

  code(account: RpcHex) {
    return this.rpc.call("eth_getCode", [account, "latest"]);
  }

  /** Setup transactions use a disposable, unlocked Anvil address. Wallet authorization stays in the SDK. */
  async setupTx(to: RpcHex | undefined, data: RpcHex, value = 0n) {
    const from = hex(randomBytes(20));
    await this.rpc.call("anvil_setBalance", [from, rpcQuantity(20n * 10n ** 18n)]);
    await this.rpc.call("anvil_impersonateAccount", [from]);
    try {
      const txHash = hash(await this.rpc.call("eth_sendTransaction", [{
        from, ...(to && { to }), data, value: rpcQuantity(value), gas: rpcQuantity(12_000_000n),
      }]));
      for (let i = 0; i < 40; i++) {
        const receipt = await this.rpc.call("eth_getTransactionReceipt", [txHash]) as Record<string, unknown> | null;
        if (receipt) {
          if (quantity(receipt.status) !== 1n) throw new CliError("SETUP_REVERTED", "Anvil setup transaction reverted.", { txHash });
          return receipt;
        }
        await delay(250);
      }
      throw new CliError("SETUP_TIMEOUT", "Anvil setup receipt did not arrive.", { txHash });
    } finally {
      await this.rpc.call("anvil_stopImpersonatingAccount", [from]);
    }
  }

  async factory(mode: StorageMode, explicit?: RpcHex) {
    const existing = explicit ?? await knownFactory(mode);
    if (existing && (explicit || await this.code(existing) !== EMPTY)) {
      return { factory: existing, validator: await this.factoryConfig(existing, mode) };
    }
    const names = ["MLDSAKeyFactory", "MLDSAValidator", "AccountFactory"] as const;
    const artifacts = await Promise.all(names.map(async (name) => {
      try {
        const path = new URL(`../../contracts/out/${name}.sol/${name}.json`, import.meta.url);
        return bytes(JSON.parse(await readFile(path, "utf8")).bytecode.object);
      } catch {
        throw new CliError("MISSING_ARTIFACT", "Build the locked Foundry artifacts in contracts/out before creating accounts.");
      }
    }));
    const deploy = async (code: Buffer, ...args: Buffer[]) =>
      address((await this.setupTx(undefined, hex(Buffer.concat([code, ...args])))).contractAddress);
    const keyFactory = await deploy(artifacts[0]!);
    const validator = await deploy(artifacts[1]!, addressWord(keyFactory));
    const factory = await deploy(artifacts[2]!, addressWord(entryPoint), word(modeNumber[mode]), addressWord(validator), word(172800));
    await rememberFactory(mode, factory);
    return { factory, validator };
  }

  async missingAT(keyFactory: RpcHex, pkHash: RpcHex) {
    const locations = words(await this.call(keyFactory, "addressesOf(uint8,bytes32)", word(0), bytes(pkHash, 32)), 2);
    const parts = ["A", "T"] as const;
    const codes = await Promise.all(locations.map((location) => this.code(address(hex(location.subarray(12))))));
    return parts.filter((_, index) => codes[index] === EMPTY);
  }

  async submit(step: SignedMigrationStep) {
    let userOpHash: RpcHex;
    try {
      userOpHash = await this.bundler.sendUserOperation(step.userOperation, entryPoint);
    } catch (error) {
      throw networkError(error);
    }
    if (userOpHash !== step.userOpHash) throw new CliError("HASH_MISMATCH", "Bundler returned an unexpected UserOperation hash.");
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
      const receipt = await this.bundler.getUserOperationReceipt(userOpHash);
      if (receipt) {
        const summary = summarizeReceipt(receipt, step.snapshot);
        const after = await this.read(step.snapshot.account);
        const result = { ...summary, nonceAfter: after.nonce };
        if (!result.success) {
          const decoded = decodeRevert(receipt.reason);
          throw new CliError(decoded?.signature ?? "EXECUTION_REVERTED",
            decoded ? safeReason(decoded.message) : "The mined UserOperation reverted.", result);
        }
        return { receipt: result, before: transition(step.snapshot), after: transition(after), snapshot: after };
      }
      await delay(750);
    }
    throw new CliError("RECEIPT_TIMEOUT", "UserOperation receipt did not arrive.", { userOpHash });
  }

  orchestrator(profile: Profile, signer: PQCSignerClient) {
    return new MigrationOrchestrator({ readSnapshot: (account) => this.read(account) },
      signer, profile.account, profile.entryPoint);
  }
}

function summarizeReceipt(receipt: OperationReceipt, before: WalletSnapshot) {
  if (receipt.sender !== before.account || receipt.nonce !== before.nonce || receipt.entryPoint !== entryPoint) {
    throw new CliError("RECEIPT_MISMATCH", "Bundler receipt does not match the submitted operation.");
  }
  return {
    userOpHash: receipt.userOpHash, txHash: hash(receipt.receipt.transactionHash),
    blockNumber: quantity(receipt.receipt.blockNumber), success: receipt.success, actualGasUsed: receipt.actualGasUsed,
    mode: modeName[before.registry.mode], nonceBefore: before.nonce,
  };
}

export function gas(mode: Mode, operation: "execute" | "proof" | "prepare" = "execute"): GasBudget {
  return {
    // Phase 8 benchmark (docs/benchmark.md): guardian/rotate ("proof") sign
    // 3.0M verification / 3.3M call so dual-ML-DSA proposals stay inside the
    // ratio-0.5 selection target. Scope: no paymaster/initCode/aggregator,
    // EntryPoint v0.7, Prague gas schedule; re-measure if any of these change.
    verificationGasLimit: mode === Mode.Legacy ? 400_000n : operation === "proof" ? 3_000_000n : 4_000_000n,
    // Phase 5 measured registerA at about 5.5M. Leave room for the account's call
    // and Rundler's total transaction gas precheck even with PQ validation.
    callGasLimit: operation === "prepare" ? 6_500_000n : operation === "proof" ? 3_300_000n : 250_000n,
    preVerificationGas: operation === "execute" && mode === Mode.Legacy ? 100_000n : 275_000n,
    maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n,
  };
}

export function options(s: WalletSnapshot, p: Profile, ecdsa?: EcdsaSigner, operation?: "proof" | "prepare"): SigningOptions {
  return {
    gas: gas(s.registry.mode, operation),
    ...(ecdsa && { ecdsa }),
    ...(p.mldsaKeyHandle && { mldsaKeyHandle: p.mldsaKeyHandle }),
  };
}

export type ExecuteControl = "bad-signature" | "old-epoch" | "pq-downgrade" | "verification-500k";

/** The SDK exposes the encoding and signing primitives but no general EXECUTE builder. */
export async function executeStep(
  s: WalletSnapshot, to: RpcHex, value: bigint, p: Profile,
  signer?: PQCSignerClient, ecdsa?: EcdsaSigner, control?: ExecuteControl,
): Promise<SignedMigrationStep> {
  const mode = control === "pq-downgrade" ? Mode.Legacy : s.registry.mode;
  const keyId = mode === Mode.Legacy ? ZERO_WORD : s.registry.keyId;
  const policyEpoch = s.registry.policyEpoch - (control === "old-epoch" ? 1n : 0n);
  const budget = gas(s.registry.mode);
  if (control === "verification-500k") budget.verificationGasLimit = 500_000n;
  const userOperation: PackedUserOperation = {
    sender: s.account, nonce: s.nonce, initCode: EMPTY, paymasterAndData: EMPTY, signature: EMPTY,
    ...packGasBudget(budget),
    callData: encodeManagementCall({ expectedMode: mode, expectedKeyId: keyId, expectedEpoch: policyEpoch },
      { operation: Operation.Execute, to, value, data: EMPTY }),
  };
  const userOpHash = getUserOpHash(userOperation, s.entryPoint, s.chainId);
  const version = 1, validAfter = 0, validUntil = 0;
  const request: UserOpRequest = {
    operation: Operation.Execute, chainId: word(s.chainId).toString("hex"), account: s.account.slice(2),
    entryPoint: s.entryPoint.slice(2), userOpHash: userOpHash.slice(2), version, mode, keyId: keyId.slice(2),
    policyEpoch: word(policyEpoch).subarray(24).toString("hex"), validAfter, validUntil,
  };
  const digest = signingDigest(request);
  let ecdsaSignature = EMPTY, mldsaSignature = EMPTY;
  if (mode !== Mode.PostQuantum) {
    const expected = control === "pq-downgrade" ? p.ecdsaAddress : s.registry.ecdsaSigner;
    if (!ecdsa || ecdsa.address !== expected) throw new CliError("ECDSA_MISMATCH", "The account requires its local ECDSA signer.");
    const message = control === "bad-signature" ? Buffer.alloc(32) : digest;
    ecdsaSignature = hex(ecdsa.signDigest(message));
  }
  if (mode !== Mode.Legacy) {
    if (!s.registry.ready || s.registry.paramSet !== 0 || !signer || !p.mldsaKeyHandle ||
        hex((await signer.getKey(p.mldsaKeyHandle)).pkHash) !== s.registry.publicKeyHash) {
      throw new CliError("MLDSA_MISMATCH", "The local ML-DSA handle must match the ready on-chain key.");
    }
    mldsaSignature = hex((await signer.signUserOp(p.mldsaKeyHandle, request)).signature);
  }
  userOperation.signature = encodeSignatureEnvelope({
    version, mode, keyId, policyEpoch, validAfter, validUntil, ecdsaSignature, mldsaSignature,
  });
  return { userOperation, userOpHash, snapshot: s };
}
