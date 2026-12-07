import { LoopbackRpcClient } from "../bundler/transport.ts";
import type { RpcClient } from "../bundler/transport.ts";
import { object } from "../bundler/errors.ts";
import { Mode } from "../types/index.ts";
import type { RpcHex } from "../types/index.ts";
import { addressWord, bigEndian, bytes, hex, quantity, selector, uint, word, words } from "../userop/abi.ts";

export interface RegistryState {
  ecdsaSigner: RpcHex;
  mode: Mode;
  policyEpoch: bigint;
  keyId: RpcHex;
  publicKeyHash: RpcHex;
  keyVersion: bigint;
  paramSet: number;
  ready: boolean;
}

export interface GuardianState {
  pkHash: RpcHex;
  algorithm: number;
  configured: boolean;
  ecdsaAddress: RpcHex;
  aCodeHash: RpcHex;
  tCodeHash: RpcHex;
}

export interface WalletSnapshot {
  account: RpcHex;
  entryPoint: RpcHex;
  chainId: bigint;
  blockHash: RpcHex;
  blockNumber: bigint;
  registry: RegistryState;
  precomputedCodeHashes: { a: RpcHex; t: RpcHex };
  derivedKeyId: RpcHex;
  mldsaKeyFactory: RpcHex;
  guardianSetVersion: bigint;
  guardians: readonly [GuardianState, GuardianState, GuardianState];
  nonce: bigint;
  deposit: bigint;
  ethBalance: bigint;
}

function abiAddress(input: Buffer): RpcHex {
  uint(bigEndian(input), 160);
  return hex(input.subarray(12));
}

function integer(input: Buffer, bits = 256): bigint {
  return uint(bigEndian(input), bits);
}

function bool(input: Buffer): boolean {
  return integer(input, 1) === 1n;
}

function registry(response: unknown): RegistryState {
  const fields = words(response, 8);
  const mode = Number(integer(fields[1]!, 8));
  if (mode !== Mode.Legacy && mode !== Mode.Hybrid && mode !== Mode.PostQuantum) {
    throw new TypeError("Unsupported on-chain account mode");
  }
  return {
    ecdsaSigner: abiAddress(fields[0]!), mode, policyEpoch: integer(fields[2]!, 64), keyId: hex(fields[3]!),
    publicKeyHash: hex(fields[4]!), keyVersion: integer(fields[5]!, 64), paramSet: Number(integer(fields[6]!, 8)),
    ready: bool(fields[7]!),
  };
}

function guardian(response: unknown): GuardianState {
  const fields = words(response, 6);
  return {
    pkHash: hex(fields[0]!), algorithm: Number(integer(fields[1]!, 16)), configured: bool(fields[2]!),
    ecdsaAddress: abiAddress(fields[3]!), aCodeHash: hex(fields[4]!), tCodeHash: hex(fields[5]!),
  };
}

export class WalletStateReader {
  readonly #rpc: RpcClient;

  constructor(rpc: string | RpcClient) {
    this.#rpc = typeof rpc === "string" ? new LoopbackRpcClient(rpc) : rpc;
  }

  /** Every invocation reads the chain head and pins all component reads to that block. */
  async readSnapshot(account: RpcHex, entryPoint: RpcHex, nonceKey = 0n): Promise<WalletSnapshot> {
    account = hex(bytes(account, 20));
    entryPoint = hex(bytes(entryPoint, 20));
    const keyWord = word(nonceKey, 192);
    const [head, chain] = await Promise.all([
      this.#rpc.call("eth_getBlockByNumber", ["latest", false]), this.#rpc.call("eth_chainId", []),
    ]);
    const block = object(head);
    const blockHash = hex(bytes(block?.hash, 32));
    const blockNumber = quantity(block?.number);
    const chainId = quantity(chain);
    const at = { blockHash, requireCanonical: true };
    const call = (to: RpcHex, signature: string, ...args: Buffer[]) =>
      this.#rpc.call("eth_call", [{ to, data: hex(Buffer.concat([selector(signature), ...args])) }, at]);
    const readAddress = async (to: RpcHex, signature: string) => abiAddress(words(await call(to, signature), 1)[0]!);
    const [state, hashes, keyId, set, zero, one, two, nonce, deposit, balance, factory, configuredEntryPoint] =
      await Promise.all([
        call(account, "registryState()"),
        call(account, "precomputedCodeHashes()"),
        call(account, "derivedKeyId()"),
        call(account, "guardianSetVersion()"),
        call(account, "guardianState(uint8)", word(0)),
        call(account, "guardianState(uint8)", word(1)),
        call(account, "guardianState(uint8)", word(2)),
        call(entryPoint, "getNonce(address,uint192)", addressWord(account), keyWord),
        call(entryPoint, "balanceOf(address)", addressWord(account)),
        this.#rpc.call("eth_getBalance", [account, at]),
        readAddress(account, "mldsaValidator()").then((validator) => readAddress(validator, "mldsaKeyFactory()")),
        readAddress(account, "entryPoint()"),
      ]);
    if (configuredEntryPoint !== entryPoint) throw new TypeError("EntryPoint does not match the account");
    const [a, t] = words(hashes, 2);
    return {
      account, entryPoint, chainId, blockHash, blockNumber,
      registry: registry(state), precomputedCodeHashes: { a: hex(a!), t: hex(t!) },
      derivedKeyId: hex(bytes(keyId, 32)), mldsaKeyFactory: factory,
      guardianSetVersion: integer(words(set, 1)[0]!, 64), guardians: [guardian(zero), guardian(one), guardian(two)],
      nonce: integer(words(nonce, 1)[0]!), deposit: integer(words(deposit, 1)[0]!), ethBalance: quantity(balance),
    };
  }
}
