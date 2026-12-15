import { setTimeout as delay } from "node:timers/promises";
import { object } from "../../packages/sdk/bundler/errors.ts";
import { RpcError } from "../../packages/sdk/bundler/transport.ts";
import type { RpcClient } from "../../packages/sdk/bundler/transport.ts";
import {
  decodeRecoveryState, encodeApprovePQRecovery, encodeApproveRecoveryCancellation,
  encodeExpireRecovery, encodeFinalizePQRecovery, encodeRecoveryState,
  recoveryCancelDigest, recoveryContext, recoveryDigest,
} from "../../packages/sdk/recovery/index.ts";
import type { RecoveryRequest, RecoveryCancelRequest } from "../../packages/sdk/recovery/index.ts";
import type { RpcHex } from "../../packages/sdk/types/index.ts";
import { bigEndian, bytes, hex, quantity, rpcQuantity, selector, uint, ZERO_WORD } from "../../packages/sdk/userop/abi.ts";
import type { gasAccount } from "./gas.ts";

export class RelayError extends Error {
  readonly status: number;
  readonly details: object;
  constructor(status: number, code: string, details: object = {}) {
    super(code);
    this.status = status;
    this.details = details;
  }
}

const routes = {
  approve: ["account", "request", "guardianIndex", "proof"],
  finalize: ["account", "request", "newKeyMaterial", "newKeyPoP"],
  cancel: ["account", "cancelRequest", "guardianIndex", "proof"],
  expire: ["account", "request"],
};
type Action = keyof typeof routes;

function prepare(action: Action, value: unknown) {
  const body = object(value);
  const allowed = routes[action];
  if (!body || Object.keys(body).length !== allowed.length || !allowed.every(k => Object.hasOwn(body, k))) {
    throw new RelayError(400, "invalid_fields");
  }
  // Encoders validate all nested fields, including exact object keys, before any RPC.
  const r = body.request as RecoveryRequest;
  const c = body.cancelRequest as RecoveryCancelRequest;
  const index = body.guardianIndex as number;
  const proof = body.proof as RpcHex;
  const account = hex(bytes(body.account, 20));
  let data: RpcHex;
  switch (action) {
    case "approve": data = encodeApprovePQRecovery(r, index, proof); break;
    case "finalize": data = encodeFinalizePQRecovery(r, body.newKeyMaterial as RpcHex, body.newKeyPoP as RpcHex); break;
    case "cancel": data = encodeApproveRecoveryCancellation(c, index, proof); break;
    case "expire": data = encodeExpireRecovery(r); break;
  }
  // Both validated request types are flat. Proofs and replacement bytes are not part of the digest.
  const request = action === "cancel" ? c : r;
  const canonical = JSON.stringify(request, Object.keys(request).sort());
  const flightKey = [account, action, canonical, index].join("/");
  return { account, data, index, flightKey, digest(chainId: bigint, entryPoint: RpcHex) {
    const context = recoveryContext({ chainId, account, entryPoint });
    return hex(action === "cancel" ? recoveryCancelDigest(context, c) : recoveryDigest(context, r));
  } };
}

interface Submission {
  txHash?: RpcHex;
  result?: { txHash: RpcHex; status: "success" | "reverted"; recoveryState: Awaited<ReturnType<typeof state>> };
}

async function state(rpc: RpcClient, account: RpcHex, block = "latest") {
  const raw = await rpc.call("eth_call", [{ to: account, data: encodeRecoveryState() }, block]);
  const s = decodeRecoveryState(raw);
  return { ...s, recoveryNonce: s.recoveryNonce.toString(16).padStart(16, "0") };
}

export interface Options {
  rpc: RpcClient;
  gas: ReturnType<typeof gasAccount>;
  gasLimit: bigint;
  allow: ReadonlySet<RpcHex>;
}

export function createRelay({ rpc, gas, gasLimit, allow }: Options) {
  const queues = new Map<RpcHex, Promise<void>>();
  const inFlight = new Map<string, ReturnType<typeof submit>>();
  const submissions = new Map<string, Submission>();
  const limit = 1024;
  function reserve(key: string) {
    // No await between checking capacity and reserving a slot across accounts.
    submissions.delete(key);
    if (submissions.size >= limit) {
      for (const [oldest, record] of submissions) {
        if (record.result) {
          submissions.delete(oldest);
          break;
        }
      }
      if (submissions.size >= limit) throw new RelayError(503, "submission_capacity");
    }
    const record: Submission = {};
    submissions.set(key, record);
    return record;
  }
  const check = (account: RpcHex) => {
    if (allow.size && !allow.has(account)) throw new RelayError(403, "account_forbidden");
  };

  async function status(value: string) {
    let account;
    try { account = hex(bytes(value, 20)); } catch { throw new RelayError(400, "invalid_account"); }
    check(account);
    const block = object(await rpc.call("eth_getBlockByNumber", ["latest", false]));
    const now = quantity(block?.timestamp);
    const recoveryState = await state(rpc, account, rpcQuantity(quantity(block?.number)));
    const phase = recoveryState.queuedDigest === ZERO_WORD ? "idle"
      : now > recoveryState.queuedValidUntil ? "expired"
      : now >= recoveryState.executeAfter ? "ready" : "queued";
    return { recoveryState, phase };
  }

  async function settle(key: string, record: Submission, account: RpcHex) {
    if (record.result) return record.result;
    const { txHash } = record;
    if (!txHash) throw new RelayError(502, "broadcast_unknown");
    let status: "success" | "reverted" | undefined;
    try {
      for (let i = 0; i < 60; ++i) {
        const receipt = await rpc.call("eth_getTransactionReceipt", [txHash]);
        if (receipt !== null) {
          const found = object(receipt);
          if (hex(bytes(found?.transactionHash, 32)) !== txHash) throw new Error();
          status = quantity(found?.status, 1) === 1n ? "success" : "reverted";
          break;
        }
        await delay(500);
      }
      if (status) {
        record.result = { txHash, status, recoveryState: await state(rpc, account) };
        // Order eviction by first settlement, including resumed receipts.
        if (submissions.get(key) === record) {
          submissions.delete(key);
          submissions.set(key, record);
        }
        return record.result;
      }
    } catch {
      throw new RelayError(502, "refresh_failed", { txHash, status: status ?? "unknown" });
    }
    throw new RelayError(504, "receipt_timeout", { txHash, status: "pending" });
  }

  async function submit(action: Action, input: ReturnType<typeof prepare>) {
    const { account, data, index } = input;
    const chainId = quantity(await rpc.call("eth_chainId", []));
    const ep = bytes(await rpc.call("eth_call", [{ to: account, data: hex(selector("entryPoint()")) }, "latest"]), 32);
    uint(bigEndian(ep), 160);
    const digest = input.digest(chainId, hex(ep.subarray(12)));
    const key = [account, action, digest, index].join("/");
    const existing = submissions.get(key);
    // Per-account serialization ensures a hashless entry here is an uncertain
    // broadcast. Explicit retries of that or a mined revert must simulate anew.
    if (existing?.txHash && existing.result?.status !== "reverted") return settle(key, existing, account);
    const tx = { from: gas.address, to: account, data, gas: rpcQuantity(gasLimit) };
    try {
      if (await rpc.call("eth_call", [tx, "latest"]) !== "0x") throw new RelayError(502, "invalid_simulation");
    } catch (error) {
      if (!(error instanceof RpcError)) throw error;
      if (existing && !existing.txHash && !existing.result && submissions.get(key) === existing) {
        submissions.delete(key);
      }
      const revert = error.decoded.revert;
      throw new RelayError(409, "simulation_failed", {
        contractError: (revert?.inner ?? revert)?.signature?.split("(")[0], rpcCode: error.code,
      });
    }
    const record = reserve(key);
    try {
      record.txHash = hex(bytes(await gas.send(rpc, tx, chainId), 32));
    } catch (error) {
      if (error instanceof RpcError) {
        submissions.delete(key);
        throw new RelayError(502, "broadcast_rejected");
      }
      // A lost response may mean the node already accepted the transaction.
      throw new RelayError(502, "broadcast_unknown");
    }
    return settle(key, record, account);
  }

  function mutate(route: string, value: unknown) {
    if (!Object.hasOwn(routes, route)) throw new RelayError(404, "not_found");
    const action = route as Action;
    let input;
    try { input = prepare(action, value); } catch { throw new RelayError(400, "invalid_fields"); }
    const { account, flightKey } = input;
    check(account);
    const pending = inFlight.get(flightKey);
    if (pending) return pending;
    const result = (queues.get(account) ?? Promise.resolve())
      .then(() => submit(action, input))
      .finally(() => { if (inFlight.get(flightKey) === result) inFlight.delete(flightKey); });
    inFlight.set(flightKey, result);
    const tail = result.then(() => {}, () => {});
    queues.set(account, tail);
    void tail.then(() => { if (queues.get(account) === tail) queues.delete(account); });
    return result;
  }
  return { status, mutate, drain: () => Promise.all(queues.values()) };
}
