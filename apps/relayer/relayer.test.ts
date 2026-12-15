import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { decodeBundlerError } from "../../packages/sdk/bundler/errors.ts";
import { RpcError } from "../../packages/sdk/bundler/transport.ts";
import { keccak } from "../../packages/sdk/signer/digest.ts";
import { hex, rpcQuantity, selector, word } from "../../packages/sdk/userop/abi.ts";
import { configuration, createRelayer } from "./index.ts";
import { createRelay } from "./relay.ts";
import { gasAccount } from "./gas.ts";
import type { Transaction } from "./gas.ts";

const vectors = JSON.parse(readFileSync(new URL(
  "../../contracts/test/fixtures/phase9-recovery-digests.json", import.meta.url), "utf8"));
const account = hex(Buffer.alloc(20, 1));
const other = hex(Buffer.alloc(20, 2));
const from = hex(Buffer.alloc(20, 3));
const proof = hex(Buffer.alloc(2420, 7));
const request = vectors[0].request;
const vote = { account, request, guardianIndex: 0, proof };
const pqFinish = { account, request: { ...request, newKeyHash: keccak(Buffer.alloc(1312)).toString("hex") },
  newKeyMaterial: hex(Buffer.alloc(1312)), newKeyPoP: proof };

class FakeRpc {
  calls: string[] = [];
  simulations: Transaction[] = [];
  sent: unknown[] = [];
  revert = false;
  mined = true;
  queue = true;
  time = 100n;
  active = 0;
  maxActive = 0;
  loseReceipt = false;
  loseBroadcast = false;
  latency = 20;
  async call(method: string, params: readonly unknown[]): Promise<unknown> {
    this.calls.push(method);
    switch (method) {
      case "eth_chainId": return "0x7a69";
      case "eth_getBlockByNumber": return { number: "0x2", timestamp: rpcQuantity(this.time) };
      case "eth_getTransactionCount": return "0x0";
      case "eth_gasPrice": return "0x3b9aca00";
      case "eth_call": {
        const tx = params[0] as Transaction;
        if (tx.data === "0xb0d691fe") return hex(word(4103));
        if (tx.data === "0xba868983") {
          assert.equal(params[1], this.sent.length ? "latest" : "0x2");
          return hex(Buffer.concat([word(5), word(this.queue ? 9 : 0),
            word(this.queue ? 100 : 0), word(this.queue ? 200 : 0)]));
        }
        this.simulations.push(tx);
        if (this.revert) throw new RpcError(method, decodeBundlerError({
          code: 3, message: "reverted", data: hex(selector("RecoveryTooEarly()")),
        }));
        this.maxActive = Math.max(this.maxActive, ++this.active);
        return "0x";
      }
      case "eth_sendTransaction":
      case "eth_sendRawTransaction":
        this.sent.push(params[0]);
        if (this.loseBroadcast) throw new Error("network");
        return hex(word(this.sent.length));
      case "eth_getTransactionReceipt":
        if (this.loseReceipt) { this.loseReceipt = false; throw new Error("network"); }
        if (this.latency) await delay(this.latency);
        --this.active;
        return { transactionHash: params[0], status: this.mined ? "0x1" : "0x0" };
      default: throw new Error("Unknown RPC method");
    }
  }
}

async function setup(t: TestContext, restricted = false, localKey = false) {
  const rpc = new FakeRpc();
  const gas = localKey ? gasAccount(undefined, hex(randomBytes(32))) : gasAccount(from, undefined);
  const app = createRelayer({ rpc, gas, gasLimit: 4500000n, allow: new Set(restricted ? [account] : []) });
  const url = "http://127.0.0.1:" + await app.listen(0) + "/recovery/";
  t.after(() => app.stop());
  async function call(path: string, body?: object, headers: Record<string, string> = {}) {
    const response = await fetch(url + path, {
      headers: { "x-qs-token": app.token, "content-type": "application/json", ...headers },
      ...(body && { method: "POST", body: JSON.stringify(body) }),
    });
    return { http: response.status, body: await response.json() };
  }
  return { rpc, call };
}

test("failed simulation returns decoded contract error, sends nothing and permits retry", async t => {
  const { rpc, call } = await setup(t);
  rpc.revert = true;
  const response = await call("approve", vote);
  assert.equal(response.http, 409);
  assert.equal(response.body.error.contractError, "RecoveryTooEarly");
  assert.equal(rpc.sent.length, 0);
  rpc.revert = false;
  assert.equal((await call("approve", vote)).body.status, "success");
});

test("concurrent duplicate votes submit exactly the simulated gas-capped transaction once", async t => {
  const { rpc, call } = await setup(t);
  const [a, b] = await Promise.all([call("approve", vote), call("approve", vote)]);
  assert.deepEqual(a, b);
  assert.equal(a.http, 200);
  assert.equal(a.body.txHash, hex(word(1)));
  assert.equal(a.body.status, "success");
  assert.equal(a.body.recoveryState.executeAfter, 100);
  assert.equal(rpc.sent.length, 1);
  assert.deepEqual(rpc.simulations, rpc.sent);
  assert.equal(rpc.simulations[0]?.from, from);
  assert.equal(rpc.simulations[0]?.gas, rpcQuantity(4500000n));
});

test("mined revert refreshes state and retries against the current chain", async t => {
  const { rpc, call } = await setup(t);
  rpc.mined = false;
  rpc.queue = false;
  const a = await call("expire", { account, request });
  assert.equal(a.body.status, "reverted");
  assert.equal(a.body.recoveryState.executeAfter, 0);
  rpc.revert = true;
  assert.equal((await call("expire", { account, request })).http, 409);
  assert.equal(rpc.sent.length, 1);
  rpc.revert = false;
  rpc.mined = rpc.queue = true;
  assert.equal((await call("expire", { account, request })).body.status, "success");
  assert.equal(rpc.sent.length, 2);
  assert.equal(rpc.simulations.length, 3);
});

test("unknown broadcast retries only after a fresh successful simulation", async t => {
  const { rpc, call } = await setup(t);
  rpc.loseBroadcast = true;
  assert.equal((await call("approve", vote)).body.error.code, "broadcast_unknown");
  rpc.revert = true;
  assert.equal((await call("approve", vote)).body.error.code, "simulation_failed");
  assert.equal(rpc.sent.length, 1);
  rpc.loseBroadcast = rpc.revert = false;
  assert.equal((await call("approve", vote)).body.status, "success");
  assert.equal(rpc.sent.length, 2);
  assert.equal(rpc.simulations.length, 3);
});

function directRelay() {
  const rpc = new FakeRpc();
  rpc.latency = 0;
  const relay = createRelay({ rpc, gas: gasAccount(from, undefined), gasLimit: 4500000n, allow: new Set() });
  const expire = (n: number) => relay.mutate("expire", {
    account, request: { ...request, recoveryNonce: n.toString(16).padStart(16, "0") },
  });
  return { rpc, relay, expire };
}

const unknownBroadcast = { status: 502, message: "broadcast_unknown" };

test("concurrent approvals share a lost broadcast until an explicit retry", async () => {
  const { rpc, relay } = directRelay();
  rpc.loseBroadcast = true;
  const a = relay.mutate("approve", vote);
  const b = relay.mutate("approve", vote);
  await Promise.all([assert.rejects(a, unknownBroadcast), assert.rejects(b, unknownBroadcast)]);
  assert.equal(rpc.sent.length, 1);
  assert.equal(rpc.simulations.length, 1);
  assert.equal(a, b);
  rpc.loseBroadcast = false;
  assert.equal((await relay.mutate("approve", vote)).status, "success");
  assert.equal(rpc.sent.length, 2);
  assert.equal(rpc.simulations.length, 2);
});

test("concurrent expiries share a mined revert until an explicit retry", async () => {
  const { rpc, expire } = directRelay();
  rpc.mined = false;
  const [a, b] = await Promise.all([expire(0), expire(0)]);
  assert.equal(a.status, "reverted");
  assert.equal(a.txHash, hex(word(1)));
  assert.deepEqual(b, a);
  assert.equal(rpc.sent.length, 1);
  assert.equal(rpc.simulations.length, 1);
  rpc.mined = true;
  assert.equal((await expire(0)).status, "success");
  assert.equal(rpc.sent.length, 2);
  assert.equal(rpc.simulations.length, 2);
});

test("concurrent approvals ignore proof bytes and request field order", async () => {
  const { rpc, relay } = directRelay();
  rpc.loseBroadcast = true;
  const reordered = Object.fromEntries(Object.entries(request).reverse());
  await Promise.all([
    assert.rejects(relay.mutate("approve", vote), unknownBroadcast),
    assert.rejects(relay.mutate("approve", {
      ...vote, request: reordered, proof: hex(Buffer.alloc(2420, 8)),
    }), unknownBroadcast),
  ]);
  assert.equal(rpc.sent.length, 1);
  assert.equal(rpc.simulations.length, 1);
});

test("failed retry simulation frees a hashless slot at capacity", async () => {
  const { rpc, expire } = directRelay();
  rpc.loseBroadcast = true;
  for (let i = 0; i < 1024; i++) await assert.rejects(expire(i), unknownBroadcast);
  rpc.loseBroadcast = false;
  await assert.rejects(expire(1024), { status: 503, message: "submission_capacity" });
  rpc.revert = true;
  await assert.rejects(expire(0), { status: 409, message: "simulation_failed" });
  assert.equal(rpc.sent.length, 1024);
  rpc.revert = false;
  assert.equal((await expire(1024)).status, "success");
  assert.equal(rpc.sent.length, 1025);
});

test("capacity evicts by first settlement even when a receipt resumes later", async () => {
  const { rpc, expire } = directRelay();
  rpc.loseReceipt = true;
  await assert.rejects(expire(0), { message: "refresh_failed" });
  for (let i = 1; i < 1024; i++) await expire(i);
  assert.equal((await expire(0)).txHash, hex(word(1)));
  assert.equal((await expire(1)).txHash, hex(word(2)));
  await expire(1024);
  assert.equal((await expire(0)).txHash, hex(word(1)));
  assert.equal((await expire(1)).txHash, hex(word(1026)));
});

test("capacity evicts oldest settled only, preserves pending hashes and fails closed when full", async () => {
  const rpc = new FakeRpc();
  rpc.latency = 0;
  const relay = createRelay({ rpc, gas: gasAccount(from, undefined), gasLimit: 4500000n, allow: new Set() });
  const attempt = (n: number) => relay.mutate("expire", {
    account, request: { ...request, recoveryNonce: n.toString(16).padStart(16, "0") },
  });
  rpc.loseReceipt = true;
  await assert.rejects(attempt(0), { message: "refresh_failed" });
  for (let i = 1; i <= 1024; i++) await attempt(i);
  assert.equal((await attempt(2)).txHash, hex(word(3)));
  assert.equal((await attempt(1)).txHash, hex(word(1026)));
  assert.equal((await attempt(0)).txHash, hex(word(1)));
  rpc.loseBroadcast = true;
  for (let i = 2000; i < 3024; i++) await assert.rejects(attempt(i), { message: "broadcast_unknown" });
  await assert.rejects(attempt(3024), { message: "submission_capacity", status: 503 });
  rpc.loseBroadcast = false;
  assert.equal((await attempt(2000)).status, "success");
  assert.equal((await attempt(3024)).status, "success");
});

test("receipt read failure keeps the broadcast hash for resumption", async t => {
  const { rpc, call } = await setup(t);
  rpc.loseReceipt = true;
  assert.equal((await call("approve", vote)).body.error.txHash, hex(word(1)));
  assert.equal((await call("approve", vote)).body.status, "success");
  assert.equal(rpc.sent.length, 1);
});

test("unknown fields and key-like fields at all levels are rejected before RPC", async t => {
  const { rpc, call } = await setup(t);
  for (const extra of [{ privateKey: "never-echo" }, { request: { ...request, seed: "never-echo" } },
    { proof: { key: "never-echo" } }, { guardianIndex: 3 }, { account: "0x00" }]) {
    const result = await call("approve", { ...vote, ...extra });
    assert.equal(result.http, 400);
    assert.ok(!JSON.stringify(result.body).includes("never-echo"));
  }
  assert.equal(rpc.calls.length, 0);
});

test("body cap and exact proof, PoP and key lengths precede simulation", async t => {
  const { rpc, call } = await setup(t);
  assert.equal((await call("approve", { ...vote, proof: "0".repeat(16384) })).http, 413);
  for (const bad of [proof + "00", proof.slice(0, -2), proof.slice(0, -2) + "gg"]) {
    assert.equal((await call("approve", { ...vote, proof: bad })).http, 400);
    assert.equal((await call("finalize", { ...pqFinish, newKeyPoP: bad })).http, 400);
  }
  assert.equal((await call("finalize", { account, request, newKeyMaterial: proof, newKeyPoP: proof })).http, 400);
  assert.equal(rpc.calls.length, 0);
});

test("block time and same-block state give all four phases and inclusive endpoints", async t => {
  const { rpc, call } = await setup(t);
  for (const [time, phase] of [[99n, "queued"], [100n, "ready"], [200n, "ready"], [201n, "expired"]] as const) {
    rpc.time = time;
    const result = await call("status?account=" + account);
    assert.equal(result.body.phase, phase);
    assert.equal(result.body.recoveryState.recoveryNonce, "0000000000000005");
  }
  rpc.queue = false;
  assert.equal((await call("status?account=" + account)).body.phase, "idle");
});

test("different actions and guardian indices serialize through the receipt per account", async t => {
  const { rpc, call } = await setup(t);
  const responses = await Promise.all([
    call("approve", vote), call("approve", { ...vote, guardianIndex: 1 }),
    call("cancel", { account, cancelRequest: vectors[1].cancelRequest, guardianIndex: 0, proof }),
    call("finalize", pqFinish),
  ]);
  assert.ok(responses.every(x => x.http === 200));
  assert.equal(rpc.sent.length, 4);
  assert.equal(rpc.maxActive, 1);
});

test("separate accounts can progress concurrently", async t => {
  const { rpc, call } = await setup(t);
  await Promise.all([call("approve", vote), call("approve", { ...vote, account: other })]);
  assert.equal(rpc.maxActive, 2);
});

test("gas key mode only broadcasts a signed raw transaction", async t => {
  const { rpc, call } = await setup(t, false, true);
  assert.equal((await call("approve", vote)).body.status, "success");
  assert.match(String(rpc.sent[0]), /^0xf9[0-9a-f]+$/u);
  assert.ok(rpc.calls.includes("eth_sendRawTransaction"));
  assert.ok(!rpc.calls.includes("eth_sendTransaction"));
});

test("token, origin, account restrictions and rate limit apply to reads and writes", async t => {
  const { rpc, call } = await setup(t, true);
  assert.equal((await call("approve", vote, { "x-qs-token": "wrong" })).http, 401);
  assert.equal((await call("approve", vote, { origin: "http://example.org" })).http, 403);
  assert.equal((await call("approve", { ...vote, account: other })).http, 403);
  for (let i = 0; i < 59; i++) assert.equal((await call("status?account=" + other)).http, 403);
  assert.equal((await call("approve", vote)).http, 429);
  assert.equal(rpc.calls.length, 0);
});

test("configuration rejects token overrides, ambiguous accounts, invalid caps and nonlocal RPC", () => {
  for (const extra of [{ QS_RELAYER_TOKEN: "" }, { QS_RELAYER_KEY: "x" }, { QS_RELAYER_GAS_LIMIT: "0" },
    { QS_RELAYER_RPC_URL: "https://example.com" }, { QS_RELAYER_ALLOWLIST: "0x12" }]) {
    assert.throws(() => configuration({ QS_RELAYER_FROM: from, ...extra }));
  }
  assert.throws(() => configuration({}));
});

test("Legacy and both Hybrid targets simulate before sending and deduplicate", async t => {
  const { rpc, call } = await setup(t);
  for (const { request: r } of vectors.slice(6)) {
    if (!r) continue;
    const ecdsa = r.targetSlot === 1;
    const finish = { account, request: r, newKeyMaterial: hex(Buffer.alloc(ecdsa ? 20 : 1312, 0x22)),
      newKeyPoP: hex(Buffer.alloc(ecdsa ? 65 : 2420, 1)) };
    for (const [route, input] of [["approve", { ...vote, request: r }], ["finalize", finish]] as const) {
      const result = await call(route, input);
      assert.equal(result.http, 200);
      assert.equal(result.body.status, "success");
      assert.deepEqual(await call(route, input), result);
    }
  }
  assert.equal(rpc.sent.length, 6);
  assert.deepEqual(rpc.sent, rpc.simulations);
});

test("illegal mode, slot or algorithm fails before any RPC", async t => {
  const { rpc, call } = await setup(t);
  for (const r of [{ ...vectors[6].request, targetSlot: 2, newAlgorithm: 257 },
    { ...vectors[8].request, newAlgorithm: 257 }, { ...vectors[10].request, newAlgorithm: 1 },
    { ...request, targetSlot: 1, newAlgorithm: 1 }, { ...request, mode: 4 }]) {
    const ecdsa = r.targetSlot === 1;
    const material = Buffer.alloc(ecdsa ? 20 : 1312, 0x22);
    const malformed = { ...r, newKeyHash: keccak(material).toString("hex") };
    assert.equal((await call("approve", { ...vote, request: malformed })).http, 400);
    assert.equal((await call("finalize", { account, request: malformed, newKeyMaterial: hex(material),
      newKeyPoP: hex(Buffer.alloc(ecdsa ? 65 : 2420, 1)) })).http, 400);
  }
  assert.deepEqual(rpc.calls, []);
});
