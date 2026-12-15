import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { RpcTransportError } from "../../packages/sdk/bundler/index.ts";
import { snapshot, zeroAddress } from "../../packages/sdk/migration/fixtures.test-helper.ts";
import { buildRecoveryRequest, encodeRecoveryState, recoveryContext, recoveryDigest } from "../../packages/sdk/recovery/index.ts";
import { keccak } from "../../packages/sdk/signer/digest.ts";
import { hex, word, ZERO_WORD } from "../../packages/sdk/userop/abi.ts";
import { PQCSignerClient, SignerError } from "../../packages/sdk/signer/index.ts";
import { ML_DSA_44 } from "../../packages/sdk/types/index.ts";
import { Actions } from "../cli/actions.ts";
import { Chain, entryPoint } from "../cli/chain.ts";
import { CliError, parseProfile } from "../cli/local.ts";
import { createRecovery } from "./recovery.ts";
import { createBridge } from "./bridge.ts";
import { configuration } from "./config.ts";

const token = randomBytes(32).toString("hex");
const auth = { "x-qs-token": token };
const to = "0x000000000000000000000000000000000000beef";

async function fixture(t: TestContext) {
  const webRoot = await mkdtemp(join(tmpdir(), "qs-bridge-"));
  const calls: unknown[][] = [];
  const record = async (...args: unknown[]): Promise<unknown> => {
    calls.push(args);
    return { receipt: { success: true, actualGasUsed: 12345678901234567890n } };
  };
  const actions: Parameters<typeof createBridge>[0]["actions"] = {
    create: record, send: record, manage: record,
    async status(name) {
      calls.push([name]);
      return { mode: "LEGACY", deployed: true };
    },
  };
  const recovery: Parameters<typeof createBridge>[0]["recovery"] = {
    status: record, mutate: record, isLost: () => false,
  };
  const deps = { token, webRoot, actions, recovery, assertBundler: async (): Promise<void> => { calls.push(["check"]); } };
  const bridge = createBridge(deps);
  t.after(async () => {
    await bridge.stop();
    await rm(webRoot, { recursive: true, force: true });
  });
  bridge.server.listen(0, "127.0.0.1");
  await once(bridge.server, "listening");
  const addr = bridge.server.address();
  assert(addr && typeof addr === "object");
  const { port } = addr;
  function call(path: string, headers: Record<string, string> = auth, data?: string) {
    return new Promise<{ status: number; text: string }>((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port, method: data === undefined ? "GET" : "POST", path, headers }, res => {
        assert.equal(res.headers["cache-control"], "no-store");
        assert.equal(res.headers["access-control-allow-origin"], undefined);
        let text = "";
        res.setEncoding("utf8").on("data", chunk => { text += chunk; });
        res.on("end", () => resolve({ status: res.statusCode!, text }));
      });
      req.on("error", reject);
      req.end(data);
    });
  }
  const post = (path: string, body: unknown = {}) =>
    call(path, { ...auth, "content-type": "application/json" }, JSON.stringify(body));
  return { webRoot, port, call, post, calls, actions, deps, stop: bridge.stop };
}

test("require token on reads and writes, match Host and Origin even on static pages", async t => {
  const { call, port, calls } = await fixture(t);
  for (const headers of [{}, { "x-qs-token": "0".repeat(64) }]) {
    assert.equal((await call("/status", headers)).status, 401);
    assert.equal((await call("/register", headers, "{}")).status, 401);
  }
  for (const path of ["/", "/status"]) {
    for (const headers of [{ host: "evil.test:" + port }, { origin: "null" }, { origin: "http://localhost:" + port }]) {
      assert.equal((await call(path, { ...auth, ...headers })).status, 403);
    }
  }
  assert.deepEqual(calls, []);
  const host = "localhost:" + port;
  assert.equal((await call("/status", { ...auth, host, origin: "http://" + host })).status, 200);
});

test("strict body and query validation precedes any RPC", async t => {
  const { call, post, calls } = await fixture(t);
  for (const field of ["ecdsaKey", "privateKey", "mldsaHandle", "newEcdsaFile", "file", "extra", "__proto__"]) {
    assert.equal((await post("/account/create", { [field]: "secret" })).status, 400);
  }
  for (const [path, body] of [
    ["/register", null], ["/register", []], ["/register", { profile: null }], ["/register", { profile: "../test" }],
    ["/account/create", { deploy: "true" }], ["/account/create", { mode: "C" }], ["/rotate", { algorithm: "rsa" }],
    ["/guardian", { index: "0" }], ["/guardian", { index: 3 }], ["/guardian", {}], ["/migrate?key=x", {}],
    ["/send", { to, valueWei: 1 }], ["/send", { to, valueWei: "-1" }], ["/send", { to, valueWei: "9".repeat(78) }],
    ["/send", { to: "oops", valueWei: "0" }],
  ] as const) assert.equal((await post(path, body)).status, 400);
  for (const query of ["?profile=a&profile=b", "?profile=", "?ecdsaFile=x"]) {
    assert.equal((await call("/status" + query)).status, 400);
  }
  assert.equal((await call("/send", auth, "{}")).status, 415);
  assert.equal((await call("/send", { ...auth, "content-type": "application/json" }, "{")).status, 400);
  assert.equal((await post("/send", "x".repeat(16384))).status, 413);
  assert.equal((await post("/unknown")).status, 404);
  assert.deepEqual(calls, []);
});

test("forward validated intent only and serialize CLI results without a wrapper", async t => {
  const { post, call, calls } = await fixture(t);
  const result = await post("/account/create");
  assert.equal(result.status, 200);
  assert.deepEqual(JSON.parse(result.text), { receipt: { success: true, actualGasUsed: "12345678901234567890" } });
  await call("/status?profile=alice");
  await post("/send", { to, valueWei: "21" });
  await post("/register");
  assert.equal((await post("/migrate", { profile: "alice", expectedMode: "LEGACY" })).status, 200);
  await post("/guardian", { index: 0 });
  await post("/rotate", { algorithm: "ecdsa" });
  assert.deepEqual(calls, [
    ["check"], ["demo", "B", true, {}], ["alice"], ["check"], ["demo", to, 21n, {}],
    ["check"], ["register", "demo", {}], ["check"], ["alice"], ["migrate", "alice", {}],
    ["check"], ["guardian", "demo", { index: 0, algorithm: "ml-dsa-44" }],
    ["check"], ["rotate", "demo", { algorithm: "ecdsa" }],
  ]);
});

test("require a valid migration source mode before any RPC", async t => {
  const { post, calls } = await fixture(t);
  for (const expectedMode of [undefined, null, 0, "", "legacy", "POST_QUANTUM", ["LEGACY"]]) {
    const result = await post("/migrate", { expectedMode });
    assert.equal(result.status, 400);
    assert.equal(JSON.parse(result.text).code, "INVALID_REQUEST");
  }
  assert.deepEqual(calls, []);
});

test("reject migration of undeployed accounts and stale tabs without calling manage", async t => {
  const { post, actions, calls } = await fixture(t);
  const migrate = () => post("/migrate", { expectedMode: "LEGACY" });
  actions.status = async () => ({ mode: "LEGACY", deployed: false });
  const undeployed = await migrate();
  assert.equal(undeployed.status, 409);
  assert.equal(JSON.parse(undeployed.text).code, "ACCOUNT_NOT_DEPLOYED");
  assert.deepEqual(calls, [["check"]]);

  let mode = "LEGACY";
  actions.status = async () => ({ mode, deployed: true });
  actions.manage = async (op, name) => {
    calls.push([op, name]);
    mode = "HYBRID";
    return {};
  };
  const results = await Promise.all([migrate(), migrate()]);
  assert.deepEqual(results.map(r => r.status).sort(), [200, 409]);
  assert.equal(JSON.parse(results.find(r => r.status === 409)!.text).code, "MODE_MISMATCH");
  assert.deepEqual(calls, [["check"], ["check"], ["migrate", "demo"], ["check"]]);
});

test("map safe CLI errors, hide internal messages and recover the queue", async t => {
  const { call, post, actions, deps } = await fixture(t);
  actions.status = async () => { throw new CliError("PROFILE_NOT_FOUND", "Create a profile."); };
  const result = await call("/status");
  assert.equal(result.status, 404);
  assert.deepEqual(JSON.parse(result.text), { code: "PROFILE_NOT_FOUND", reason: "Create a profile." });
  deps.assertBundler = async () => { throw new RpcTransportError("eth_supportedEntryPoints", "network"); };
  assert.equal((await post("/register")).status, 503);
  deps.assertBundler = async () => {};
  actions.manage = async () => { throw new CliError("POLICY_MODE", "Wrong mode.", { nonceBefore: 1n }); };
  const conflict = await post("/register");
  assert.equal(conflict.status, 409);
  assert.deepEqual(JSON.parse(conflict.text), { code: "POLICY_MODE", reason: "Wrong mode.", nonceBefore: "1" });
  actions.manage = async () => { throw new SignerError("transport"); };
  assert.equal((await post("/rotate")).status, 503);
  actions.manage = async () => { throw new Error("/secret/" + token); };
  const failure = await post("/register");
  assert.equal(failure.status, 500);
  assert(!failure.text.includes(token) && !failure.text.includes("secret"));
  assert.equal((await post("/account/create")).status, 200);
});

test("serve only safe assets, inject meta or replace placeholder", async t => {
  const { call, webRoot } = await fixture(t);
  const index = join(webRoot, "index.html");
  await writeFile(index, "<head></head>");
  await writeFile(join(webRoot, "app.js"), "ok");
  await writeFile(join(webRoot, ".secret.js"), "private");
  assert.deepEqual(await call("/", {}), { status: 200, text: '<head><meta name="qs-bridge-token" content="' + token + '">\n</head>' });
  await writeFile(index, '<meta content="__QS_BRIDGE_TOKEN__">');
  assert.equal((await call("/index.html", {})).text, '<meta content="' + token + '">');
  assert.deepEqual(await call("/app.js?v=1", {}), { status: 200, text: "ok" });
  for (const path of ["/../package.json", "/%2e%2e/app.js", "/foo/../app.js", "/..%5capp.js", "/.secret.js",
    "//app.js", "/%00", "/app.js:stream", "/foo/", "/%ZZ"]) assert.equal((await call(path, {})).status, 404);
});

test("queue mutations through completion, allow concurrent status", { timeout: 5000 }, async t => {
  const { post, call, actions } = await fixture(t);
  const started = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const order: string[] = [];
  actions.status = async name => {
    if (name === "alice") order.push("migration status");
    return { mode: "HYBRID", deployed: true };
  };
  actions.manage = async (op: string) => {
    order.push(op);
    if (op === "register") { started.resolve(); await release.promise; }
    order.push(op + " done");
    return {};
  };
  const first = post("/register");
  await started.promise;
  const second = post("/migrate", { profile: "alice", expectedMode: "HYBRID" });
  try {
    assert.equal((await call("/status")).status, 200);
    assert.deepEqual(order, ["register"]);
  } finally { release.resolve(); }
  assert.equal((await first).status, 200);
  assert.equal((await second).status, 200);
  assert.deepEqual(order, ["register", "register done", "migration status", "migrate", "migrate done"]);
});

test("recovery routes require tokens and reject extra fields before any RPC", async t => {
  const { call, post, calls } = await fixture(t);
  assert.equal((await call("/recovery/status", {})).status, 401);
  for (const query of ["?profile=alice&profile=bob", "?account=x", "?profile=../test"]) {
    assert.equal((await call("/recovery/status" + query)).status, 400);
  }
  for (const action of ["simulate-lost", "start", "finalize", "cancel", "expire", "time-warp"]) {
    const path = "/recovery/" + action;
    assert.equal((await call(path, {}, "{}")).status, 401);
    assert.equal((await post(path, { keyHandle: "forbidden" })).status, 400);
    assert.equal((await post(path + "?profile=alice")).status, 400);
    if (action !== "time-warp") assert.equal((await post(path, { seconds: 1 })).status, 400);
  }
  for (const seconds of [undefined, null, 0, -1, 0.5, "1", 2592002]) {
    assert.equal((await post("/recovery/time-warp", { seconds })).status, 400);
  }
  for (const slot of [null, 0, 3, 1.5, "1", true, [2]]) {
    const result = await post("/recovery/start", { slot });
    assert.equal(result.status, 400);
    assert.equal(JSON.parse(result.text).code, "INVALID_SLOT");
  }
  assert.equal((await post("/recovery/finalize", { slot: 1 })).status, 400);
  assert.deepEqual(calls, []);
  assert.equal((await call("/recovery/status?profile=alice")).status, 200);
  for (const action of ["start", "finalize", "cancel", "expire"]) {
    assert.equal((await post("/recovery/" + action)).status, 200);
  }
  assert.equal((await post("/recovery/time-warp", { seconds: 172801 })).status, 200);
  assert.equal((await post("/recovery/start", { slot: 2 })).status, 200);
  assert.deepEqual(calls, [["alice"], ["demo", "start", undefined, undefined], ["demo", "finalize", undefined],
    ["demo", "cancel", undefined], ["demo", "expire", undefined], ["demo", "time-warp", 172801],
    ["demo", "start", undefined, 2]]);
});

test("loss applies in queue order to this profile's send and management only", async t => {
  const { post, deps, calls } = await fixture(t);
  const lost = new Set<string>();
  const started = Promise.withResolvers<void>(), release = Promise.withResolvers<void>();
  deps.recovery.isLost = name => lost.has(name);
  deps.recovery.mutate = async (name, action) => {
    if (action === "simulate-lost") {
      started.resolve();
      await release.promise;
      lost.add(name);
    }
    if (action === "finalize") lost.delete(name);
    return {};
  };
  const simulate = post("/recovery/simulate-lost");
  await started.promise;
  const send = post("/send", { to, valueWei: "1" });
  release.resolve();
  assert.equal((await simulate).status, 200);
  assert.equal(JSON.parse((await send).text).code, "MAIN_KEY_LOST");
  for (const path of ["/guardian", "/rotate", "/register", "/migrate"]) {
    const body = path === "/guardian" ? { index: 0 } : path === "/migrate" ? { expectedMode: "HYBRID" } : {};
    assert.equal(JSON.parse((await post(path, body)).text).code, "MAIN_KEY_LOST");
  }
  assert.deepEqual(calls, []);
  assert.equal((await post("/send", { profile: "other", to, valueWei: "1" })).status, 200);
  assert.equal((await post("/recovery/start")).status, 200);
  assert.equal((await post("/recovery/finalize")).status, 200);
  assert.equal((await post("/send", { to, valueWei: "1" })).status, 200);
});

test("time travel fails closed off Anvil 31337 before any write", async t => {
  const { post, deps } = await fixture(t);
  const chain = new Chain("http://127.0.0.1:8545", "http://127.0.0.1:3000");
  deps.recovery = createRecovery(new Actions(chain));
  const methods: string[] = [];
  for (const [id, client] of [["0x1", "anvil/v1"], ["0x7a69", "other"]]) {
    chain.rpc.call = async method => {
      methods.push(method);
      return method === "eth_chainId" ? id : method === "web3_clientVersion" ? client : "0x01";
    };
    const res = await post("/recovery/time-warp", { seconds: 1 });
    assert.equal(res.status, 503);
    assert.equal(JSON.parse(res.text).code, "LOCAL_ANVIL_REQUIRED");
  }
  assert.ok(methods.every(m => ["eth_chainId", "web3_clientVersion", "eth_getCode"].includes(m)));
});

test("legacy profiles stay readable, recovery bindings are strict and stay out of bridge JSON", async t => {
  const { actions, post } = await fixture(t);
  const legacy = { account: to, entryPoint, chainId: "0x7a69", factory: to, validator: to,
    storageMode: "B", ecdsaAddress: to, mldsaPkHash: "0x" + "11".repeat(32), mldsaKeyHandle: "12".repeat(16) };
  assert.deepEqual(parseProfile(legacy), legacy);
  const key = { keyHandle: "34".repeat(16), pkHash: legacy.mldsaPkHash };
  const bound = { ...legacy, guardianKeys: [key, null, null] };
  assert.deepEqual(parseProfile(bound), bound);
  assert.throws(() => parseProfile({ ...legacy, guardianKeys: [{ ...key, secret: "no" }, null, null] }));
  assert.throws(() => parseProfile({ ...bound, pendingRecovery: { keyHandle: key.keyHandle, request: {}, approvals: 0 } }));
  actions.create = async () => ({ ...bound, pendingRecovery: { keyHandle: key.keyHandle } });
  const { text } = await post("/account/create");
  assert.doesNotMatch(text, /guardianKeys|pendingRecovery|keyHandle/i);
});

test("mode-specific slot selection precedes signing and status publishes only the matching identity", async t => {
  const { deps, post, call } = await fixture(t);
  const chain = new Chain("http://127.0.0.1:8545", "http://127.0.0.1:3000");
  const actions = new Actions(chain);
  const state = { recoveryNonce: 0n, queuedDigest: ZERO_WORD, executeAfter: 0, queuedValidUntil: 0 };
  const replacement = Buffer.alloc(20, 0x77);
  const ecdsaAddress = hex(replacement);
  const keyHandle = "34".repeat(16);
  for (const [mode, slot, invalid, label] of [[1, 1, 2, "LEGACY"], [2, 1, undefined, "HYBRID"],
    [2, 2, undefined, "HYBRID"], [3, 2, 1, "POST_QUANTUM"]] as const) {
    const wallet = snapshot(mode, mode === 3 ? zeroAddress : to, hex(word(42)), 1n, mode !== 1);
    const profile = parseProfile({ account: wallet.account, entryPoint: wallet.entryPoint, chainId: "0x7a69",
      factory: to, validator: to, storageMode: "B", ecdsaAddress: to, mldsaPkHash: wallet.registry.publicKeyHash,
      mldsaKeyHandle: "12".repeat(16) });
    actions.profile = async () => profile;
    chain.read = async () => wallet;
    chain.rpc.call = async (method, args) => {
      if (method === "eth_getBlockByHash") return { timestamp: "0x2" };
      assert.equal(method, "eth_call");
      return (args[0] as { data: string }).data === encodeRecoveryState() ? hex(Buffer.alloc(128)) : hex(word(172800));
    };
    deps.recovery = createRecovery(actions);
    const rejected = await post("/recovery/start", { slot: invalid });
    assert.equal(rejected.status, 400);
    assert.equal(JSON.parse(rejected.text).code, "INVALID_SLOT");
    const allowed = await post("/recovery/start", mode === 2 ? { slot } : {});
    assert.equal(JSON.parse(allowed.text).code, "GUARDIANS_NOT_RECORDED");
    const idle = JSON.parse((await call("/recovery/status")).text);
    assert.equal(idle.mode, label);
    assert.equal(idle.targetSlot, null);
    assert.equal(idle.replacementHash, null);
    const replacementHash = slot === 1 ? hex(keccak(replacement)) : hex(word(43));
    const request = buildRecoveryRequest(wallet, state, replacementHash, { validAfter: 1, validUntil: 500000 }, 1, 172800, slot);
    const base = { request, approvals: 1 };
    const pending = slot === 1 ? { ...base, ecdsaAddress } : { ...base, keyHandle };
    const parse = (pendingRecovery: unknown) => parseProfile({ ...profile, pendingRecovery }).pendingRecovery;
    assert.deepEqual(parse(pending), pending);
    for (const bad of [null, base, { ...base, keyHandle, ecdsaAddress }, { ...pending, extra: true },
      { ...pending, approvals: 1.5 }, { ...pending, approvals: 3 }, slot === 1 ? { ...base, keyHandle } : { ...base, ecdsaAddress },
      slot === 1 ? { ...base, ecdsaAddress: to } : { ...base, keyHandle: "00" }]) {
      assert.throws(() => parse(bad));
    }
    profile.pendingRecovery = pending;
    const { text } = await call("/recovery/status");
    assert.doesNotMatch(text, /keyHandle|pendingRecovery|guardianKeys/iu);
    const status = JSON.parse(text);
    assert.equal(status.phase, "collecting");
    assert.equal(status.mode, label);
    assert.equal(status.targetSlot, slot);
    assert.equal(status.replacementHash, replacementHash);
    assert.equal(status.replacementAddress, slot === 1 ? ecdsaAddress : null);
    assert.equal(status.replacementPkHash, slot === 2 ? replacementHash : null);
  }
});

test("finalize retry keeps the pending binding and loss flag if the other slot changed", async () => {
  const chain = new Chain("http://127.0.0.1:8545", "http://127.0.0.1:3000");
  const actions = new Actions(chain);
  const replacement = Buffer.alloc(20, 0x77);
  const state = { recoveryNonce: 0n, queuedDigest: ZERO_WORD, executeAfter: 0, queuedValidUntil: 0 };
  // Simulate a consumed queue after a disconnected submission. Even a registered
  // but inactive Legacy candidate must survive an ECDSA recovery unchanged.
  chain.rpc.call = async (method, args) => {
    if (method === "eth_getBlockByHash") return { timestamp: "0x2" };
    assert.equal(method, "eth_call");
    return (args[0] as { data: string }).data === encodeRecoveryState()
      ? hex(Buffer.concat([word(1), Buffer.alloc(96)])) : hex(word(172800));
  };
  for (const [mode, slot] of [[1, 1], [2, 1], [2, 2]] as const) {
    const wallet = snapshot(mode, to, hex(word(42)), 1n);
    const request = buildRecoveryRequest(wallet, state, slot === 1 ? hex(keccak(replacement)) : hex(word(43)),
      { validAfter: 1, validUntil: 500000 }, 1, 172800, slot);
    const binding = slot === 1 ? { ecdsaAddress: hex(replacement) } : { keyHandle: "34".repeat(16) };
    const profile = parseProfile({ account: wallet.account, entryPoint: wallet.entryPoint, chainId: "0x7a69",
      factory: to, validator: to, storageMode: "B", ecdsaAddress: to, mldsaPkHash: wallet.registry.publicKeyHash,
      mldsaKeyHandle: "12".repeat(16), pendingRecovery: { ...binding, request, approvals: 2 } });
    const before = structuredClone(profile);
    actions.profile = async () => profile;
    chain.read = async () => ({ ...wallet, registry: { ...wallet.registry, policyEpoch: wallet.registry.policyEpoch + 1n,
      ecdsaSigner: hex(replacement), publicKeyHash: hex(word(43)), keyVersion: slot === 1 ? 1n : 2n } });
    const recovery = createRecovery(actions);
    const name = "retry-" + randomBytes(8).toString("hex");
    await recovery.mutate(name, "simulate-lost");
    await assert.rejects(recovery.mutate(name, "finalize"), { code: "RECOVERY_UNCONFIRMED" });
    assert.deepEqual(profile, before);
    assert.ok(recovery.isLost(name));
  }
});

test("missing guardians and an unconfirmed finalize leave the lost key blocked and unmodified", async t => {
  const { deps, post, call } = await fixture(t);
  const chain = new Chain("http://127.0.0.1:8545", "http://127.0.0.1:3000");
  const actions = new Actions(chain);
  const wallet = snapshot(3, zeroAddress, hex(word(42)), 1n);
  const profile = parseProfile({ account: wallet.account, entryPoint: wallet.entryPoint, chainId: "0x7a69", factory: to,
    validator: to, storageMode: "A", ecdsaAddress: to, mldsaPkHash: wallet.registry.publicKeyHash, mldsaKeyHandle: "12".repeat(16) });
  actions.profile = async () => profile;
  chain.read = async () => wallet;
  let nonce = 0;
  chain.rpc.call = async (method, args) => {
    if (method === "eth_getBlockByHash") return { timestamp: "0x1" };
    assert.equal(method, "eth_call");
    assert.deepEqual(args[1], { blockHash: wallet.blockHash, requireCanonical: true });
    return (args[0] as { data: string }).data === encodeRecoveryState()
      ? hex(Buffer.concat([word(nonce), Buffer.alloc(96)])) : hex(word(172800));
  };
  deps.recovery = createRecovery(actions);
  assert.equal(JSON.parse((await post("/recovery/start")).text).code, "GUARDIANS_NOT_RECORDED");
  assert.equal((await post("/recovery/simulate-lost")).status, 200);
  const request = buildRecoveryRequest(wallet,
    { recoveryNonce: 0n, queuedDigest: ZERO_WORD, executeAfter: 0, queuedValidUntil: 0 },
    hex(word(43)), { validAfter: 1, validUntil: 500000 }, 1, 172800);
  profile.pendingRecovery = { keyHandle: "34".repeat(16), request, approvals: 1 };
  const status = JSON.parse((await call("/recovery/status")).text);
  assert.equal(status.phase, "collecting");
  assert.equal(status.approvals, 1);
  nonce = 1; // Cancellation also consumes the nonce. It cannot justify rebinding.
  assert.equal(JSON.parse((await post("/recovery/finalize")).text).code, "RECOVERY_UNCONFIRMED");
  assert.equal(profile.mldsaKeyHandle, "12".repeat(16));
  assert.ok(deps.recovery.isLost("demo"));
});

test("guardian cancellation passes only a matching queued request to the signer", async () => {
  const chain = new Chain("http://127.0.0.1:8545", "http://127.0.0.1:3000");
  const signer = new PQCSignerClient("127.0.0.1:1", "unused");
  const actions = new Actions(chain, signer);
  const wallet = snapshot(3, zeroAddress, hex(word(42)), 1n);
  const profile = parseProfile({ account: wallet.account, entryPoint: wallet.entryPoint, chainId: "0x7a69", factory: to,
    validator: to, storageMode: "A", ecdsaAddress: to, mldsaPkHash: wallet.registry.publicKeyHash, mldsaKeyHandle: "12".repeat(16),
    guardianKeys: wallet.guardians.map(({ pkHash }, i) => ({ pkHash, keyHandle: String(20 + i).repeat(16) })) });
  const request = buildRecoveryRequest(wallet,
    { recoveryNonce: 0n, queuedDigest: ZERO_WORD, executeAfter: 0, queuedValidUntil: 0 },
    hex(word(43)), { validAfter: 1, validUntil: 500000 }, 1, 172800);
  const digest = recoveryDigest(recoveryContext(wallet), request);
  actions.profile = async () => profile;
  chain.read = async () => wallet;
  chain.rpc.call = async (method, args) => {
    if (method === "eth_getBlockByHash") return { timestamp: "0x2" };
    assert.equal(method, "eth_call");
    return (args[0] as { data: string }).data === encodeRecoveryState()
      ? hex(Buffer.concat([word(0), digest, word(172801), word(500000)])) : hex(word(172800));
  };
  let lookups = 0;
  signer.getKey = async keyHandle => {
    ++lookups;
    return { keyHandle, pkHash: word(11), publicKey: new Uint8Array(1312), algorithm: ML_DSA_44 };
  };
  const stop = new Error("stop before relay");
  signer.signRecovery = async (_, input) => {
    assert.equal(input.kind, "guardian-cancel");
    assert.deepEqual(input.queuedRequest, request);
    assert.equal(input.cancelRequest.queuedRecoveryDigest, digest.toString("hex"));
    throw stop;
  };
  const recovery = createRecovery(actions);
  const cancel = () => recovery.mutate("demo", "cancel");
  await assert.rejects(cancel(), { code: "RECOVERY_MISSING" });
  profile.pendingRecovery = { keyHandle: "34".repeat(16), request: { ...request, validUntil: 499999 }, approvals: 2 };
  await assert.rejects(cancel(), { code: "RECOVERY_MISSING" });
  assert.equal(lookups, 0);
  profile.pendingRecovery.request = request;
  await assert.rejects(cancel(), error => error === stop);
  assert.equal(lookups, 1);
});

test("scrub ECDSA sources and issue independent 32-byte launch tokens", () => {
  for (const override of [token, ""]) {
    process.env.QS_BRIDGE_TOKEN = override;
    process.env.QS_ECDSA_KEY = process.env.QS_NEW_ECDSA_KEY = "unused";
    assert.throws(configuration, /Unset QS_BRIDGE_TOKEN/u);
    assert.equal(process.env.QS_BRIDGE_TOKEN, undefined);
    assert.equal(process.env.QS_ECDSA_KEY, undefined);
    assert.equal(process.env.QS_NEW_ECDSA_KEY, undefined);
  }
  process.env.QS_ECDSA_KEY = process.env.QS_NEW_ECDSA_KEY = "unused";
  const first = configuration();
  assert.equal(process.env.QS_ECDSA_KEY, undefined);
  assert.equal(process.env.QS_NEW_ECDSA_KEY, undefined);
  assert.match(first.token, /^[a-f0-9]{64}$/u);
  const second = configuration();
  assert.match(second.token, /^[a-f0-9]{64}$/u);
  assert.notEqual(first.token, second.token);
});

test("shutdown drains an accepted mutation even if the client disconnects", { timeout: 5000 }, async t => {
  const { port, actions, stop } = await fixture(t);
  const accepted = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  let finished = false;
  actions.manage = async () => {
    accepted.resolve();
    await release.promise;
    finished = true;
    return {};
  };
  const req = request({ host: "127.0.0.1", port, method: "POST", path: "/register",
    headers: { ...auth, "content-type": "application/json" } });
  req.on("error", () => {});
  req.end("{}");
  await accepted.promise;
  req.destroy();
  const draining = stop().then(() => assert(finished));
  setImmediate(() => release.resolve());
  await draining;
});
