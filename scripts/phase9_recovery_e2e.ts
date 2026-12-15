// Windows Node 26 + the pinned WSL Ubuntu stack. No tokens or handles in evidence.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, rename, stat, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { configuration } from "../apps/bridge/config.ts";
import { startBridge } from "../apps/bridge/index.ts";
import { Chain, executeStep, modeName } from "../apps/cli/chain.ts";
import { address, disposableName, readProfile, withEcdsa } from "../apps/cli/local.ts";
import { RpcTransportError } from "../packages/sdk/bundler/index.ts";
import { decodeRecoveryState, encodeRecoveryState } from "../packages/sdk/recovery/index.ts";
import { keccak } from "../packages/sdk/signer/digest.ts";
import { PQCSignerClient } from "../packages/sdk/signer/index.ts";
import { startDaemon } from "../packages/sdk/signer/test-daemon.ts";
import { Mode } from "../packages/sdk/types/index.ts";
import { bytes, hex, quantity, ZERO_WORD } from "../packages/sdk/userop/abi.ts";
import { withStack } from "./phase7_e2e_stack.ts";

const out = resolve(process.env.QS_E2E_OUT ?? "../signer-bridge-3mode-out");
const evidence = join(out, "e2e-3mode.json");
const config = configuration();
const chain = new Chain("http://127.0.0.1:8545", "http://127.0.0.1:3000");
const { rpc } = chain;
const started = Date.now();
function newFlow(target: Mode, slot: 1 | 2) {
  return { profile: disposableName(), target, mode: modeName[target], slot, result: "pending", account: "",
    steps: [] as object[], assertions: [] as string[], txHashes: [] as string[],
    executeAfter: 0, warpSeconds: 0, error: "" };
}
const flows = [newFlow(Mode.Legacy, 1), newFlow(Mode.Hybrid, 1), newFlow(Mode.Hybrid, 2), newFlow(Mode.PostQuantum, 2)];
const screenshots: { path: string; bytes: number }[] = [];
const report = { flows, screenshots, result: "running", error: "", durationSeconds: 0 };

async function save() {
  report.durationSeconds = Math.round((Date.now() - started) / 1000);
  const temp = evidence + "." + process.pid + ".tmp";
  await writeFile(temp, JSON.stringify(report, (_, v) => typeof v === "bigint" ? String(v) : v, 2) + "\n");
  await rename(temp, evidence);
}

async function run(flow: ReturnType<typeof newFlow>, signer: PQCSignerClient) {
  const { profile, steps, assertions, target, mode, slot } = flow;
  const startBody = target === Mode.Hybrid ? { slot } : {};
  let stage = "startup";

  function check(ok: unknown, label: string): asserts ok {
    assert.ok(ok, label);
    assertions.push(stage + " / " + label);
  }

  async function shot(phase: string) {
    if (!process.argv.includes("--shots")) return;
    const path = join(out, "shots", [mode, slot, phase].join("-") + ".png");
    await promisify(execFile)("python", ["scripts/phase9_shot.py", config.url + "?profile=" + profile, phase, path],
      { windowsHide: true, timeout: 240000 });
    const bytes = (await stat(path)).size;
    check(bytes > 20000, phase + " live screenshot");
    screenshots.push({ path, bytes });
  }

  // Three consecutive Hybrid proofs can exceed fetch's five-minute header timeout.
  function post(path: string, body: object) {
    return new Promise<{ status: number; data: ReturnType<typeof JSON.parse> }>((resolve, reject) => {
      const req = request(config.url + path, {
        method: "POST", headers: { "x-qs-token": config.token, "Content-Type": "application/json" },
        signal: AbortSignal.timeout(900000),
      }, res => {
        let text = "";
        res.setEncoding("utf8").on("data", chunk => { text += chunk; });
        res.on("error", reject);
        res.on("end", () => {
          try { resolve({ status: res.statusCode!, data: JSON.parse(text) }); }
          catch { reject(new Error("Invalid bridge response")); }
        });
      });
      req.on("error", reject);
      req.end(JSON.stringify({ profile, ...body }));
    });
  }

  async function step(name: string, path: string, body = {}, reject?: string) {
    stage = name;
    console.log(new Date().toISOString(), flow.mode, slot, name);
    const response = await post(path, body);
    const { data } = response;
    if (reject ? response.status !== 409 || data.code !== reject : response.status !== 200) {
      throw new Error([response.status, data.code, data.reason, data.contractError].filter(Boolean).join(" "));
    }
    if (!flow.account) flow.account = address(data.account);
    const account = address(flow.account);
    const snapshot = await chain.read(account);
    const at = { blockHash: snapshot.blockHash, requireCanonical: true };
    const state = decodeRecoveryState(await rpc.call("eth_call", [{ to: account, data: encodeRecoveryState() }, at]));
    const block = await rpc.call("eth_getBlockByHash", [snapshot.blockHash, false]) as { timestamp: string };
    const now = Number(quantity(block.timestamp));
    const { policyEpoch, keyVersion, publicKeyHash, mode, ready } = snapshot.registry;
    const txHashes = data.txHashes ?? [data.receipt?.txHash ?? data.txHash].filter(Boolean);
    const preparation = data.preparation?.map((p: string | { txHash: string }) => typeof p === "string" ? p : p.txHash) ?? [];
    flow.txHashes.push(...preparation, ...txHashes);
    const { ecdsaSigner, keyId } = snapshot.registry;
    steps.push({ name, http: response.status, code: data.code, txHashes, preparation,
      block: snapshot.blockNumber, blockHash: snapshot.blockHash, now, mode, policyEpoch, keyVersion, publicKeyHash,
      ecdsaSigner, keyId, nonce: snapshot.nonce, balance: snapshot.ethBalance, targetSlot: data.targetSlot,
      replacementHash: data.replacementHash, replacementAddress: data.replacementAddress,
      guardianSetVersion: snapshot.guardianSetVersion, recoveryState: state, phase: data.phase });
    await save();
    const status = await fetch(config.url + "recovery/status?profile=" + profile,
      { headers: { "x-qs-token": config.token }, redirect: "error" }).then(r => r.json());
    assert.doesNotMatch(JSON.stringify([data, status]), /"(?:\w*handle|privateKey|token|pendingRecovery|guardianKeys)":/iu);
    check(status.mode === modeName[mode] && status.ecdsaSigner === ecdsaSigner && status.keyId === keyId &&
      status.account === account && status.pkHash === publicKeyHash && status.policyEpoch === String(policyEpoch) &&
      status.keyVersion === String(keyVersion) && status.derivedKeyId === snapshot.derivedKeyId &&
      status.guardianSetVersion === String(snapshot.guardianSetVersion) &&
      status.recoveryState.recoveryNonce === String(state.recoveryNonce) &&
      status.recoveryState.queuedDigest === state.queuedDigest && status.recoveryState.executeAfter === state.executeAfter &&
      status.recoveryState.queuedValidUntil === state.queuedValidUntil, "bridge matches pinned eth_call snapshot");
    if (reject) check(data.code === reject, reject);
    return { data, snapshot, status, state, now, policyEpoch, keyVersion, publicKeyHash, mode, ready, txHashes };
  }

  const to = address("0x000000000000000000000000000000000000beef");
  const send = { to, valueWei: "1" };
  const created = await step("create", "account/create");
  check(created.mode === Mode.Legacy && created.state.recoveryNonce === 0n && !created.ready, "fresh Legacy account");
  if (target !== Mode.Legacy) {
    const registered = await step("register", "register");
    check(registered.ready && registered.publicKeyHash !== ZERO_WORD, "registered ML-DSA key");
    check((await step("hybrid", "migrate", { expectedMode: "LEGACY" })).mode === Mode.Hybrid, "Hybrid active");
  }
  // PQ entry requires all three guardians already configured in Hybrid.
  let configured = created;
  for (const index of [0, 1, 2]) {
    configured = await step("guardian-" + index, "guardian", { index });
    const slots = configured.snapshot.guardians.filter(g => g.configured);
    check(slots.length === index + 1 && new Set(slots.map(g => g.pkHash)).size === slots.length, "distinct guardian slots");
  }
  if (target === Mode.PostQuantum) configured = await step("pq", "migrate", { expectedMode: "HYBRID" });
  check(configured.mode === target && configured.status.guardiansRecorded, "target mode and three matching ML-DSA guardians");
  const old = await readProfile(profile);
  assert(old);
  const before = await step("send-old", "send", send);
  check(before.data.success && before.snapshot.ethBalance === configured.snapshot.ethBalance - 1n &&
    before.snapshot.nonce === configured.snapshot.nonce + 1n, "old key sent one wei");
  check((await step("simulate-lost", "recovery/simulate-lost")).status.simulatedLost, "loss flag set");
  const refused = await step("send-refused", "send", send, "MAIN_KEY_LOST");
  check(refused.snapshot.nonce === before.snapshot.nonce, "no UserOp consumed");
  const q = await step("queue", "recovery/start", startBody);
  check(q.status.targetSlot === slot && q.status.approvals === 2 && q.status.replacementHash &&
    (slot === 1 ? q.status.replacementHash === hex(keccak(bytes(q.status.replacementAddress, 20))) &&
      q.data.preparation.length === 0 : q.status.replacementHash === q.status.replacementPkHash),
    "replacement identity and slot match");
  check(q.status.phase === "queued" && q.state.queuedDigest !== ZERO_WORD && q.txHashes.length === 2 &&
    q.state.queuedValidUntil >= q.state.executeAfter + 86400, "two approvals queued with sufficient window");
  const first = await rpc.call("eth_getTransactionReceipt", [q.txHashes[0]]) as { blockHash: string };
  const firstVote = decodeRecoveryState(await rpc.call("eth_call", [
    { to: flow.account, data: encodeRecoveryState() }, { blockHash: first.blockHash, requireCanonical: true }]));
  check(firstVote.queuedDigest === ZERO_WORD && q.state.executeAfter === q.now + 172800 && q.status.recoveryDelay === 172800,
    "no queue after first approval, second starts exactly 48 hours");
  flow.executeAfter = q.state.executeAfter;
  if (target === Mode.PostQuantum) await shot("queued");
  const early = await step("early-finalize", "recovery/finalize", {}, "RECOVERY_TOO_EARLY");
  assert.deepEqual(early.state, q.state);
  assert.deepEqual(early.snapshot.registry, q.snapshot.registry);
  check(early.snapshot.nonce === q.snapshot.nonce && early.state.queuedDigest === q.state.queuedDigest && early.publicKeyHash === before.publicKeyHash &&
    (await readProfile(profile))?.mldsaKeyHandle === old.mldsaKeyHandle, "old binding intact before timelock");
  flow.warpSeconds = q.state.executeAfter - early.now + 1;
  const warped = await step("time-warp", "recovery/time-warp", { seconds: flow.warpSeconds });
  check(warped.now > flow.executeAfter && warped.status.phase === "ready", "Anvil past executeAfter");
  const done = await step("finalize", "recovery/finalize");
  check(done.state.queuedDigest === ZERO_WORD && !done.state.executeAfter && !done.state.queuedValidUntil &&
    done.state.recoveryNonce === before.state.recoveryNonce + 1n && done.policyEpoch === before.policyEpoch + 1n &&
    done.keyVersion === before.keyVersion + (slot === 2 ? 1n : 0n) && done.snapshot.nonce === before.snapshot.nonce &&
    done.mode === target && done.snapshot.registry.keyId === before.snapshot.registry.keyId,
    "mode, key ID and UserOp nonce unchanged, recovery nonce and epoch +1, key version +1 only for slot 2");
  const saved = await readProfile(profile);
  assert(saved && !saved.pendingRecovery);
  check(done.status.phase === "finalized" && !done.status.simulatedLost && done.status.targetSlot === null &&
    done.status.finalizedSlot === slot, "finalized and unblocked");
  if (slot === 1) {
    check(done.status.ecdsaSigner === q.status.replacementAddress && done.status.ecdsaSigner !== old.ecdsaAddress &&
      saved.ecdsaAddress === done.status.ecdsaSigner && saved.mldsaKeyHandle === old.mldsaKeyHandle &&
      done.publicKeyHash === before.publicKeyHash, "new ECDSA active, ML-DSA untouched");
  } else {
    check(done.publicKeyHash === q.status.replacementPkHash && done.publicKeyHash !== old.mldsaPkHash &&
      saved.mldsaPkHash === done.publicKeyHash && saved.mldsaKeyHandle !== old.mldsaKeyHandle &&
      done.status.ecdsaSigner === before.status.ecdsaSigner, "new ML-DSA active, ECDSA untouched");
  }
  await shot("finalized");
  const sent = await step("send-new", "send", send);
  check(sent.data.success && sent.snapshot.ethBalance === done.snapshot.ethBalance - 1n &&
    sent.snapshot.nonce === done.snapshot.nonce + 1n, "new key sent one wei");
  stage = "send-stale";
  const code = slot === 1 ? "ECDSA_MISMATCH" : "MLDSA_MISMATCH";
  const stale = target === Mode.PostQuantum ? executeStep(sent.snapshot, to, 1n, old, signer)
    : withEcdsa({ expected: old.ecdsaAddress }, ecdsa => executeStep(sent.snapshot, to, 1n, old, signer, ecdsa));
  await assert.rejects(stale, { code });
  const unchanged = await chain.read(sent.snapshot.account);
  steps.push({ name: stage, code, blockHash: unchanged.blockHash, nonce: unchanged.nonce, balance: unchanged.ethBalance });
  check(unchanged.nonce === sent.snapshot.nonce && unchanged.ethBalance === sent.snapshot.ethBalance,
    "executeStep rejected stale key before submission: " + code);
  for (const action of target === Mode.Legacy || target === Mode.PostQuantum ? ["cancel", "expire"] : []) {
    const next = await step("queue-for-" + action, "recovery/start", startBody);
    check(next.state.queuedDigest !== ZERO_WORD, "queued another request");
    if (action === "expire") {
      const late = await step("warp-to-expiry", "recovery/time-warp", { seconds: next.state.queuedValidUntil - next.now + 1 });
      check(late.status.phase === "expired", "expired after signed deadline");
    }
    const cleared = await step(action, "recovery/" + action);
    check(cleared.state.recoveryNonce === next.state.recoveryNonce + 1n && cleared.state.queuedDigest === ZERO_WORD &&
      cleared.status.ecdsaSigner === done.status.ecdsaSigner && cleared.publicKeyHash === done.publicKeyHash && cleared.policyEpoch === done.policyEpoch &&
      cleared.txHashes.length === (action === "cancel" ? 2 : 1), "queue consumed without key or epoch change");
  }
}

await mkdir(join(out, "shots"), { recursive: true });
try {
  await withStack(async () => {
    // WSL can report readiness before Windows forwards both loopback ports.
    // Retry only the read-only startup probes, never a submission.
    for (let attempt = 0; ; attempt++) {
      try {
        await chain.assertLocal();
        await chain.assertBundler();
        break;
      } catch (error) {
        if (!(error instanceof RpcTransportError) || error.code !== "network" || attempt >= 30) throw error;
        await delay(1000);
      }
    }
    for (const flow of flows) {
      const daemon = await startDaemon({ ttl: 3600 });
      try {
        const bridge = await startBridge(config, { QS_SIGNER_ENDPOINT: daemon.host, QS_SIGNER_TOKEN_FILE: daemon.tokenFile });
        try {
          flow.result = "running";
          await run(flow, new PQCSignerClient(daemon.host, daemon.tokenFile));
          flow.result = "passed";
        } catch (error) {
          flow.result = "failed";
          flow.error = (error as Error).message;
          console.error(flow.mode, flow.slot, flow.error);
        } finally { await bridge.stop(); }
      } finally { await daemon.stop(); }
      await save();
      if (flow.result === "failed") break;
    }
  });
  assert(flows.every(f => f.result === "passed"), "One or more flows failed");
  assert.equal(new Set(flows.map(f => f.account)).size, flows.length);
  report.result = "passed";
} catch (error) {
  report.result = "failed";
  report.error = (error as Error).message;
  console.error(report.error);
  process.exitCode = 1;
} finally {
  await save();
  console.log(report.result, evidence, flows.map(f => [f.mode, f.slot, f.result, f.steps.length, f.assertions.length]));
}
