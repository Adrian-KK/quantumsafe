// Windows Node 26 + the pinned WSL Ubuntu stack. No tokens or handles in evidence.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, rename, stat, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { configuration } from "../apps/bridge/config.ts";
import { startBridge } from "../apps/bridge/index.ts";
import { Chain, executeStep } from "../apps/cli/chain.ts";
import { address, disposableName, readProfile } from "../apps/cli/local.ts";
import { decodeRecoveryState, encodeRecoveryState } from "../packages/sdk/recovery/index.ts";
import { PQCSignerClient } from "../packages/sdk/signer/index.ts";
import { startDaemon } from "../packages/sdk/signer/test-daemon.ts";
import { Mode } from "../packages/sdk/types/index.ts";
import { quantity, ZERO_WORD } from "../packages/sdk/userop/abi.ts";
import { withStack } from "./phase7_e2e_stack.ts";

const out = resolve(process.env.QS_E2E_OUT ?? "../phase9r-out");
const evidence = join(out, "e2e-m3.json");
const profile = disposableName();
const config = configuration();
const chain = new Chain("http://127.0.0.1:8545", "http://127.0.0.1:3000");
const { rpc } = chain;
const started = Date.now();
const steps: object[] = [], assertions: string[] = [], screenshots: object[] = [];
const report = { profile, steps, assertions, screenshots, result: "running", account: "", executeAfter: 0,
  warpSeconds: 0, error: "", durationSeconds: 0 };
let stage = "startup";

async function save() {
  report.durationSeconds = Math.round((Date.now() - started) / 1000);
  const temp = evidence + "." + profile + ".tmp";
  await writeFile(temp, JSON.stringify(report, (_, v) => typeof v === "bigint" ? String(v) : v, 2) + "\n");
  await rename(temp, evidence);
}

function check(ok: unknown, label: string): asserts ok {
  assert.ok(ok, label);
  assertions.push(stage + " · " + label);
}

async function shot(number: string, phase: string) {
  if (!process.argv.includes("--shots")) return;
  const path = join(out, "shots", "phase9r-" + number + "-" + phase + ".png");
  try {
    await promisify(execFile)("python", ["scripts/phase9_shot.py", config.url + "?profile=" + profile, phase, path],
      { windowsHide: true, timeout: 90000 });
    const bytes = (await stat(path)).size;
    check(bytes > 20000, phase + " live screenshot");
    screenshots.push({ path, bytes });
  } catch (error) {
    screenshots.push({ path, error: "capture failed" });
    console.error("Capture failed", phase, (error as Error).message);
  }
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

async function run(signer: PQCSignerClient) {
  async function step(name: string, path: string, body = {}, reject?: string) {
    stage = name;
    console.log(new Date().toISOString(), name);
    const response = await post(path, body);
    const { data } = response;
    if (reject ? response.status !== 409 || data.code !== reject : response.status !== 200) {
      throw new Error([response.status, data.code, data.reason, data.contractError].filter(Boolean).join(" "));
    }
    if (!report.account) report.account = address(data.account);
    const account = address(report.account);
    const snapshot = await chain.read(account);
    const at = { blockHash: snapshot.blockHash, requireCanonical: true };
    const state = decodeRecoveryState(await rpc.call("eth_call", [{ to: account, data: encodeRecoveryState() }, at]));
    const block = await rpc.call("eth_getBlockByHash", [snapshot.blockHash, false]) as { timestamp: string };
    const now = Number(quantity(block.timestamp));
    const { policyEpoch, keyVersion, publicKeyHash, mode, ready } = snapshot.registry;
    const txHashes = data.txHashes ?? [data.receipt?.txHash ?? data.txHash].filter(Boolean);
    steps.push({ name, http: response.status, code: data.code, txHashes,
      preparation: data.preparation?.map((p: string | { txHash: string }) => typeof p === "string" ? p : p.txHash),
      block: snapshot.blockNumber, now, mode, policyEpoch, keyVersion, publicKeyHash, nonce: snapshot.nonce,
      guardianSetVersion: snapshot.guardianSetVersion, recoveryState: state, phase: data.phase });
    await save();
    const status = await fetch(config.url + "recovery/status?profile=" + profile,
      { headers: { "x-qs-token": config.token }, redirect: "error" }).then(r => r.json());
    check(status.account === account && status.pkHash === publicKeyHash && status.policyEpoch === String(policyEpoch) &&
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
  const registered = await step("register", "register");
  check(registered.ready && registered.publicKeyHash !== ZERO_WORD, "registered ML-DSA key");
  check((await step("hybrid", "migrate", { expectedMode: "LEGACY" })).mode === Mode.Hybrid, "Hybrid active");
  for (const index of [0, 1, 2]) {
    const { snapshot } = await step("guardian-" + index, "guardian", { index });
    const slots = snapshot.guardians.filter(g => g.configured);
    check(slots.length === index + 1 && new Set(slots.map(g => g.pkHash)).size === slots.length, "distinct guardian slots");
  }
  const pq = await step("pq", "migrate", { expectedMode: "HYBRID" });
  check(pq.mode === Mode.PostQuantum && pq.status.guardiansRecorded, "PQ and three matching guardian bindings");
  const old = await readProfile(profile);
  assert(old);
  const before = await step("send-old", "send", send);
  check(before.data.success && before.snapshot.ethBalance === pq.snapshot.ethBalance - 1n, "old key sent one wei");
  check((await step("simulate-lost", "recovery/simulate-lost")).status.simulatedLost, "loss flag set");
  const refused = await step("send-refused", "send", send, "MAIN_KEY_LOST");
  check(refused.snapshot.nonce === before.snapshot.nonce, "no UserOp consumed");
  const q = await step("queue", "recovery/start");
  check(q.status.phase === "queued" && q.state.queuedDigest !== ZERO_WORD && q.txHashes.length === 2 &&
    q.state.queuedValidUntil >= q.state.executeAfter + 86400, "two approvals queued with sufficient window");
  const first = await rpc.call("eth_getTransactionReceipt", [q.txHashes[0]]) as { blockNumber: string };
  const firstVote = decodeRecoveryState(await rpc.call("eth_call", [
    { to: report.account, data: encodeRecoveryState() }, first.blockNumber]));
  check(firstVote.queuedDigest === ZERO_WORD && q.state.executeAfter === q.now + 172800 && q.status.recoveryDelay === 172800,
    "no queue after first approval, second starts exactly 48 hours");
  report.executeAfter = q.state.executeAfter;
  await shot("01", "queued");
  const early = await step("early-finalize", "recovery/finalize", {}, "RECOVERY_TOO_EARLY");
  check(early.state.queuedDigest === q.state.queuedDigest && early.publicKeyHash === before.publicKeyHash &&
    (await readProfile(profile))?.mldsaKeyHandle === old.mldsaKeyHandle, "old binding intact before timelock");
  report.warpSeconds = q.state.executeAfter - early.now + 1;
  const warped = await step("time-warp", "recovery/time-warp", { seconds: report.warpSeconds });
  check(warped.now > report.executeAfter && warped.status.phase === "ready", "Anvil past executeAfter");
  const done = await step("finalize", "recovery/finalize");
  check(done.state.queuedDigest === ZERO_WORD && !done.state.executeAfter && !done.state.queuedValidUntil &&
    done.state.recoveryNonce === before.state.recoveryNonce + 1n && done.policyEpoch === before.policyEpoch + 1n &&
    done.keyVersion === before.keyVersion + 1n && done.snapshot.nonce === before.snapshot.nonce, "idle, recovery nonce, epoch and version +1, UserOp nonce unchanged");
  check(done.status.phase === "finalized" && !done.status.simulatedLost && done.publicKeyHash === q.status.replacementPkHash &&
    done.publicKeyHash !== old.mldsaPkHash && (await readProfile(profile))?.mldsaPkHash === done.publicKeyHash, "verified replacement active");
  await shot("02", "finalized");
  const sent = await step("send-new", "send", send);
  check(sent.data.success && sent.snapshot.ethBalance === done.snapshot.ethBalance - 1n &&
    sent.snapshot.nonce === done.snapshot.nonce + 1n, "new key sent one wei");
  await assert.rejects(executeStep(sent.snapshot, to, 1n, old, signer), { code: "MLDSA_MISMATCH" });
  check((await chain.read(sent.snapshot.account)).nonce === sent.snapshot.nonce, "stale handle refused by executeStep before signing");
  for (const action of ["cancel", "expire"]) {
    const next = await step("queue-for-" + action, "recovery/start");
    check(next.state.queuedDigest !== ZERO_WORD, "queued another request");
    if (action === "expire") {
      const late = await step("warp-to-expiry", "recovery/time-warp", { seconds: next.state.queuedValidUntil - next.now + 1 });
      check(late.status.phase === "expired", "expired after signed deadline");
    }
    const cleared = await step(action, "recovery/" + action);
    check(cleared.state.recoveryNonce === next.state.recoveryNonce + 1n && cleared.state.queuedDigest === ZERO_WORD &&
      cleared.publicKeyHash === done.publicKeyHash && cleared.policyEpoch === done.policyEpoch &&
      cleared.txHashes.length === (action === "cancel" ? 2 : 1), "queue consumed without key or epoch change");
  }
}

await mkdir(join(out, "shots"), { recursive: true });
try {
  await withStack(async () => {
    const daemon = await startDaemon({ ttl: 3600 });
    try {
      const bridge = await startBridge(config, { QS_SIGNER_ENDPOINT: daemon.host, QS_SIGNER_TOKEN_FILE: daemon.tokenFile });
      try { await run(new PQCSignerClient(daemon.host, daemon.tokenFile)); }
      finally { await bridge.stop(); }
    } finally { await daemon.stop(); }
  });
  check(!process.argv.includes("--shots") || screenshots.every(s => "bytes" in s), "requested captures complete");
  report.result = "passed";
} catch (error) {
  report.result = "failed";
  report.error = stage + ": " + (error as Error).message;
  console.error(report.error);
  process.exitCode = 1;
} finally {
  await save();
  console.log(report.result, evidence, steps.length, "steps", assertions.length, "assertions");
}
