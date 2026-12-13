/**
 * Run from the checkout root with Windows Node 26: node scripts/phase7_e2e.ts
 * Requires the T1 WSL binaries/fixture, CLI Foundry artifacts and debug signer
 * described in bundler/README.md and apps/cli/README.md. Ports 8545, 3000,
 * 8080 must be free. Each run owns a new chain, signer and CLI working directory.
 */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { networkError } from "../apps/cli/chain.ts";
import { reportError } from "../apps/cli/local.ts";
import { LoopbackRpcClient, RpcError, RpcTransportError, decodeBundlerError } from "../packages/sdk/bundler/index.ts";
import { signerBinary, startDaemon } from "../packages/sdk/signer/test-daemon.ts";
import { fromRpcUserOperation, getUserOpHash } from "../packages/sdk/userop/index.ts";
import type { RpcHex, RpcUserOperation } from "../packages/sdk/types/index.ts";
import { addressWord, bytes, dynamic, hex, selector, tuple, word } from "../packages/sdk/userop/abi.ts";
import { binarySha, profile, withStack } from "./phase7_e2e_stack.ts";
import type { Proposal } from "./phase7_e2e_stack.ts";

const anvil = "http://127.0.0.1:8545";
const rundler = "http://127.0.0.1:3000";
const ep = "0x0000000071727de22e5e9d8baf0edac6f37da032";
const target = 8_388_608;
const chain = new LoopbackRpcClient(anvil, 150_000);
// Windows to WSL forwarding can reset individual sockets. Retry only
// read-only Anvil requests, never a transaction or Bundler submission.
async function readRpc(method: string, params: unknown[]) {
  try {
    return await chain.call(method, params);
  } catch (error) {
    if (!(error instanceof RpcTransportError) || error.code !== "network") throw error;
    await delay(250);
    return chain.call(method, params);
  }
}
const bundler = new LoopbackRpcClient(rundler, 150_000);
const sha = (data: Buffer | string) => createHash("sha256").update(data).digest("hex");
const baseline = await readFile("docs/archive/phase6/gas-verdict.json");
assert.equal(sha(baseline), "a310f71c580121b88235f5825d9febe107d146885db4e5233961be26b1fe2d01");
const phase6 = JSON.parse(baseline.toString());
assert.equal(phase6.caps.selectionTarget, target);
type Mode = "A" | "B";
const num = (value: unknown) => {
  const n = Number(BigInt(String(value)));
  assert(Number.isSafeInteger(n) && n >= 0);
  return n;
};
const decimal = (value: unknown) => BigInt(String(value)).toString();
const addr = (value: string) => "0x" + value.slice(-40);
const zero = "0x" + "0".repeat(64);

// Independent ABI decoder. Only the HTTP transport is shared with the SDK.
// Pin reads at the head and retain the state root as a second no-change check.
async function snapshot(account: RpcHex, name: string) {
  const block = await readRpc("eth_getBlockByNumber", ["latest", false]) as Record<string, string>;
  const at = { blockHash: block.hash, requireCanonical: true };
  const call = async (signature: string, count: number, args = "", to: string = account) => {
    const id = Buffer.from(keccak_256(Buffer.from(signature))).toString("hex").slice(0, 8);
    const result = String(await readRpc("eth_call", [{ to, data: "0x" + id + args }, at]));
    assert.equal(result.length, 2 + count * 64);
    return Array.from({ length: count }, (_, i) => "0x" + result.slice(2 + i * 64, 66 + i * 64));
  };
  const sender = account.slice(2).padStart(64, "0");
  const [registry, hashes, version, storage, point, nonce, deposit, eth, chainId, code, guardians] = await Promise.all([
    call("registryState()", 8), call("precomputedCodeHashes()", 2), call("guardianSetVersion()", 1),
    call("storageMode()", 1), call("entryPoint()", 1), call("getNonce(address,uint192)", 1, sender + zero.slice(2), ep),
    call("balanceOf(address)", 1, sender, ep), readRpc("eth_getBalance", [account, at]), readRpc("eth_chainId", []),
    readRpc("eth_getCode", [account, at]),
    Promise.all([0, 1, 2].map(async index => {
      const g = await call("guardianState(uint8)", 6, String(index).padStart(64, "0"));
      const algorithm = num(g[1]), configured = num(g[2]) === 1;
      return { index, pkHash: g[0]!, algorithm, configured, ecdsaAddress: addr(g[3]!), aCodeHash: g[4], tCodeHash: g[5],
        algorithmName: !configured ? "UNCONFIGURED" : algorithm === 257 ? "ML-DSA-44" : "ECDSA" };
    })),
  ]);
  const pkHash = registry[4]!;
  const status = {
    profile: name, storageMode: ["A", "B"][num(storage[0])], deployed: code !== "0x",
    account, chainId: decimal(chainId), entryPoint: addr(point[0]!), blockNumber: decimal(block.number),
    mode: ["", "LEGACY", "HYBRID", "POST_QUANTUM"][num(registry[1])], policyEpoch: decimal(registry[2]),
    keyVersion: decimal(registry[5]), guardianSetVersion: decimal(version[0]), ecdsaSigner: addr(registry[0]!),
    keyId: registry[3], pkHash, ready: num(registry[7]) === 1, precomputedCodeHashes: { a: hashes[0], t: hashes[1] },
    guardians, pqGuardiansReady: guardians.every(g => g.configured && g.algorithm === 257 && g.pkHash !== zero &&
      g.pkHash !== pkHash) && new Set(guardians.map(g => g.pkHash)).size === 3,
    nonce: decimal(nonce[0]), deposit: decimal(deposit[0]), ethBalance: decimal(eth),
  };
  return { blockHash: block.hash, stateRoot: block.stateRoot, paramSet: num(registry[6]), status };
}

// Rundler can return -32507 without an AA code. Replay precisely the rejected
// operation with eth_call (never a transaction) to observe EntryPoint's own error.
async function replay(op: RpcUserOperation) {
  const u = fromRpcUserOperation(op);
  const data = hex(Buffer.concat([
    selector("handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)"),
    word(64), addressWord(u.sender), word(1), word(32),
    tuple(addressWord(u.sender), word(u.nonce), dynamic(bytes(u.initCode)), dynamic(bytes(u.callData)),
      bytes(u.accountGasLimits), word(u.preVerificationGas), bytes(u.gasFees), dynamic(bytes(u.paymasterAndData)),
      dynamic(bytes(u.signature))),
  ]));
  try {
    await readRpc("eth_call", [{ to: ep, data }, "latest"]);
  } catch (error) {
    if (!(error instanceof RpcError)) throw error;
    const { entryPointCode, revert } = error.decoded;
    assert(entryPointCode && revert?.opIndex === 0n);
    return { code: entryPointCode, reason: revert.reason, inner: revert.inner };
  }
  throw new Error("Rejected operation unexpectedly succeeded in handleOps");
}

const reference: Record<string, string> = {
  "send-legacy": "legacyExecute", register: "register", "migrate-hybrid": "legacyToHybrid",
  "send-hybrid": "hybridExecute", "guardian-0": "hybridGuardian0", "guardian-1": "hybridGuardian1",
  "guardian-2": "hybridGuardian2", "migrate-pq": "hybridToPQ", "send-pq": "pqExecute", rotate: "pqMLDSARotate",
};
const prep = (role: string) => ["A", "T"].map(part => role + "/" + part);
const stages = [
  "send-legacy", "bad-signature", ...prep("register"), "register", "old-epoch",
  ...["guardian-0", "guardian-1", "guardian-2", "rotation"].flatMap(role => prep("prepare-public-key-data/" + role)),
  "migrate-hybrid", "send-hybrid", "guardian-0", "guardian-1", "guardian-2", "migrate-pq", "send-pq",
  "pq-downgrade", "verification-500k", "rotate",
];
const expectedCodes: Record<string, string[]> = {
  "bad-signature": ["AA24"], "old-epoch": ["AA22", "AA23"], "pq-downgrade": ["AA23"],
  "verification-500k": ["AA23", "AA26"], "hybrid-missing-leg": ["AA24"], "hybrid-empty-field": ["AA23"],
};
const fields = (op: Record<string, unknown>) => ({
  preVerificationGas: num(op.preVerificationGas), verificationGasLimit: num(op.verificationGasLimit),
  callGasLimit: num(op.callGasLimit),
});
type Gas = ReturnType<typeof fields>;
async function estimate(op: RpcUserOperation) {
  // Nonzero supplied limits suppress estimation in locked Rundler v0.7.
  const { preVerificationGas, verificationGasLimit, callGasLimit, ...request } = op;
  const result = await bundler.call("eth_estimateUserOperationGas", [request, ep]) as Record<string, string>;
  return { signedLimits: fields({ preVerificationGas, verificationGasLimit, callGasLimit }), estimate: fields(result) };
}
function compare(mode: Mode, stage: string, signed: Gas, gasUsed: number, gas: number) {
  if (!reference[stage]) {
    assert(stage.includes("/"));
    return null;
  }
  const key = mode + "." + reference[stage];
  const { receiptGasUsed, outerGasLimit, signedLimits } = phase6.records[key];
  return { key, receiptGasUsed, outerGasLimit, signedLimits, delta: {
    receiptGasUsed: gasUsed - receiptGasUsed, outerGasLimit: gas - outerGasLimit,
    verification: signed.verificationGasLimit - signedLimits.verification,
    execution: signed.callGasLimit - signedLimits.execution,
    preVerification: signed.preVerificationGas - signedLimits.preVerification,
  } };
}

async function measure(mode: Mode, stage: string, proposal: Proposal, receipt: Record<string, unknown>,
  limits: Awaited<ReturnType<typeof estimate>>) {
  const { transactionHash } = receipt.receipt as Record<string, string>;
  const tx = await readRpc("eth_getTransactionByHash", [transactionHash]) as Record<string, string>;
  const mined = await readRpc("eth_getTransactionReceipt", [transactionHash]) as Record<string, string>;
  assert.equal(tx.to, ep);
  assert.equal(tx.hash, mined.transactionHash);
  assert.equal(tx.hash, transactionHash);
  assert.equal(proposal.hash, receipt.userOpHash);
  assert.equal(proposal.sender, String(receipt.sender).toLowerCase());
  const gas = num(tx.gas), gasUsed = num(mined.gasUsed), status = num(mined.status);
  assert(gasUsed <= gas && gas <= phase6.caps.builderHardCap);
  assert.equal(gasUsed, num((receipt.receipt as Record<string, string>).gasUsed));
  assert.equal(status, 1);
  assert.equal(receipt.success, true);
  return {
    mode, stage, userOpHash: proposal.hash, txHash: transactionHash, blockNumber: num(mined.blockNumber),
    status, userOpSuccess: receipt.success, ...limits, actualGasUsed: num(receipt.actualGasUsed),
    receiptGasUsed: gasUsed, outerTx: { gas, gasUsed }, proposal, headroom: {
      selection: target - proposal.gas, outerVsSelection: target - gas, builderHardCap: phase6.caps.builderHardCap - gas,
      transactionCap: phase6.caps.transactionCap - gas, unusedTxGas: gas - gasUsed,
    },
    phase6: compare(mode, stage, limits.signedLimits, gasUsed, gas),
  };
}
type RecordGas = Awaited<ReturnType<typeof measure>>;
const records: RecordGas[] = [];

async function journey(mode: Mode, cwd: string, daemon: Awaited<ReturnType<typeof startDaemon>>, proposals: Proposal[]) {
  const name = "t5-" + mode.toLowerCase();
  const env = { ...process.env, QS_SIGNER_ENDPOINT: daemon.host, QS_SIGNER_TOKEN_FILE: daemon.tokenFile,
    QS_RPC_URL: anvil, QS_BUNDLER_URL: rundler };
  delete (env as NodeJS.ProcessEnv).QS_ECDSA_KEY;
  delete (env as NodeJS.ProcessEnv).QS_NEW_ECDSA_KEY;
  const cli = async (...args: string[]) => {
    const { stdout, stderr } = await promisify(execFile)(process.execPath,
      [resolve("apps/cli/index.ts"), ...args, "--profile", name, "--json"], { cwd, env, windowsHide: true, timeout: 1_800_000 })
      .catch(error => {
        let code = "no structured error";
        try {
          const failure = JSON.parse(error.stderr);
          code = [failure.stage, failure.code, failure.rpcMethod].join(" ");
        } catch { /* Never print the unparsed output. */ }
        throw new Error("CLI " + args[0] + " failed " + code);
      });
    assert(!stderr);
    return JSON.parse(stdout);
  };
  const comparisons: { stage: string; chain: Awaited<ReturnType<typeof snapshot>>; diff: string[] }[] = [];
  const failures: { stage: string; source: string; output: ReturnType<typeof reportError>;
    entryPoint: Awaited<ReturnType<typeof replay>>; before: object; after: object; unchanged: boolean }[] = [];
  const check = async (stage: string, sender: RpcHex) => {
    const chain = await snapshot(sender, name);
    const status = await cli("status");
    assert.deepEqual(status, chain.status, "status mismatch at " + stage);
    assert.equal(chain.status.storageMode, mode);
    assert.equal(chain.status.entryPoint, ep);
    comparisons.push({ stage, chain, diff: [] });
    return chain;
  };
  async function reject(stage: string, op: RpcUserOperation, id: number, scripted = false) {
    const before = await snapshot(op.sender, name);
    const response = await forward("eth_sendUserOperation", [op, ep], id);
    assert(response.error, "Negative control accepted");
    const decoded = decodeBundlerError(response.error);
    const output = reportError(networkError(new RpcError("eth_sendUserOperation", decoded)));
    const entryPoint = await replay(op);
    assert(expectedCodes[stage]!.includes(entryPoint.code), "Unexpected EntryPoint error at " + stage);
    if (entryPoint.code === "AA24") assert(decoded.code === -32507 || decoded.entryPointCode === "AA24");
    else assert.equal(decoded.entryPointCode, entryPoint.code);
    const after = await check(stage, op.sender);
    assert.deepEqual(before, after, "Rejected operation changed chain state");
    const proof = (s: typeof before) => ({ blockHash: s.blockHash, stateRoot: s.stateRoot, snapshotSha256: sha(JSON.stringify(s)) });
    failures.push({ stage, source: scripted ? "script using CLI networkError/reportError" : "CLI demo",
      output, entryPoint, before: proof(before), after: proof(after), unchanged: true });
    return response;
  }

  let cursor = 0;
  let pending: { stage: string; hash: string; limits: Awaited<ReturnType<typeof estimate>> } | undefined;
  let fault: unknown;
  async function forward(method: string, params: unknown[], id: number) {
    const response = await fetch(rundler, { method: "POST", redirect: "error", signal: AbortSignal.timeout(150_000),
      headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id, method, params }) });
    assert(response.ok);
    const result = await response.json();
    assert.equal(result.id, id);
    return result;
  }
  async function intercept(method: string, params: unknown[], id: number) {
    if (method === "eth_sendUserOperation") {
      const op = params[0] as RpcUserOperation;
      const stage = stages[cursor++];
      assert(stage && !pending && params[1] === ep);
      console.log(mode, stage);
      if (cursor === 1) await check("create", op.sender);
      if (expectedCodes[stage]) return reject(stage, op, id);
      if (stage === "send-hybrid") {
        // The last tail starts at 416. Preserve ECDSA, the signed fields and
        // all offsets. A literal omission is structurally different from a
        // missing proof represented by the canonical 2,420-byte blank slot.
        const sig = bytes(op.signature, 2880);
        assert.equal(sig.readUInt32BE(444), 2420);
        await reject("hybrid-empty-field", { ...op, signature: hex(Buffer.concat([sig.subarray(0, 416), word(0)])) }, id, true);
        sig.fill(0, 448);
        await reject("hybrid-missing-leg", { ...op, signature: hex(sig) }, id, true);
      }
      const limits = await estimate(op);
      const hash = getUserOpHash(fromRpcUserOperation(op), ep, 31337n);
      const response = await forward(method, params, id);
      assert.equal(response.result, hash, "Positive send failed at " + stage);
      pending = { stage, hash, limits };
      return response;
    }
    assert(["eth_supportedEntryPoints", "eth_getUserOperationReceipt"].includes(method));
    const response = await forward(method, params, id);
    if (method === "eth_getUserOperationReceipt" && response.result) {
      assert(pending && pending.hash === response.result.userOpHash);
      const proposal = proposals[records.length];
      assert(proposal, "No matching proposal");
      const result = await measure(mode, pending.stage, proposal, response.result, pending.limits);
      console.log("Mined", mode, pending.stage, "proposal", proposal.gas, "sent", result.outerTx.gas);
      const { status } = await check(pending.stage, proposal.sender as RpcHex);
      assert.equal(num(status.blockNumber), result.blockNumber);
      assert.equal(num(status.nonce), num(response.result.nonce) + 1);
      records.push(result);
      pending = undefined;
    }
    return response;
  }
  const proxy = createServer(async (req, res) => {
    try {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk);
      const { method, params, id } = JSON.parse(Buffer.concat(chunks).toString());
      const result = await intercept(method, params, id);
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(result));
    } catch (error) {
      fault ??= error;
      res.writeHead(502).end();
    }
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  try {
    const bound = proxy.address();
    assert(bound && typeof bound === "object");
    const demo = await cli("demo", "--mode", mode, "--bundler", "http://127.0.0.1:" + bound.port);
    assert.equal(cursor, stages.length);
    assert(!pending && demo.created.deployed);
    assert.equal(demo.created.account, comparisons[0]!.chain.status.account);
    assert.equal(demo.created.mode, "LEGACY");
    assert.deepEqual(demo.negative.map((item: { control: string }) => item.control),
      failures.filter(f => f.source === "CLI demo").map(f => f.stage));
    for (const item of demo.negative) {
      const { control, rejected, unchanged, enforcement: _enforcement, verificationCap: _cap, ...output } = item;
      assert(rejected && unchanged);
      const evidence = failures.find(f => f.stage === control)!;
      assert.deepEqual(output, evidence.output);
      evidence.output = output;
    }
    assert.equal(demo.negative.length, 4);
    const p = demo.positive;
    assert.equal(p.hybridMigration.after.mode, "HYBRID");
    assert.equal(p.pqMigration.after.mode, "POST_QUANTUM");
    assert.equal(p.rotate.after.keyVersion, "2");
    assert(demo.status.pqGuardiansReady && demo.status.ecdsaSigner === addr(zero));
    const ordered = [p.legacy, ...p.register.preparation, p.register.receipt,
      ...demo.preparedKeys.flatMap((k: { preparation: object[] }) => k.preparation),
      p.hybridMigration.receipt, p.hybrid, ...p.guardians.map((g: { receipt: object }) => g.receipt),
      p.pqMigration.receipt, p.pq, p.rotate.receipt];
    const positive = records.filter(r => r.mode === mode).map(({ stage, userOpHash, txHash, status, userOpSuccess }) =>
      ({ stage, userOpHash, txHash, status, userOpSuccess }));
    assert.equal(positive.length, 20);
    assert.deepEqual(ordered.map(item => item.userOpHash), positive.map(item => item.userOpHash));
    const last = await check("status", demo.created.account);
    assert.deepEqual(demo.status, last.status);
    return { mode, account: demo.created.account, positive, failures, comparisons };
  } catch (error) {
    throw fault ?? error;
  } finally {
    proxy.close();
  }
}

async function main() {
  const cwd = await mkdtemp(resolve("target/phase7-e2e-"));
  try {
    await withStack(async proposals => {
      // WSL readiness precedes Windows loopback forwarding on cold starts.
      for (let attempt = 0; ; attempt++) {
        try {
          assert.equal(num(await readRpc("eth_blockNumber", [])), 0);
          const supported = await bundler.call("eth_supportedEntryPoints", []) as string[];
          assert.deepEqual(supported.map(address => address.toLowerCase()), [ep]);
          break;
        } catch (error) {
          if (!(error instanceof RpcTransportError) || error.code !== "network" || attempt >= 20) throw error;
          await delay(500);
        }
      }
      const environment = {
        node: process.version, anvil: await readRpc("web3_clientVersion", []), chainId: num(await readRpc("eth_chainId", [])),
        hardfork: "Prague", blockGasLimit: 60_000_000, entryPoint: ep, entryPointVersion: "0.7",
        rundler: { version: "0.11.0", commit: "ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd", binarySha256: binarySha,
          profile, maxVerificationGas: 8_000_000, ratio: 0.5, selectionTarget: target },
        signer: { name: "quantumsafe-mldsa", packageVersion: "0.1.0", binarySha256: sha(await readFile(signerBinary)) },
      };
      assert.equal(environment.chainId, 31337);
      const daemon = await startDaemon({ root: join(cwd, "signer"), ttl: 3600 });
      const modes = [];
      try {
        for (const mode of ["A", "B"] as const) modes.push(await journey(mode, cwd, daemon, proposals));
      } finally {
        await daemon.stop();
      }
      assert.equal(proposals.length, records.length);
      assert.equal(new Set(proposals.map(p => p.hash)).size, records.length);
      const maxProposal = Math.max(...records.map(r => r.proposal.gas));
      const maxBundle = Math.max(...records.map(r => r.outerTx.gas));
      const summary = {
        included: records.length, phase6Matched: records.filter(r => r.phase6).length,
        maxProposal, proposalMargin: target - maxProposal, maxOuterGasLimit: maxBundle, outerMargin: target - maxBundle,
        maxReceiptGasUsed: Math.max(...records.map(r => r.receiptGasUsed)),
        maxActualGasUsed: Math.max(...records.map(r => r.actualGasUsed)),
        proposalAboveTarget: records.filter(r => r.proposal.gas > target).length,
        outerAboveTarget: records.filter(r => r.outerTx.gas > target).length,
        allPackedAtRatio05: true, allProposalsWithinTarget: maxProposal <= target, tuning: false,
        verdict: maxProposal <= target ? "All measured operations packed within the unchanged 0.5 proposal target."
          : "All packed at 0.5, but proposals exceeded the selection target. Escalate the negative margin for review. No tuning.",
        peak: records.filter(r => r.proposal.gas === maxProposal).map(r => [r.mode, r.stage]),
      };
      const shared = { generatedAt: new Date().toISOString(), environment,
        limitations: ["Local demo only, sequential one-UserOp bundles, disposable keys. No public network or throughput inference.",
          "The 0.5 selection target applies before the builder buffer. Report sent limits separately against both target and hard cap.",
          "The 500k control uses the CLI signed verification limit on the ADR-009 lane, not a separate canonical pool."],
      };
      const e2e = { ...shared, methods: [
        "Unmodified CLI demo --json, intercepted only at loopback Bundler RPC. Positive hashes reconciled in CLI order.",
        "Fresh status --json after setup, each mined receipt, each rejection and final status. Full deep equality with independent ABI reads pinned by block hash. Profile is the requested local name. A/T substeps are listed individually.",
        "Rejections include the exact CLI error fields or identified script output through the same CLI decoder. Replay via eth_call handleOps derives the AA code independently. Compare complete before/after snapshots including block hash and state root. SHA-256 covers compact JSON of the corresponding chain object.",
        "Hybrid probes reuse the valid EXECUTE and ECDSA leg before submission. A literal empty tail violates the envelope length (AA23). An absent proof in the required 2420-byte slot (all zeros) tests signature failure (AA24).",
      ], comparisons: modes.reduce((n, m) => n + m.comparisons.length, 0), differences: 0, modes };
      const gas = { ...shared, baselineSha256: sha(baseline), caps: phase6.caps, methods: [
        "Immediately before each positive send, call eth_estimateUserOperationGas on the same signed payload omitting only the three gas fields to force estimation. Simulated hash differs. Submit the original unchanged.",
        "Match ordered single-op Rundler proposal and Selected bundle log pairs by exact sender and UserOp hash. Check the Bundler receipt against Anvil transaction and receipt. actualGasUsed is UserOp accounting.",
        "Locked ea3deb99 crates/builder/src/bundle_proposer.rs:1722-1766 limits the logged proposals by max bundle gas. Lines 1001-1026 and 1122-1133 apply the hard cap to the candidate, then retain a qualifying operation crossing the target and skip subsequent operations.",
        "Delta = T5 minus matching Phase 6 record. Null denotes A/T preparation without a Phase 6 counterpart. Different keys, signed limits and outer gas methods prevent attributing deltas solely to Bundler overhead.",
      ], summary, records };
      for (const [file, data] of [["e2e-integration", e2e], ["bundler-gas-comparison", gas]] as const) {
        const path = "docs/archive/phase7/" + file + ".json";
        const temp = join(cwd, file + ".json");
        await writeFile(temp, JSON.stringify(data, null, 2) + "\n");
        await rename(temp, path);
      }
      console.log(JSON.stringify({ comparisons: e2e.comparisons, ...summary }));
      // Exit zero denotes completed measurement. A negative margin is a
      // reportable finding, independent of inclusion and process success.
    });
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}
main().catch(error => {
  // Do not dump CLI command output, RPC bodies, stack logs or credentials.
  const message = error instanceof Error ? error.message.split("\n")[0]! : "unknown failure";
  console.error(message.replace(/(?:0x)?[a-f0-9]{32,}/gi, "[redacted]").slice(0, 160),
    error?.stack?.match(/phase7_e2e\w*\.ts:\d+/)?.[0], error?.code);
  process.exitCode = 1;
});
