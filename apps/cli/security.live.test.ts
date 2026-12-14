import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { argon2Sync, createDecipheriv, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { createServer, request } from "node:http";
import type { IncomingMessage } from "node:http";
import { isAbsolute, join, relative, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { LoopbackRpcClient } from "../../packages/sdk/bundler/index.ts";
import { startDaemon } from "../../packages/sdk/signer/test-daemon.ts";
import { createLocalEcdsaSigner } from "../../packages/sdk/wallet/index.ts";

const script = fileURLToPath(new URL("./index.ts", import.meta.url));
const fields = ["account", "storageMode", "chainId", "entryPoint", "factory", "validator",
  "mldsaKeyHandle", "mldsaPkHash", "ecdsaAddress"].sort();
const recipient = "0x000000000000000000000000000000000000beef";

async function readBody(stream: IncomingMessage) {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(chunk);
  return Buffer.concat(chunks);
}

async function capture(upstream: string) {
  const target = new URL(upstream);
  // Use the SDK's exact loopback policy before opening the listener.
  new LoopbackRpcClient(upstream);
  const requests: Buffer[] = [], responses: Buffer[] = [];
  const methods = new Map<string, number>();
  const server = createServer(async (incoming, outgoing) => {
    try {
      const body = await readBody(incoming);
      requests.push(body);
      const { method } = JSON.parse(body.toString("utf8"));
      methods.set(method, (methods.get(method) ?? 0) + 1);
      const forwarded = request(target, {
        method: incoming.method ?? "POST",
        agent: false,
        headers: { "content-type": "application/json", "content-length": body.length },
        signal: AbortSignal.timeout(155_000),
      }, async (response) => {
        try {
          const data = await readBody(response);
          responses.push(data);
          outgoing.writeHead(response.statusCode ?? 502, { "content-type": "application/json", "content-length": data.length });
          outgoing.end(data);
        } catch {
          outgoing.writeHead(502).end();
        }
      });
      forwarded.on("error", () => outgoing.writeHead(502).end());
      forwarded.end(body);
    } catch {
      outgoing.writeHead(400).end();
    }
  });
  await new Promise<void>((ready, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", ready);
  });
  const bound = server.address();
  assert.ok(bound && typeof bound === "object");
  return {
    endpoint: `http://127.0.0.1:${bound.port}`, requests, responses, methods,
    close: () => new Promise<void>((done, reject) => server.close((error) => error ? reject(error) : done())),
  };
}

function child(cwd: string, env: NodeJS.ProcessEnv, args: string[], input?: string) {
  return new Promise<{ code: number | null; out: Buffer; err: Buffer }>((resolve, reject) => {
    const cli = spawn(process.execPath, [script, ...args], {
      cwd, env, windowsHide: true, signal: AbortSignal.timeout(1_800_000),
    });
    const stdout: Buffer[] = [], stderr: Buffer[] = [];
    cli.stdout.on("data", (chunk: Buffer) => stdout.push(chunk));
    cli.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
    cli.stdin.on("error", () => {});
    cli.stdin.end(input);
    cli.once("error", () => reject(new Error("CLI child process failed")));
    cli.once("close", (code) => resolve({ code, out: Buffer.concat(stdout), err: Buffer.concat(stderr) }));
  });
}

/** Audit only a disposable test record. The CLI never reads signer records or sees their password. */
function expandedTestKey(record: Buffer, password: Buffer) {
  assert.equal(record.length, 3967);
  const key = argon2Sync("argon2id", {
    message: password, nonce: record.subarray(1363, 1379), parallelism: 1,
    tagLength: 32, memory: 19 * 1024, passes: 2,
  });
  let decrypted: Buffer | undefined;
  let final: Buffer | undefined;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, record.subarray(1379, 1391));
    decipher.setAAD(record.subarray(0, 51));
    decipher.setAuthTag(record.subarray(-16));
    decrypted = decipher.update(record.subarray(1391, -16));
    final = decipher.final();
    return Buffer.concat([decrypted, final]);
  } finally {
    key.fill(0);
    decrypted?.fill(0);
    final?.fill(0);
  }
}

function assertIsolated(surfaces: ReadonlyArray<readonly [string, Buffer[]]>, ecdsa: Buffer[], expanded: Buffer[]) {
  const ecdsaHex = new Set(ecdsa.map((secret) => secret.toString("hex")));
  const mldsaHex = new Set<string>();
  for (const key of expanded) {
    assert.equal(key.length, 2560);
    // The serialized expanded key is rho || K || tr || s1 || s2 || t0.
    // rho and tr are public. Scan every 16-byte window within the private components.
    for (const part of [key.subarray(32, 64), key.subarray(128)]) {
      for (let offset = 0; offset <= part.length - 16; offset++) {
        mldsaHex.add(part.subarray(offset, offset + 16).toString("hex"));
      }
    }
  }
  const containsWindow = (run: string, stride: number) => {
    for (let offset = 0; offset <= run.length - 32; offset += stride) {
      if (mldsaHex.has(run.slice(offset, offset + 32)) || ecdsaHex.has(run.slice(offset, offset + 64))) return true;
    }
    return false;
  };
  try {
    for (const [label, bodies] of surfaces) {
      for (const body of bodies) {
        assert.ok(!containsWindow(body.toString("hex"), 2), `Raw private-key bytes in ${label}`);
        for (const match of body.toString("latin1").toLowerCase().matchAll(/[a-f0-9]{32,}/gu)) {
          assert.ok(!containsWindow(match[0], 1), `Hexadecimal private-key bytes in ${label}`);
        }
      }
    }
  } finally {
    ecdsaHex.clear();
    mldsaHex.clear();
  }
}

test("live CLI captures complete Anvil and Rundler request/response bodies with zero private-key leaks", { timeout: 1_920_000 }, async (t) => {
  const runtime = resolve(".quantumsafe-local");
  await mkdir(runtime, { recursive: true, mode: 0o700 });
  const work = await mkdtemp(join(runtime, "security-"));
  const workRelative = relative(runtime, resolve(work));
  assert.ok(/^security-[a-z0-9]+$/iu.test(workRelative) && !isAbsolute(workRelative));
  const password = Buffer.from(randomBytes(32).toString("hex"));
  const ecdsa = Array.from({ length: 2 }, () => Buffer.from(secp256k1.utils.randomSecretKey()));
  const auditKeyInput = () => "0x" + ecdsa[0]!.toString("hex") + "\n";
  const expanded: Buffer[] = [];
  const stop: (() => Promise<void>)[] = [];
  t.after(async () => {
    try {
      const results = await Promise.allSettled(stop.reverse().map((close) => close()));
      for (const result of results) if (result.status === "rejected") throw result.reason;
    } finally {
      for (const secret of [password, ...ecdsa, ...expanded]) secret.fill(0);
      await rm(work, { recursive: true, force: true });
    }
  });
  const rpc = await capture(process.env.QS_TEST_RPC ?? "http://127.0.0.1:8545");
  stop.push(rpc.close);
  const bundler = await capture(process.env.QS_TEST_BUNDLER ?? "http://127.0.0.1:3000");
  stop.push(bundler.close);
  const canonical = process.env.QS_TEST_CANONICAL_BUNDLER ? await capture(process.env.QS_TEST_CANONICAL_BUNDLER) : undefined;
  if (canonical) stop.push(canonical.close);
  const daemon = await startDaemon({ root: join(work, "signer"), password, ttl: 3600 });
  stop.push(daemon.stop);
  const env = { ...process.env, QS_RPC_URL: rpc.endpoint, QS_BUNDLER_URL: bundler.endpoint,
    QS_SIGNER_ENDPOINT: daemon.host, QS_SIGNER_TOKEN_FILE: daemon.tokenFile };
  delete (env as NodeJS.ProcessEnv).QS_ECDSA_KEY;
  delete (env as NodeJS.ProcessEnv).QS_NEW_ECDSA_KEY;
  const outputs: Buffer[] = [], profileBodies: Buffer[] = [];
  const verified: string[] = [];
  const run = async (label: string, args: string[], options: { expected?: string; input?: string; human?: boolean } = {}) => {
    const { code, out, err } = await child(work, env, [...args, ...(options.human ? [] : ["--json"])], options.input);
    outputs.push(out, err);
    const body = code === 0 ? out : err;
    let result;
    try { result = options.human ? body.toString("utf8") : JSON.parse(body.toString("utf8")); }
    catch { throw new Error(`${label} did not produce structured output`); }
    if (options.expected) {
      assert.equal(code, 1, label);
      assert.equal(result.code, options.expected, label);
    } else {
      if (code !== 0) {
        const safe = (value: unknown) => typeof value === "string" ? value
          .replace(/(?:0x)?[a-f0-9]{32,}|[a-z0-9+/_=-]{40,}/giu, "[redacted]")
          .replace(/[^a-z\d_ .()[\]:,%-]/giu, " ").slice(0, 200) : "";
        throw new Error(`${label} failed (${safe(result?.code)} ${safe(result?.stage)} ${safe(result?.rpcMethod)}) ${safe(result?.reason)}`);
      }
      assert.equal(err.length, 0, label);
    }
    verified.push(label);
    t.diagnostic(label);
    return result;
  };

  const helps = [
    [], ["account"], ["account", "create"], ["account", "import"], ["status"], ["send"],
    ["register"], ["migrate"], ["rotate"], ["guardian"], ["demo"],
  ];
  for (const help of helps) {
    const label = [...help, "--help"].join(" ");
    assert.match(await run(label, [...help, "--help"], { human: true }), /^Usage:/u);
  }
  const preflightCount = rpc.requests.length + bundler.requests.length;
  await run("non-loopback signer rejected before network", ["account", "create", "--mode", "A",
    "--signer-endpoint", "198.51.100.1:3000"], { expected: "invalid_host" });
  await run("raw-key flag rejected before network", ["account", "create", "--mode", "A",
    "--private-key", "unsupported-source"], { expected: "INVALID_OPTIONS" });
  await run("malformed amount rejected before network", ["send", "--profile", "audit", "--to", recipient,
    "--value=-1"], { expected: "INVALID_VALUE" });
  await run("path traversal rejected before network", ["status", "--profile", "../audit"], { expected: "INVALID_PROFILE" });
  assert.equal(rpc.requests.length + bundler.requests.length, preflightCount);

  const predicted = await run("account create A counterfactual", ["account", "create", "--mode", "A", "--profile", "audit",
    "--ecdsa-stdin"], { input: auditKeyInput() });
  assert.equal(predicted.deployed, false);
  const deployed = await run("account create A deploy", ["account", "create", "--mode", "A", "--profile", "audit", "--deploy"]);
  assert.equal(deployed.account, predicted.account);
  assert.equal(deployed.deployed, true);
  const send = await run("send LEGACY", ["send", "--profile", "audit", "--to", recipient, "--value", "1", "--ecdsa-stdin"],
    { input: auditKeyInput() });
  assert.equal(send.success, true);
  const registered = await run("register A plus A/T preparation", ["register", "--profile", "audit", "--ecdsa-stdin"],
    { input: auditKeyInput() });
  assert.equal(registered.after.keyVersion, "1");
  assert.equal(registered.preparation.length, 2);
  const imported = await run("account import A with verified handle", ["account", "import", "--profile", "imported", "--address",
    deployed.account, "--mldsa-handle", deployed.mldsaKeyHandle, "--ecdsa-stdin"], {
    input: auditKeyInput(),
  });
  assert.equal(imported.mldsaHandleVerified, true);
  assert.match(await run("status human output", ["status", "--profile", "imported"], { human: true }), /LEGACY/u);
  const rotated = await run("rotate ECDSA", ["rotate", "--profile", "audit", "--algorithm", "ecdsa", "--ecdsa-stdin"],
    { input: auditKeyInput() });
  assert.ok(BigInt(rotated.after.policyEpoch) > BigInt(rotated.before.policyEpoch));
  const newKeyPath = join(work, "replacement.key");
  await writeFile(newKeyPath, ecdsa[1]!.toString("hex") + "\n", { mode: 0o600 });
  try {
    const guardian = await run("guardian ECDSA", ["guardian", "--profile", "audit", "--index", "0", "--algorithm",
      "ecdsa", "--new-ecdsa-file", newKeyPath]);
    assert.equal(guardian.after.guardianSetVersion, "1");
  } finally {
    await rm(newKeyPath, { force: true });
  }
  const migrated = await run("migrate to HYBRID", ["migrate", "--profile", "audit"]);
  assert.equal(migrated.after.mode, "HYBRID");

  const demo = await run("demo B full journey", ["demo", "--rpc", rpc.endpoint, "--bundler", bundler.endpoint,
    "--profile", "journey", ...(canonical ? ["--canonical-bundler", canonical.endpoint] : [])]);
  assert.equal(demo.created.storageMode, "B");
  for (const [key, mode] of [["legacy", "LEGACY"], ["hybrid", "HYBRID"], ["pq", "POST_QUANTUM"]] as const) {
    assert.equal(demo.positive[key].mode, mode);
    assert.equal(demo.positive[key].success, true);
    assert.ok(BigInt(demo.positive[key].nonceAfter) > BigInt(demo.positive[key].nonceBefore));
  }
  assert.equal(demo.positive.hybridMigration.after.mode, "HYBRID");
  assert.equal(demo.positive.pqMigration.after.mode, "POST_QUANTUM");
  assert.equal(demo.positive.rotate.after.keyVersion, "2");
  assert.equal(demo.status.pqGuardiansReady, true);
  assert.ok(demo.preparedKeys.every(({ preparation }: { preparation: unknown[] }) => preparation.length === 2));
  assert.deepEqual(demo.negative.map((value: { control: string }) => value.control),
    ["bad-signature", "old-epoch", "pq-downgrade", "verification-500k"]);
  assert.ok(demo.negative.every((value: { rejected: boolean; unchanged: boolean }) => value.rejected && value.unchanged));
  if (canonical) {
    assert.equal(demo.canonicalCap.enforcement, "canonical-bundler");
    assert.equal(demo.canonicalCap.rejected, true);
    assert.equal(demo.canonicalCap.unchanged, true);
  }
  await run("account import rejects wrong handle", ["account", "import", "--profile", "wrong", "--address", demo.created.account,
    "--mldsa-handle", deployed.mldsaKeyHandle], { expected: "MLDSA_MISMATCH" });

  const local = join(work, ".quantumsafe-local");
  const profiles = join(local, "profiles");
  const profileFiles = await readdir(profiles);
  assert.deepEqual(profileFiles.sort(), ["audit.json", "imported.json", "journey.json"]);
  const profileOwners = new Map<string, string>();
  for (const file of profileFiles) {
    const body = await readFile(join(profiles, file));
    profileBodies.push(body);
    const profile = JSON.parse(body.toString("utf8"));
    const configured = file === "journey.json" || file === "audit.json";
    assert.deepEqual(Object.keys(profile).sort(), configured ? [...fields, "guardianKeys"].sort() : fields);
    if (file === "audit.json") assert.deepEqual(profile.guardianKeys, [null, null, null]);
    if (file === "journey.json") {
      assert.equal(profile.guardianKeys.length, 3);
      for (const [i, key] of profile.guardianKeys.entries()) {
        assert.deepEqual(key, { keyHandle: demo.preparedKeys[i].keyHandle, pkHash: demo.status.guardians[i].pkHash });
      }
    }
    profileOwners.set(file, profile.ecdsaAddress);
  }
  const keystore = join(local, "keystore");
  const keyFiles = (await readdir(keystore)).sort();
  assert.deepEqual(keyFiles, [profileOwners.get("audit.json") + ".key", demo.created.ecdsaAddress + ".key"].sort());
  assert.equal(profileOwners.get("imported.json"), predicted.ecdsaAddress);
  for (const file of keyFiles) {
    const value = (await readFile(join(keystore, file), "ascii")).trim();
    assert.ok(/^[a-f0-9]{64}$/u.test(value));
    const secret = Buffer.from(value, "hex");
    ecdsa.push(secret);
    const signer = createLocalEcdsaSigner(secret);
    try { assert.equal(file, signer.address + ".key"); } finally { signer.destroy(); }
  }
  const generatedKeyBodies = await Promise.all(keyFiles.map((file) => readFile(join(keystore, file))));
  try {
    assertIsolated([["CLI keystore", generatedKeyBodies]], ecdsa.slice(0, 2), []);
  } finally {
    for (const body of generatedKeyBodies) body.fill(0);
  }
  const records = (await readdir(daemon.root)).filter((file) => file.endsWith(".qsk"));
  assert.equal(records.length, 6);
  for (const record of records) expanded.push(expandedTestKey(await readFile(join(daemon.root, record)), password));
  assert.throws(() => assertIsolated([["self-check", [ecdsa[0]!]]], ecdsa, expanded), /Raw private-key bytes/u);
  const probe = Buffer.from("0x" + expanded[0]!.subarray(149, 165).toString("hex").toUpperCase());
  try {
    assert.throws(() => assertIsolated([["self-check", [probe]]], ecdsa, expanded), /Hexadecimal private-key bytes/u);
  } finally {
    probe.fill(0);
  }
  assert.ok(rpc.methods.has("anvil_impersonateAccount") && rpc.methods.has("eth_sendTransaction"));
  assert.ok(bundler.methods.has("eth_sendUserOperation") && bundler.methods.has("eth_getUserOperationReceipt"));
  const captures = [["Anvil", rpc], ["Rundler", bundler], ...(canonical ? [["canonical Rundler", canonical] as const] : [])] as const;
  for (const [name, lane] of captures) assert.equal(lane.requests.length, lane.responses.length, name);
  assertIsolated([
    ...captures.flatMap(([name, lane]) => [[name + " requests", lane.requests], [name + " responses", lane.responses]] as const),
    ["CLI stdout/stderr", outputs], ["public profile JSON", profileBodies],
  ], ecdsa, expanded);
  t.diagnostic(JSON.stringify({
    verified, captures: Object.fromEntries(captures.map(([name, lane]) =>
      [name, { requestBodies: lane.requests.length, responseBodies: lane.responses.length, methods: Object.fromEntries(lane.methods) }])),
    outputStreams: outputs.length, profileCount: profileBodies.length, ecdsaCanaries: ecdsa.length,
    externalEcdsaCanaries: 2, generatedEcdsaCanaries: keyFiles.length,
    expandedMldsaCanaries: expanded.length, mldsaFragmentBytes: 16, keyMatches: 0,
    controls: demo.negative.map(({ control, code, unchanged, enforcement }: Record<string, unknown>) => ({ control, code, unchanged, enforcement })),
    ...(canonical && { canonicalControl: demo.canonicalCap }),
    receipts: Object.fromEntries(["legacy", "hybrid", "pq"].map((phase) => [phase, demo.positive[phase]])),
  }));
});
