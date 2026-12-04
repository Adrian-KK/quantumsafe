import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { argon2Sync, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { createConnection } from "node:net";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";

import { phase2 } from "./fixtures.ts";
import { signerBinary, startDaemon } from "./test-daemon.ts";

type TestDaemon = Awaited<ReturnType<typeof startDaemon>>;
type WireResponse = { status: number; headers: string; body: Buffer };
type RequestOptions = {
  host?: string | null;
  auth?: Buffer | null;
  method?: string;
  path?: string;
  contentType?: string;
  headers?: string[];
  body?: Buffer | string;
  chunked?: boolean;
};

const json = JSON.stringify;

async function wire(host: string, request: Buffer): Promise<WireResponse> {
  const port = Number(host.split(":")[1]);
  const response = await new Promise<Buffer>((resolve, reject) => {
    const socket = createConnection({ host: "127.0.0.1", port });
    const chunks: Buffer[] = [];
    socket.setTimeout(8000);
    socket.on("timeout", () => socket.destroy(new Error("HTTP boundary test timed out")));
    socket.once("connect", () => socket.write(request));
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("error", () => reject(new Error("Local HTTP boundary connection failed")));
    socket.on("end", () => resolve(Buffer.concat(chunks)));
  });
  const end = response.indexOf("\r\n\r\n");
  assert.ok(end >= 0, "expected HTTP headers");
  const headers = response.subarray(0, end).toString("latin1").toLowerCase();
  const status = Number(headers.split(" ")[1]);
  assert.ok(Number.isInteger(status), "expected HTTP status");
  return { status, headers, body: response.subarray(end + 4) };
}

function requestBytes(host: string, defaultToken: Buffer, options: RequestOptions): Buffer {
  const method = options.method ?? "GET";
  const target = options.path ?? "/health";
  const body = Buffer.from(options.body ?? "");
  const lines = [`${method} ${target} HTTP/1.1`, "Connection: close"];
  const effectiveHost = options.host === undefined ? host : options.host;
  if (effectiveHost !== null) lines.push("Host: " + effectiveHost);
  const token = options.auth === undefined ? defaultToken : options.auth;
  if (token !== null) lines.push("Authorization: Bearer " + token.toString("ascii"));
  lines.push("Content-Type: " + (options.contentType ?? "application/json"));
  lines.push(...(options.headers ?? []));
  if (options.chunked) lines.push("Transfer-Encoding: chunked");
  else if (method === "POST") lines.push("Content-Length: " + body.length);
  return Buffer.concat([
    Buffer.from(lines.join("\r\n") + "\r\n\r\n"),
    ...(options.chunked ? [Buffer.from(body.length.toString(16) + "\r\n"), body, Buffer.from("\r\n0\r\n\r\n")] : [body]),
  ]);
}

function secretVariants(secret: Buffer): Buffer[] {
  return [
    secret,
    Buffer.from(secret.toString("hex")),
    Buffer.from(secret.toString("hex").toUpperCase()),
    Buffer.from(secret.toString("base64")),
    Buffer.from(secret.toString("base64url")),
  ];
}

function logViolations(outputs: Buffer[], secrets: Buffer[]): number {
  const patterns = secrets.flatMap(secretVariants);
  try {
    return outputs.reduce((count, output) => count + patterns.filter((pattern) => output.includes(pattern)).length, 0);
  } finally {
    for (const pattern of patterns) {
      if (!secrets.includes(pattern)) pattern.fill(0);
    }
  }
}

/** Reads a key generated solely for this test, using the documented v1 record format.
 * This probe never calls a plaintext export API or writes the decrypted bytes.
 */
function decryptTestRecord(record: Buffer, password: Buffer): Buffer {
  assert.equal(record.length, 3967);
  const key = argon2Sync("argon2id", {
    message: password, nonce: record.subarray(1363, 1379), parallelism: 1,
    tagLength: 32, memory: 19 * 1024, passes: 2,
  });
  let prefix: Buffer | undefined;
  let suffix: Buffer | undefined;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, record.subarray(1379, 1391));
    decipher.setAAD(record.subarray(0, 51));
    decipher.setAuthTag(record.subarray(-16));
    prefix = decipher.update(record.subarray(1391, -16));
    suffix = decipher.final();
    return Buffer.concat([prefix, suffix]);
  } finally {
    key.fill(0);
    prefix?.fill(0);
    suffix?.fill(0);
  }
}

async function wrongPassword(root: string, password: Buffer): Promise<Buffer[]> {
  const child = spawn(signerBinary, ["serve", root, "0", "60"], {
    windowsHide: true, signal: AbortSignal.timeout(10000),
    env: { ...process.env, QS_PHASE3_LOG: "debug" },
  });
  const outputs: Buffer[] = [];
  child.stdout.on("data", (chunk: Buffer) => outputs.push(chunk));
  child.stderr.on("data", (chunk: Buffer) => outputs.push(chunk));
  const code = new Promise<number | null>((resolve, reject) => {
    child.once("close", resolve);
    child.once("error", () => reject(new Error("Wrong-password process failed to launch")));
  });
  child.stdin.on("error", () => {});
  child.stdin.write(password);
  child.stdin.end("\n");
  assert.equal(await code, 1);
  return outputs;
}

function testPassword(): Buffer {
  const entropy = randomBytes(32);
  const password = Buffer.alloc(64);
  password.write(entropy.toString("hex"), "ascii");
  entropy.fill(0);
  return password;
}

test("defensive loopback boundaries and zero-leak audit", { timeout: 90000 }, async () => {
  const root = await mkdtemp(resolve("target/phase3-audit-"));
  const keys = join(root, "keys");
  const password = testPassword();
  const wrong = testPassword();
  const fixedSeed = createHash("sha256").update("QuantumSafe Phase 4 Golden Differential test-only key v1").digest();
  const secrets = [password, wrong, fixedSeed];
  const http: Buffer[] = [];
  const processOutput: Buffer[] = [];
  const outcomes: { name: string; status: number; code?: string }[] = [];
  let server: TestDaemon | undefined;

  async function observe(
    daemon: TestDaemon, token: Buffer, name: string, status: number, options: RequestOptions = {}, code?: string,
  ): Promise<Record<string, unknown>> {
    const request = requestBytes(daemon.host, token, options);
    let response: WireResponse;
    try {
      response = await wire(daemon.host, request);
    } finally {
      request.fill(0);
    }
    http.push(response.body);
    assert.equal(response.status, status, name);
    assert.ok(!response.headers.match(/access-control-|set-cookie:/u), name);
    const data = response.body.length === 0 ? {} : JSON.parse(response.body.toString("utf8"));
    if (code !== undefined) assert.ok(data.error?.code === code, name + " code");
    outcomes.push({ name, status, ...(code === undefined ? {} : { code }) });
    return data;
  }

  async function stop(daemon: TestDaemon): Promise<void> {
    try {
      await daemon.stop();
      processOutput.push(daemon.stdout(), daemon.stderr());
    } finally {
      server = undefined;
    }
  }

  function trackToken(token: Buffer): Buffer {
    secrets.push(token, Buffer.from(token.toString("ascii"), "hex"));
    return token;
  }

  try {
    server = await startDaemon({ root: keys, password, trace: true });
    const old = trackToken(await readFile(server.tokenFile));
    await observe(server, old, "health", 200);
    const preauth: [string, number, RequestOptions, string][] = [
      ["foreign Host", 400, { host: "evil.com", auth: null }, "invalid_host"],
      ["localhost Host", 400, { host: "localhost:" + server.host.split(":")[1] }, "invalid_host"],
      ["missing Host", 400, { host: null }, "invalid_host"],
      ["duplicate Host", 400, { headers: ["Host: " + server.host] }, "invalid_host"],
      ["Origin", 403, { auth: null, headers: ["Origin: https://example.invalid"] }, "browser_request_rejected"],
      ["Referer", 403, { headers: ["Referer: https://example.invalid/"] }, "browser_request_rejected"],
      ["Sec-Fetch", 403, { headers: ["Sec-Fetch-Site: cross-site"] }, "browser_request_rejected"],
      ["Access-Control-Request", 403, { headers: ["Access-Control-Request-Headers: authorization"] }, "browser_request_rejected"],
      ["forwarding header", 403, { headers: ["X-Forwarded-Host: example.invalid"] }, "browser_request_rejected"],
      ["OPTIONS", 403, { method: "OPTIONS" }, "browser_request_rejected"],
      ["duplicate Authorization", 401, { headers: ["Authorization: Bearer duplicate"] }, "unauthorized"],
      ["query credential", 400, { auth: null, path: "/health?token=" + old.toString("ascii") }, "invalid_request"],
      ["absolute-form target", 400, { path: "http://" + server.host + "/health" }, "invalid_request"],
      ["non-JSON", 415, { method: "POST", path: "/v1/keys", body: "{}", contentType: "text/plain" }, "json_required"],
      ["oversized Content-Length", 413, { method: "POST", path: "/v1/keys", body: " ".repeat(65537) }, "body_too_large"],
      ["oversized chunked stream", 413, { method: "POST", path: "/v1/keys", body: " ".repeat(65537), chunked: true }, "body_too_large"],
    ];
    for (const [name, status, opts, code] of preauth) await observe(server, old, name, status, opts, code);
    await server.rotate();
    const token = trackToken(await readFile(server.tokenFile));
    assert.ok(!old.equals(token));
    await observe(server, old, "rotated credential", 401, {}, "unauthorized");
    await observe(server, token, "new credential", 200);

    const post = (path: string, body: string): RequestOptions => ({ method: "POST", path, body });
    await observe(server, token, "malformed JSON", 400, post("/v1/keys", "{"), "invalid_request");
    await observe(server, token, "unrecognized JSON field", 422, post("/v1/keys", '{"unexpected":1}'), "invalid_fields");
    await observe(server, token, "seed field rejected without echo", 422,
      post("/v1/keys", json({ seed: fixedSeed.toString("hex") })), "invalid_fields");
    const created = await observe(server, token, "create key", 201, post("/v1/keys", "{}"));
    const handle = String(created.keyHandle);
    const publicKey = String(created.publicKey);
    const pkHash = String(created.pkHash);
    assert.equal(handle.length, 32);
    assert.equal(publicKey.length, 2624);
    const keyPath = join(keys, handle + ".qsk");
    const original = await readFile(keyPath);
    const secret = decryptTestRecord(original, password);
    assert.equal(secret.length, 2560);
    secrets.push(secret);
    await observe(server, token, "list keys", 200, { path: "/v1/keys" });
    await observe(server, token, "get managed key", 200, { path: "/v1/keys/" + handle });
    await observe(server, token, "malformed handle", 422, { path: "/v1/keys/xx" }, "invalid_handle");
    await observe(server, token, "unknown handle", 404, { path: "/v1/keys/" + "00".repeat(16) }, "key_not_found");
    await observe(server, token, "raw signing route absent", 404, post("/v1/sign", "{}"), "route_not_found");
    await observe(server, token, "plaintext export route absent", 404, post("/v1/keys/" + handle + "/export", "{}"), "route_not_found");
    await observe(server, token, "raw 32-byte signing rejected", 422, post("/v1/sign/userop",
      json({ keyHandle: handle, digest: phase2.userOp.digest })), "invalid_fields");
    const userRequest = { keyHandle: handle, request: phase2.userOp.request };
    await observe(server, token, "invalid time window", 422, post("/v1/sign/userop",
      json({ ...userRequest, request: { ...userRequest.request, validUntil: 1 } })), "invalid_fields");
    const user = await observe(server, token, "sign UserOp", 200, post("/v1/sign/userop", json(userRequest)));
    const popRequest = { keyHandle: handle, request: { ...phase2.pops[0]!.request, pkHash } };
    await observe(server, token, "sign PoP", 200, post("/v1/sign/pop", json(popRequest)));
    await observe(server, token, "PoP key hash mismatch", 422, post("/v1/sign/pop",
      json({ ...popRequest, request: { ...popRequest.request, pkHash: "00".repeat(32) } })), "key_hash_mismatch");
    const verify = { publicKey, message: String(user.digest), signature: String(user.signature) };
    const verified = await observe(server, token, "public verification", 200, post("/v1/verify", json(verify)));
    assert.equal(verified.valid, true);
    for (const field of ["publicKey", "message", "signature"] as const) {
      await observe(server, token, "wrong " + field + " length", 422, post("/v1/verify",
        json({ ...verify, [field]: verify[field].slice(2) })), "invalid_fields");
    }
    await observe(server, token, "illegal hexadecimal", 422, post("/v1/verify",
      json({ ...verify, message: "z" + verify.message.slice(1) })), "invalid_fields");
    const malformed = await observe(server, token, "tampered signature", 200, post("/v1/verify",
      json({ ...verify, signature: (verify.signature.startsWith("0") ? "1" : "0") + verify.signature.slice(1) })));
    assert.equal(malformed.valid, false);
    await observe(server, token, "overlapping backup route", 400, post("/v1/keys/backup", "{}"), "invalid_request");
    const backup = "/v1/keys/" + handle + "/backup";
    await observe(server, token, "backup confirmation", 400, post(backup, "{}"), "backup_confirmation_required");
    await observe(server, token, "encrypted backup", 200, post(backup, json({ confirm: "export encrypted backup" })));
    await observe(server, token, "backup collision", 409, post(backup, json({ confirm: "export encrypted backup" })));

    const changed = Buffer.from(original);
    changed[1391] = changed[1391]! ^ 1;
    await writeFile(keyPath, changed);
    await observe(server, token, "corrupted ciphertext", 500, post("/v1/sign/userop", json(userRequest)), "invalid_keystore_record");
    await writeFile(keyPath, original.subarray(0, -1));
    await observe(server, token, "truncated ciphertext", 500, post("/v1/sign/userop", json(userRequest)), "invalid_keystore_record");
    await writeFile(keyPath, original);
    await observe(server, token, "sign after restoring test ciphertext", 200, post("/v1/sign/userop", json(userRequest)));
    await stop(server);
    processOutput.push(...await wrongPassword(keys, wrong));

    server = await startDaemon({ password, ttl: 1, trace: true });
    const expiring = trackToken(await readFile(server.tokenFile));
    await observe(server, expiring, "token unexpired", 200);
    await delay(1150);
    await observe(server, expiring, "expired token", 401, {}, "unauthorized");
    await stop(server);

    server = await startDaemon({ password, trace: true });
    const rateToken = trackToken(await readFile(server.tokenFile));
    await observe(server, rateToken, "missing Bearer", 401, { auth: null }, "unauthorized");
    await observe(server, rateToken, "bad Bearer", 401, { auth: Buffer.alloc(64, 48) }, "unauthorized");
    for (let index = 0; index < 96; index += 1) {
      await observe(server, rateToken, "request before rate limit " + (index + 1), 200);
    }
    await observe(server, rateToken, "rate limit", 429, {}, "rate_limited");
    await stop(server);

    const inMemoryViolations = logViolations([...processOutput, ...http], secrets);
    assert.equal(inMemoryViolations, 0, "secret matches in stdout, stderr or HTTP bodies");
    await writeFile(join(root, "captured-audit.log"), Buffer.concat(processOutput));
    const logFiles = (await readdir(root)).filter((item) => item.endsWith(".log"));
    const logs = await Promise.all(logFiles.map((item) => readFile(join(root, item))));
    const logViolationsCount = logViolations(logs, secrets);
    assert.equal(logViolationsCount, 0, "secret matches in log files");
    assert.ok(processOutput.some((part) => part.includes("signer response status=")), "trace must be active");

    if (process.env.QS_PHASE3_EVIDENCE) {
      await writeFile(join(process.env.QS_PHASE3_EVIDENCE, "zero-leak-audit.json"),
        JSON.stringify({
          status: "pass", runtime: process.platform, stdoutStderrChunks: processOutput.length,
          httpResponseBodies: http.length, logFiles: logFiles.length, assertions: outcomes,
          leakMatches: { processOrResponses: inMemoryViolations, logFiles: logViolationsCount },
          includes: ["runtime test expanded private key", "test fixture seed canary", "keystore passwords", "session tokens"],
          representations: ["raw", "lowercase hex", "uppercase hex", "base64", "base64url"],
          wrongPasswordProcessExit: 1, gracefulShutdowns: 3,
        }, null, 2) + "\n");
    }
  } finally {
    try {
      if (server) await stop(server);
    } finally {
      for (const secret of secrets) secret.fill(0);
      await rm(root, { recursive: true, force: true });
    }
  }
});
