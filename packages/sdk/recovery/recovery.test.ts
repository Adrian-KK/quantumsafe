import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer, request as post } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { snapshot, zeroAddress } from "../migration/fixtures.test-helper.ts";
import { keccak } from "../signer/digest.ts";
import { PQCSignerClient } from "../signer/index.ts";
import { startDaemon } from "../signer/test-daemon.ts";
import { bytes, hex, word, ZERO_WORD } from "../userop/abi.ts";
import * as sdk from "./index.ts";

type Vector = { context: sdk.RecoveryContext; digest: string } & (
  { request: sdk.RecoveryRequest } | { cancelRequest: sdk.RecoveryCancelRequest }
);
const vectors: Vector[] = JSON.parse(readFileSync(new URL(
  "../../../contracts/test/fixtures/phase9-recovery-digests.json", import.meta.url), "utf8"));
const { context, request } = vectors[0] as Vector & { request: sdk.RecoveryRequest };
const { cancelRequest } = vectors[1] as Vector & { cancelRequest: sdk.RecoveryCancelRequest };
const proof = hex(Buffer.alloc(2420, 1));

test("all shared Recover and RecoverCancel vectors match", () => {
  assert.equal(vectors.length, 6);
  for (const v of vectors) {
    const digest = "request" in v ? sdk.recoveryDigest(v.context, v.request)
      : sdk.recoveryCancelDigest(v.context, v.cancelRequest);
    assert.equal(digest.toString("hex"), v.digest);
  }
});

test("every single field is bound, including constants rejected by SDK validation", () => {
  for (const v of vectors.slice(0, 2)) {
    const cancel = "cancelRequest" in v;
    const r = cancel ? v.cancelRequest : v.request;
    const fields = { ...v.context, ...r };
    const domain = cancel ? "QuantumSafe.RecoverCancel.v1" : "QuantumSafe.Recover.v1";
    const preimage = Buffer.concat([keccak(Buffer.from(domain)), ...Object.values(fields).map(
      value => word(typeof value === "string" ? BigInt("0x" + value) : value))]);
    assert.equal(keccak(preimage).toString("hex"), v.digest);
    for (const [i, [key, value]] of Object.entries(fields).entries()) {
      const changed = Buffer.from(preimage);
      const index = (i + 2) * 32 - 1;
      changed[index] = changed[index]! ^ 1;
      const hash = keccak(changed).toString("hex");
      assert.notEqual(hash, v.digest, key);
      const flipped = typeof value === "string"
        ? (BigInt("0x" + value) ^ 1n).toString(16).padStart(value.length, "0") : value ^ 1;
      const ctx = key in context ? { ...context, [key]: flipped } : context;
      const mutation = key in context ? {} : { [key]: flipped };
      const digest = () => cancel ? sdk.recoveryCancelDigest(ctx, { ...v.cancelRequest, ...mutation })
        : sdk.recoveryDigest(ctx, { ...v.request, ...mutation });
      if (["version", "mode", "targetSlot", "newAlgorithm"].includes(key)) {
        assert.throws(digest, sdk.RecoveryError);
      } else assert.equal(digest().toString("hex"), hash, key);
    }
  }
});

test("snapshot builders use recovery nonce, current guardians and exact delay boundaries", () => {
  const s = snapshot(3, zeroAddress, hex(word(42)), 99n);
  const state = { recoveryNonce: 0n, queuedDigest: hex(word(21)), executeAfter: 3, queuedValidUntil: 9 };
  const day = 86400;
  const w = { validAfter: 0, validUntil: 30 * day };
  assert.equal(sdk.recoveryContext(s).chainId, context.chainId);
  const r = sdk.buildRecoveryRequest(s, state, hex(word(43)), w, 0, 29 * day);
  assert.equal(r.recoveryNonce, "0".repeat(16));
  assert.equal(sdk.buildRecoveryCancelRequest(s, state, w).queuedRecoveryDigest, state.queuedDigest.slice(2));
  assert.throws(() => sdk.buildRecoveryRequest(s, state, s.guardians[1].pkHash, w, 0, day), sdk.RecoveryError);
  for (const [time, delay] of [[1, 29 * day], [0, 30 * day], [-1, day], [0, day - 1]] as const) {
    assert.throws(() => sdk.validateRecoveryWindow(w, time, delay), sdk.RecoveryError);
  }
});

test("malformed, out-of-range and unexpected fields never truncate", () => {
  for (const mutation of [{ validAfter: -1 }, { validUntil: 2 ** 48 }, { validAfter: 0 },
    { validUntil: 0 }, { validUntil: 1.5 }, { policyEpoch: "f".repeat(17) }, { recoveryNonce: 1 },
    { activeKeyId: "a" }, { newKeyHash: request.currentKeyHash }, { privateKey: "x" }]) {
    assert.throws(() => sdk.recoveryDigest(context, { ...request, ...mutation } as sdk.RecoveryRequest), sdk.RecoveryError);
  }
  assert.throws(() => sdk.recoveryCancelDigest(context, { ...cancelRequest, queuedRecoveryDigest: "0".repeat(64) }),
    sdk.RecoveryError);
  assert.throws(() => sdk.recoveryDigest({ ...context, chainId: "01" }, request), sdk.RecoveryError);
});

test("ABI v2 selectors from solc, inline tuples, dynamic offsets and state widths", () => {
  const approve = bytes(sdk.encodeApprovePQRecovery(request, 2, proof));
  const cancel = bytes(sdk.encodeApproveRecoveryCancellation(cancelRequest, 0, proof));
  const finish = bytes(sdk.encodeFinalizePQRecovery(request, hex(Buffer.alloc(1312)), proof));
  const expire = bytes(sdk.encodeExpireRecovery(request));
  assert.deepEqual([approve, cancel, finish, expire].map(x => x.toString("hex", 0, 4)),
    ["f9b680c1", "d06a8ef4", "d7c098d6", "a3be073d"]);
  assert.equal(expire.length, 4 + 13 * 32);
  assert.deepEqual(approve.subarray(4, expire.length), expire.subarray(4));
  for (const [call, position, offset] of [[approve, 14, 15], [cancel, 10, 11],
    [finish, 13, 15], [finish, 14, 57]] as const) {
    assert.deepEqual(call.subarray(4 + position * 32, 36 + position * 32), word(offset * 32));
    assert.deepEqual(call.subarray(4 + offset * 32, 36 + offset * 32), word(position === 13 ? 1312 : 2420));
  }
  assert.equal(sdk.encodeRecoveryState(), "0xba868983");
  const raw = (nonce: bigint) => hex(Buffer.concat([word(nonce), word(0), word(0), word(0)]));
  assert.deepEqual(sdk.decodeRecoveryState(raw(7n)), {
    recoveryNonce: 7n, queuedDigest: ZERO_WORD, executeAfter: 0, queuedValidUntil: 0,
  });
  assert.throws(() => sdk.decodeRecoveryState(raw(1n << 64n)), sdk.RecoveryError);
  assert.throws(() => sdk.decodeRecoveryState("0x"), sdk.RecoveryError);
  assert.throws(() => sdk.encodeApprovePQRecovery(request, 3, proof), sdk.RecoveryError);
});

test("client rejects a substituted digest or mismatched confirmation", async t => {
  await mkdir("target", { recursive: true });
  const dir = await mkdtemp("target/confirm-");
  const token = join(dir, "token");
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(token, "0".repeat(64), { mode: 0o600 });
  let digest = "0".repeat(64);
  const server = createServer((req, res) => {
    req.resume();
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ digest, signature: "00".repeat(2420), confirmation: {
      ...context, kind: "replacement-pop", newKeyHash: request.newKeyHash,
      recoveryNonce: request.recoveryNonce, validAfter: request.validAfter, validUntil: request.validUntil,
    } }));
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { server.close(); });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const client = new PQCSignerClient("127.0.0.1:" + address.port, token);
  const sign = () => client.signRecovery("00".repeat(16), { kind: "guardian-approve", context, request });
  await assert.rejects(sign(), { code: "digest_mismatch" });
  digest = sdk.recoveryDigest(context, request).toString("hex");
  await assert.rejects(sign(), { code: "invalid_response" });
});

test("real daemon confirms and signs all three kinds, rejects wrong PoP handle and arbitrary fields", async () => {
  const daemon = await startDaemon();
  try {
    const client = new PQCSignerClient(daemon.host, daemon.tokenFile);
    const guardian = await client.createKey();
    const replacement = await client.createKey();
    const r = { ...request, newKeyHash: Buffer.from(replacement.pkHash).toString("hex") };
    const vote = await client.signRecovery(guardian.keyHandle, { kind: "guardian-approve", context, request: r });
    const pop = await client.signRecovery(replacement.keyHandle, { kind: "replacement-pop", context, request: r });
    const cancel = await client.signRecovery(guardian.keyHandle, { kind: "guardian-cancel", context, cancelRequest });
    assert.deepEqual(vote.digest, pop.digest);
    assert.notDeepEqual(vote.digest, cancel.digest);
    for (const [result, key] of [[vote, guardian], [pop, replacement], [cancel, guardian]] as const) {
      assert.ok(await client.verify(key.publicKey, result.digest, result.signature));
    }
    await assert.rejects(client.signRecovery(guardian.keyHandle, { kind: "replacement-pop", context, request: r }),
      { code: "key_hash_mismatch" });
    const headers = { authorization: "Bearer " + readFileSync(daemon.tokenFile, "utf8"), "content-type": "application/json" };
    const body = { keyHandle: guardian.keyHandle, kind: "guardian-approve", context, request };
    const send = (extra: object) => new Promise<number | undefined>((resolve, reject) => {
      const data = JSON.stringify({ ...body, ...extra });
      const req = post("http://" + daemon.host + "/v1/sign/recovery", {
        method: "POST", headers: { ...headers, "content-length": Buffer.byteLength(data) },
      }, response => {
        response.resume();
        resolve(response.statusCode);
      });
      req.on("error", reject);
      req.end(data);
    });
    for (const extra of [{ digest: "00".repeat(32) }, { message: "x" }, { cancelRequest },
      { context: { ...context, secret: "x" } }, { request: { ...request, version: 2 } }]) {
      assert.equal(await send(extra), 422);
    }
    assert.equal(await send({ message: "x".repeat(65536) }), 413);
  } finally { await daemon.stop(); }
});
