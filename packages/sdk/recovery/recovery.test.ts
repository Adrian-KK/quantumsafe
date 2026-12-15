import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer, request as post } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { snapshot, zeroAddress } from "../migration/fixtures.test-helper.ts";
import { Operation } from "../types/index.ts";
import { encodeManagementCall, signingDigest } from "../userop/index.ts";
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
  assert.equal(vectors.length, 12);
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
      if (["version", "targetSlot", "newAlgorithm"].includes(key)) {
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
  sdk.validateRecoveryWindow(w, 0, day);
  const r = sdk.buildRecoveryRequest(s, state, hex(word(43)), w, 0, 29 * day);
  assert.equal(r.recoveryNonce, "0".repeat(16));
  assert.equal(sdk.buildRecoveryCancelRequest(s, state, w).queuedRecoveryDigest, state.queuedDigest.slice(2));
  assert.throws(() => sdk.buildRecoveryRequest(s, state, s.guardians[1].pkHash, w, 0, day), sdk.RecoveryError);
  for (const delay of [day - 1, 29 * day + 1, 30 * day]) {
    assert.throws(() => sdk.validateRecoveryWindow(w, 0, delay), { field: "recoveryDelay" });
  }
  assert.throws(() => sdk.validateRecoveryWindow(w, 1, 29 * day), { field: "queueTime" });
  assert.throws(() => sdk.validateRecoveryWindow(w, -1, day), { field: "queueTime" });
});

test("all mode snapshots bind the correct key and PQ version with three independent ML-DSA guardians", () => {
  const state = { recoveryNonce: 5n, queuedDigest: hex(word(21)), executeAfter: 3, queuedValidUntil: 9 };
  const w = { validAfter: 0, validUntil: 7 * 86400 };
  const owner = Buffer.alloc(20, 0x11);
  const candidate = hex(word(42));
  const key = hex(word(43));
  for (const [mode, slot, ready] of [[1, 1, false], [1, 1, true], [2, 1, true], [2, 2, true], [3, 2, true]] as const) {
    const s = snapshot(mode, mode === 3 ? zeroAddress : hex(owner), candidate, 99n, ready);
    const build = (hash = key) => sdk.buildRecoveryRequest(s, state, hash, w, 0, 86400, slot);
    const r = build();
    assert.equal(r.mode, mode);
    assert.equal(r.targetSlot, slot);
    assert.equal(r.newAlgorithm, slot === 1 ? 1 : 257);
    assert.equal(r.activeKeyId, (mode === 1 ? ZERO_WORD : s.registry.keyId).slice(2));
    assert.equal(r.currentKeyHash, slot === 1 ? keccak(owner).toString("hex") : candidate.slice(2));
    assert.equal(r.expectedPQKeyVersion, ready ? "0000000000000001" : "0000000000000000");
    assert.equal(sdk.buildRecoveryCancelRequest(s, state, w).activeKeyId, r.activeKeyId);
    if (mode === 2) assert.throws(() => sdk.buildRecoveryRequest(s, state, key, w, 0, 86400), sdk.RecoveryError);
    if (ready) assert.throws(() => build(candidate), sdk.RecoveryError);
    if (mode !== 3) assert.throws(() => build(hex(keccak(owner))), sdk.RecoveryError);
    assert.throws(() => build(s.guardians[1].pkHash), sdk.RecoveryError);
    assert.throws(() => sdk.buildRecoveryRequest(s, { ...state, recoveryNonce: 2n ** 64n - 1n },
      key, w, 0, 86400, slot), sdk.RecoveryError);
    const first = s.guardians[0];
    for (const change of [{ algorithm: 1 }, { configured: false }, { pkHash: s.guardians[2].pkHash },
      { pkHash: hex(Buffer.from(r.currentKeyHash, "hex")) }]) {
      const invalid = { ...s, guardians: [{ ...first, ...change }, s.guardians[1], s.guardians[2]] as const };
      assert.throws(() => sdk.buildRecoveryRequest(invalid, state, key, w, 0, 86400, slot), sdk.RecoveryError);
      assert.throws(() => sdk.buildRecoveryCancelRequest(invalid, state, w), sdk.RecoveryError);
    }
  }
});

test("slot-dependent material and proof sizes, hash and mode constraints", () => {
  for (const v of vectors.slice(6)) {
    if (!("request" in v)) continue;
    const r = v.request;
    const ecdsa = r.targetSlot === 1;
    const key = Buffer.alloc(ecdsa ? 20 : 1312, 0x22);
    const pop = hex(Buffer.alloc(ecdsa ? 65 : 2420, 1));
    assert.equal(sdk.encodeFinalizePQRecovery(r, hex(key), pop).slice(0, 10), "0xd7c098d6");
    assert.throws(() => sdk.encodeFinalizePQRecovery(r, hex(Buffer.alloc(key.length)), pop), sdk.RecoveryError);
    assert.throws(() => sdk.encodeFinalizePQRecovery(r, hex(Buffer.alloc(ecdsa ? 1312 : 20)), pop), sdk.RecoveryError);
    assert.throws(() => sdk.encodeFinalizePQRecovery(r, hex(key), hex(Buffer.alloc(ecdsa ? 2420 : 65))), sdk.RecoveryError);
    assert.throws(() => sdk.encodeApprovePQRecovery(r, 0, hex(Buffer.alloc(65))), sdk.RecoveryError);
    for (const change of [{ mode: 4 }, { newAlgorithm: ecdsa ? 257 : 1 }, { targetSlot: ecdsa ? 2 : 1 },
      { activeKeyId: r.mode === 1 ? request.activeKeyId : ZERO_WORD.slice(2) },
      { currentKeyHash: ZERO_WORD.slice(2) }, ...(r.mode === 1 ? [] : [{ expectedPQKeyVersion: "00".repeat(8) }])]) {
      assert.throws(() => sdk.recoveryDigest(v.context, { ...r, ...change } as sdk.RecoveryRequest), sdk.RecoveryError);
    }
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
  const material = Buffer.alloc(1312);
  const finish = bytes(sdk.encodeFinalizePQRecovery({ ...request, newKeyHash: keccak(material).toString("hex") },
    hex(material), proof));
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
    const vector = JSON.parse(readFileSync(new URL(
      "../../../contracts/test/fixtures/phase9s-userop.json", import.meta.url), "utf8"));
    const header = { expectedMode: 3, expectedEpoch: 8n, expectedKeyId: hex(Buffer.from(vector.request.keyId, "hex")) };
    const operation = { operation: Operation.RecoveryCancel, queuedDigest: hex(word(123)), recoveryNonce: 0n } as const;
    assert.equal(encodeManagementCall(header, operation), vector.callData);
    assert.throws(() => encodeManagementCall(header, { ...operation, recoveryNonce: 1n << 64n }));
    assert.equal(hex(signingDigest(vector.request)), vector.digest);
    assert.ok(await client.verify(bytes(vector.publicKey), bytes(vector.digest), bytes(vector.signature)));
    const policy = await client.signUserOp(guardian.keyHandle, vector.request);
    assert.equal(hex(policy.digest), vector.digest);
    assert.ok(await client.verify(guardian.publicKey, policy.digest, policy.signature));
    const replacement = await client.createKey();
    const current = await client.createKey();
    const r = { ...request, currentKeyHash: Buffer.from(current.pkHash).toString("hex"), newKeyHash: Buffer.from(replacement.pkHash).toString("hex") };
    const vote = await client.signRecovery(guardian.keyHandle, { kind: "guardian-approve", context, request: r });
    const pop = await client.signRecovery(replacement.keyHandle, { kind: "replacement-pop", context, request: r });
    const veto = { kind: "guardian-cancel", context, queuedRequest: r,
      cancelRequest: { ...cancelRequest, queuedRecoveryDigest: Buffer.from(vote.digest).toString("hex") } } as const;
    const cancel = await client.signRecovery(guardian.keyHandle, veto);
    for (const { keyHandle } of [current, replacement]) {
      await assert.rejects(client.signRecovery(keyHandle, { kind: "guardian-approve", context, request: r }),
        { code: "key_hash_mismatch" });
      await assert.rejects(client.signRecovery(keyHandle, veto), { code: "key_hash_mismatch" });
    }
    await assert.rejects(client.signRecovery(guardian.keyHandle, { ...veto, queuedRequest: request }),
      { code: "invalid_fields" });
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
    for (const v of vectors.slice(6)) {
      if ("request" in v && v.request.targetSlot === 1) {
        assert.equal(await send({ kind: "replacement-pop", context: v.context, request: v.request }), 422);
      }
    }
    assert.equal(await send({ message: "x".repeat(65536) }), 413);
  } finally { await daemon.stop(); }
});

test("guardian signatures cover Legacy and both Hybrid slots, daemon PoP covers only ML-DSA", async t => {
  const daemon = await startDaemon();
  t.after(() => daemon.stop());
  const client = new PQCSignerClient(daemon.host, daemon.tokenFile);
  const guardian = await client.createKey();
  const replacement = await client.createKey();
  for (const i of [6, 8, 10]) {
    const approval = vectors[i]!, cancellation = vectors[i + 1]!;
    assert("request" in approval && "cancelRequest" in cancellation);
    const { request, context } = approval;
    const veto = { kind: "guardian-cancel", context, queuedRequest: request,
      cancelRequest: cancellation.cancelRequest } as const;
    const vote = await client.signRecovery(guardian.keyHandle, { kind: "guardian-approve", context, request });
    const cancel = await client.signRecovery(guardian.keyHandle, veto);
    for (const [signature, vector] of [[vote, approval], [cancel, cancellation]] as const) {
      assert.equal(hex(signature.digest), "0x" + vector.digest);
      assert.ok(await client.verify(guardian.publicKey, signature.digest, signature.signature));
    }
    if (request.mode === 2) {
      await assert.rejects(client.signRecovery(guardian.keyHandle, { ...veto,
        cancelRequest: { ...veto.cancelRequest, mode: 3 } }), { code: "invalid_fields" });
    }
    const pop = { kind: "replacement-pop", context,
      request: { ...request, newKeyHash: hex(replacement.pkHash).slice(2) } } as const;
    if (request.targetSlot === 1) {
      // A matching handle must not turn an ECDSA request into a daemon PoP.
      const offline = new PQCSignerClient("127.0.0.1:1", "unused");
      await assert.rejects(offline.signRecovery(replacement.keyHandle, pop), { code: "invalid_fields" });
    } else {
      const signed = await client.signRecovery(replacement.keyHandle, pop);
      assert.ok(await client.verify(replacement.publicKey, signed.digest, signed.signature));
    }
  }
});
