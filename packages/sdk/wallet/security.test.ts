import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bigEndian, hex, word } from "../userop/abi.ts";
import { assertCanonicalEcdsa } from "./index.ts";
import { createLocalEcdsaSigner, normalizeEcdsaSignature, recoverEcdsaAddress } from "./ecdsa.ts";
import { loadTestAccountProfile, profileDirectory, saveTestAccountProfile } from "./profiles.ts";

test("local ECDSA signs the unaltered digest with low-s and canonical v", () => {
  const secret = secp256k1.utils.randomSecretKey();
  const owner = createLocalEcdsaSigner(secret);
  const publicKey = secp256k1.getPublicKey(secret);
  secret.fill(0);
  try {
    const digest = randomBytes(32);
    const signature = owner.signDigest(digest);
    assert.ok(bigEndian(signature.subarray(32, 64)) <= secp256k1.Point.Fn.ORDER / 2n);
    assert.ok([27, 28].includes(signature[64]!));
    assert.equal(secp256k1.verify(signature.subarray(0, 64), digest, publicKey, { lowS: true, prehash: false }), true);
    assert.equal(recoverEcdsaAddress(digest, signature), owner.address);
    assert.deepEqual(JSON.parse(JSON.stringify(owner)), { address: owner.address });
  } finally {
    owner.destroy();
  }
  assert.throws(() => owner.signDigest(randomBytes(32)), /destroyed/u);
});

test("a high-s counterpart normalizes to the original low-s signature and flips v", () => {
  const secret = secp256k1.utils.randomSecretKey();
  const owner = createLocalEcdsaSigner(secret);
  secret.fill(0);
  try {
    const digest = randomBytes(32);
    const canonical = owner.signDigest(digest);
    const s = bigEndian(canonical.subarray(32, 64));
    const alternate = Buffer.concat([
      canonical.subarray(0, 32), word(secp256k1.Point.Fn.ORDER - s), Uint8Array.of((canonical[64]! - 27) ^ 1),
    ]);
    assert.ok(bigEndian(alternate.subarray(32, 64)) > secp256k1.Point.Fn.ORDER / 2n);
    assert.deepEqual(normalizeEcdsaSignature(alternate), canonical);
    assert.equal(recoverEcdsaAddress(digest, alternate), owner.address);
    for (const parity of [0, 1]) {
      const withoutOffset = Buffer.from(canonical);
      withoutOffset[64] = parity;
      assert.equal(normalizeEcdsaSignature(withoutOffset)[64], 27 + parity);
    }
    alternate[64] = 29;
    assert.throws(() => normalizeEcdsaSignature(alternate), /recovery byte/u);
    assert.throws(() => normalizeEcdsaSignature(Buffer.alloc(65)), /scalar/u);
  } finally {
    owner.destroy();
  }
});

test("strict ECDSA rejects high-s and raw parity while normalization remains permissive", () => {
  const secret = secp256k1.utils.randomSecretKey();
  const owner = createLocalEcdsaSigner(secret);
  secret.fill(0);
  try {
    const digest = randomBytes(32);
    const canonical = owner.signDigest(digest);
    assert.doesNotThrow(() => assertCanonicalEcdsa(canonical));

    const high = Buffer.concat([canonical.subarray(0, 32),
      word(secp256k1.Point.Fn.ORDER - bigEndian(canonical.subarray(32, 64))),
      Uint8Array.of(canonical[64] === 27 ? 28 : 27)]);
    assert.throws(() => assertCanonicalEcdsa(high), /low-s/u);
    assert.deepEqual(normalizeEcdsaSignature(high), canonical);
    assert.equal(recoverEcdsaAddress(digest, high), owner.address);

    const rawParity = Buffer.from(canonical);
    for (const parity of [0, 1]) {
      rawParity[64] = parity;
      assert.throws(() => assertCanonicalEcdsa(rawParity), /recovery byte/u);
      assert.equal(normalizeEcdsaSignature(rawParity)[64], 27 + parity);
    }
    rawParity[64] = canonical[64]! - 27;
    assert.deepEqual(normalizeEcdsaSignature(rawParity), canonical);
    assert.equal(recoverEcdsaAddress(digest, rawParity), owner.address);
  } finally {
    owner.destroy();
  }
});

test("test profiles write only public metadata and reject private fields on save and load", async (t) => {
  const profile = {
    chainId: "0x7a69" as const, account: hex(randomBytes(20)), entryPoint: hex(randomBytes(20)),
    mldsaKeyHandle: randomBytes(16).toString("hex"),
  };
  const path = join(profileDirectory, `${profile.chainId}-${profile.account}.json`);
  t.after(() => rm(path, { force: true }));
  assert.deepEqual(await saveTestAccountProfile(profile), profile);
  assert.deepEqual(await loadTestAccountProfile(profile.chainId, profile.account), profile);
  assert.deepEqual(JSON.parse(await readFile(path, "utf8")), profile);
  for (const field of ["privateKey", "ecdsaPrivateKey", "mldsaPrivateKey", "secretKey", "keystore", "seed"]) {
    const invalid = { ...profile, [field]: null };
    await assert.rejects(saveTestAccountProfile(invalid), /unsupported field/u);
  }
  await assert.rejects(saveTestAccountProfile({ ...profile, mldsaKeyHandle: "a".repeat(64) }), /hexadecimal/u);
  const hidden = Object.defineProperty({ ...profile }, "privateKey", { value: null });
  await assert.rejects(saveTestAccountProfile(hidden), /unsupported field/u);
  assert.deepEqual(JSON.parse(await readFile(path, "utf8")), profile);

  // A pre-existing file written by a different tool is subject to the same schema.
  await writeFile(path, JSON.stringify({ ...profile, secretKey: null }));
  await assert.rejects(loadTestAccountProfile(profile.chainId, profile.account), /unsupported field/u);
});
