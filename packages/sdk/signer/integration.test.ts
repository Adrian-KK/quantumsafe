import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { ML_DSA_44, PUBLIC_KEY_BYTES, SIGNATURE_BYTES } from "../types/index.ts";
import { PQCSignerClient, SignerError } from "./index.ts";
import { phase2 } from "./fixtures.ts";
import { independentVerify, startDaemon } from "./test-daemon.ts";

test("real Rust service creates, signs, verifies, exports encrypted backup and shuts down", async () => {
  const daemon = await startDaemon();
  try {
    const client = new PQCSignerClient(daemon.host, daemon.tokenFile);
    await client.health();
    const key = await client.createKey();
    assert.equal(key.algorithm, ML_DSA_44);
    assert.equal(key.publicKey.byteLength, PUBLIC_KEY_BYTES);
    assert.deepEqual(await client.getKey(key.keyHandle), key);
    assert.deepEqual(await client.listKeys(), [key]);

    const userOp = await client.signUserOp(key.keyHandle, phase2.userOp.request);
    assert.equal(Buffer.from(userOp.digest).toString("hex"), phase2.userOp.digest);
    assert.equal(userOp.signature.byteLength, SIGNATURE_BYTES);
    const pop = await client.signPoP(key.keyHandle, {
      ...phase2.pops[0]!.request, pkHash: Buffer.from(key.pkHash).toString("hex"),
    });
    assert.equal(pop.signature.byteLength, SIGNATURE_BYTES);
    for (const signed of [userOp, pop]) {
      assert.equal(await client.verify(key.publicKey, signed.digest, signed.signature), true);
      const verified = await independentVerify({
        publicKey: Buffer.from(key.publicKey).toString("hex"),
        message: Buffer.from(signed.digest).toString("hex"),
        signature: Buffer.from(signed.signature).toString("hex"),
      });
      assert.deepEqual(verified, { valid: true });
    }

    const tampered = Buffer.from(userOp.signature);
    tampered[0] = tampered[0]! ^ 1;
    assert.equal(await client.verify(key.publicKey, userOp.digest, tampered), false);
    await assert.rejects(client.verify(key.publicKey, new Uint8Array(31), tampered), { code: "invalid_fields" });
    await assert.rejects(client.signPoP(key.keyHandle, phase2.pops[0]!.request),
      (error: unknown) => error instanceof SignerError && error.code === "key_hash_mismatch" && error.status === 422);
    await assert.rejects(client.getKey("00".repeat(16)), { code: "key_not_found" });
    await assert.rejects(client.getKey("../keys"), { code: "invalid_handle" });
    const backup = await client.exportEncryptedBackup(key.keyHandle, "export encrypted backup");
    const encrypted = await readFile(join(daemon.root, backup));
    assert.deepEqual(encrypted, await readFile(join(daemon.root, key.keyHandle + ".qsk")));
    await assert.rejects(client.exportEncryptedBackup(key.keyHandle, "export encrypted backup"), {
      code: "already_exists",
    });
  } finally {
    await daemon.stop();
  }
});
