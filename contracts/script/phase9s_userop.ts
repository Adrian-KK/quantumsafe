// Public test vector for RecoveryFixture's CREATE address and LegacyUserOp.make gas fields.
// Run from the repo root after building the local signer.
import { writeFileSync } from "node:fs";
import { startDaemon } from "../../packages/sdk/signer/test-daemon.ts";
import { PQCSignerClient } from "../../packages/sdk/signer/index.ts";
import { keccak } from "../../packages/sdk/signer/digest.ts";
import { bytes, hex, word } from "../../packages/sdk/userop/abi.ts";
import { encodeManagementCall, getUserOpHash } from "../../packages/sdk/userop/index.ts";

const sender = "0x2413d83cd1bfb45eb033e656fb5c98b04838dd19";
const entryPoint = "0x0000000000000000000000000000000000001007";
const id = hex(keccak(Buffer.concat([Buffer.alloc(12), bytes(sender), word(7)])));
const callData = encodeManagementCall({ expectedMode: 3, expectedEpoch: 8n, expectedKeyId: id },
  { operation: 5, queuedDigest: hex(word(123)), recoveryNonce: 0n });
const userOpHash = getUserOpHash({ sender, nonce: 0n, callData, initCode: "0x", signature: "0x",
  accountGasLimits: hex(word((1500000n << 128n) | 250000n)), preVerificationGas: 50000n,
  gasFees: hex(word((1000000000n << 128n) | 2000000000n)), paymasterAndData: "0x" }, entryPoint, 31337n);
const request = { operation: 5, account: sender.slice(2), entryPoint: entryPoint.slice(2),
  chainId: word(31337).toString("hex"), userOpHash: userOpHash.slice(2), version: 1, mode: 3,
  keyId: id.slice(2), policyEpoch: "0000000000000008", validAfter: 0, validUntil: 0 } as const;
const daemon = await startDaemon();
try {
  const client = new PQCSignerClient(daemon.host, daemon.tokenFile);
  const key = await client.createKey();
  const result = await client.signUserOp(key.keyHandle, request);
  const vector = { request, callData, publicKey: hex(key.publicKey), signature: hex(result.signature),
    digest: hex(result.digest) };
  writeFileSync("contracts/test/fixtures/phase9s-userop.json", JSON.stringify(vector, null, 2) + "\n");
} finally {
  await daemon.stop();
}
