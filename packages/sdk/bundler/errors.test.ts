import assert from "node:assert/strict";
import { test } from "node:test";
import { addressWord, dynamic, hex, selector, tuple, word } from "../userop/abi.ts";
import { decodeBundlerError, decodeRevert } from "./errors.ts";

// QuantumSafeAccount build ABI includes the inherited and inlined errors.
// IRecoveryManager, ManagementCodec and SignatureEnvelopeCodec are subsets.
const signatures = [
  "CandidateKeyUnchanged()", "CandidateVersionMismatch()", "DuplicateGuardianKey()", "ExecutionFailed()",
  "GuardianSetVersionMismatch()", "InvalidCandidateKeyId()", "InvalidEntryPoint()", "InvalidEnvelope()",
  "InvalidGuardianIndex()", "InvalidMLDSAValidator()", "InvalidManagementPayload()", "InvalidOwner()",
  "InvalidProofOfPossession()", "InvalidPublicKeyHash()", "InvalidPublicKeyLength()", "InvalidReplacementKey()",
  "InvalidSelector()", "MigrationTargetMismatch()", "NoIndependentPoP()", "NonCanonicalABI()", "OnlyEntryPoint()",
  "PQGuardianRequired()", "PQGuardiansNotReady()", "PQKeyNotReady()", "PolicySnapshotMismatch()",
  "InvalidRecoveryDelay()",
  "InvalidRecoveryVersion()",
  "RecoveryModeMismatch()",
  "RecoveryTargetMismatch()",
  "RecoverySnapshotMismatch()",
  "InvalidRecoveryWindow()",
  "InsufficientRecoveryWindow()",
  "RecoveryAlreadyQueued()",
  "RecoveryNotQueued()",
  "RecoveryDigestMismatch()",
  "RecoveryTooEarly()",
  "RecoveryNotExpired()",
  "DuplicateRecoveryApproval()",
  "InvalidGuardianApproval()",
  "InvalidRecoveryMaterial()",
  "InvalidRecoveryPoP()",
  "RecoveryNotImplemented()", "ReentrancyGuardReentrantCall()", "RotationTargetMismatch()", "SelfCall()",
  "UnknownOperation(uint8)", "UnsupportedMode(uint8)", "ZeroKeyId()",
];

for (const signature of signatures) {
  test(`decodes ${signature}`, () => {
    const expected = hex(selector(signature));
    const hasArg = signature.endsWith("(uint8)");
    const data = hex(Buffer.concat([selector(signature), hasArg ? word(7) : Buffer.alloc(0)]));
    const error = decodeBundlerError({ code: -32500, message: "validation failure", data: { revertData: data } });
    assert.equal(error.code, -32500);
    assert.equal(error.revert?.signature, signature);
    assert.equal(error.revert.selector, expected);
    assert.equal(error.revert.args?.[0], hasArg ? 7 : undefined);
    assert.doesNotMatch(error.revert.message, /^Contract reverted/u);
    assert.ok(error.message.includes(error.revert.message));
  });
}

test("decodes InvalidPrecomputedData(address) with canonical address padding", () => {
  const code = "0x3bec5094";
  const address = "0x1234567890abcdef1234567890abcdef12345678";
  const encoded = addressWord(address).toString("hex");
  const error = decodeBundlerError({ code: -32500, message: "validation failure", data: `${code}${encoded}` });
  assert.deepEqual(error.revert, {
    selector: code, signature: "InvalidPrecomputedData(address)", args: [address],
    message: `The ML-DSA precomputed data is invalid (${address})`,
  });
  assert.ok(error.message.includes(address));

  for (const malformed of [encoded.slice(2), `${encoded}00`, `01${encoded.slice(2)}`]) {
    const revert = decodeRevert(`${code}${malformed}`);
    assert.equal(revert?.signature, "InvalidPrecomputedData(address)");
    assert.equal(revert.args, undefined);
  }
});

test("decodes InvalidSignatureLength() and InvalidKeyFactory() from MLDSAValidator", () => {
  assert.deepEqual(decodeRevert("0x4be6321b"), {
    selector: "0x4be6321b", signature: "InvalidSignatureLength()",
    message: "The ML-DSA signature has an invalid length",
  });
  assert.deepEqual(decodeRevert("0x67f839c8"), {
    selector: "0x67f839c8", signature: "InvalidKeyFactory()", message: "The ML-DSA key factory is invalid",
  });
});

const entryPoint = [
  ["AA21", /prefund/u], ["AA22", /validity window/u], ["AA23", /validation reverted/u],
  ["AA24", /signature verification/u], ["AA25", /nonce/u], ["AA26", /verificationGasLimit/u],
] as const;

for (const [code, text] of entryPoint) {
  test(`decodes ${code}`, () => {
    const error = decodeBundlerError({ code: -32500, message: `FailedOp: ${code}` });
    assert.equal(error.entryPointCode, code);
    assert.equal(error.code, -32500);
    assert.match(error.message, text);
  });
}

const rpc = [
  [-32700, /parse error/u], [-32600, /Invalid JSON-RPC request/u], [-32601, /method not found/u],
  [-32602, /RPC parameters/u], [-32603, /Internal JSON-RPC/u], [-32500, /EntryPoint validation/u],
  [-32501, /Paymaster validation/u], [-32502, /ERC-7562/u], [-32503, /validity window/u],
  [-32504, /throttled or banned/u], [-32505, /unstake delay/u], [-32506, /aggregator/u],
  [-32507, /signature check failed/u], [-32508, /Paymaster deposit/u], [-32521, /UserOperation execution reverted/u],
] as const;

for (const [code, text] of rpc) {
  test(`decodes RPC ${code}`, () => {
    const error = decodeBundlerError({ code, message: "rejected" });
    assert.equal(error.code, code);
    assert.equal(error.originalMessage, "rejected");
    assert.match(error.message, text);
  });
}

test("EntryPoint revert wrappers preserve the outer selector and inner account error", () => {
  const reason = dynamic(Buffer.from("AA23 reverted"));
  const inner = selector("PolicySnapshotMismatch()");
  const outer = selector("FailedOpWithRevert(uint256,string,bytes)");
  const data = hex(Buffer.concat([outer, tuple(word(2), reason, dynamic(inner))]));
  const result = decodeBundlerError({ code: -32500, message: "execution reverted", data: { data } });
  assert.equal(result.revert?.opIndex, 2n);
  assert.equal(result.revert.selector, hex(outer));
  assert.equal(result.revert.inner?.selector, hex(inner));
  assert.equal(result.entryPointCode, "AA23");
  assert.match(result.message, /epoch has changed/u);

  const plain = decodeRevert(hex(Buffer.concat([selector("FailedOp(uint256,string)"), tuple(word(0), reason)])));
  assert.equal(plain?.reason, "AA23 reverted");
  const stringRevert = decodeRevert(hex(Buffer.concat([selector("Error(string)"), tuple(reason)])));
  assert.equal(stringRevert?.reason, "AA23 reverted");
});

test("unknown codes and selectors are retained, including malformed wrapper data", () => {
  const result = decodeBundlerError({ code: -32000, message: "other error", data: "0xffeeddcc" });
  assert.equal(result.code, -32000);
  assert.deepEqual(result.revert, { selector: "0xffeeddcc", message: "Contract reverted (0xffeeddcc)" });
  assert.equal(decodeRevert(hex(selector("FailedOp(uint256,string)")))?.reason, undefined);
});
