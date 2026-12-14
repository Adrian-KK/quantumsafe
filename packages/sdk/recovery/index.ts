import { decodeHex, keccak } from "../signer/digest.ts";
import { ML_DSA_44, PUBLIC_KEY_BYTES, SIGNATURE_BYTES } from "../types/index.ts";
import type { Hex, RpcHex } from "../types/index.ts";
import { bigEndian, bytes, dynamic, hex, selector, tuple, uint, word, words } from "../userop/abi.ts";
import type { WalletSnapshot } from "../wallet/state.ts";

// Signer wire convention: fixed-width lowercase hex, no prefix, including uint64/256.
export interface RecoveryContext {
  chainId: Hex;
  account: Hex;
  entryPoint: Hex;
}

interface SnapshotFields {
  version: 1;
  mode: 3;
  activeKeyId: Hex;
  policyEpoch: Hex;
  guardianSetVersion: Hex;
  recoveryNonce: Hex;
}

interface Window {
  validAfter: number;
  validUntil: number;
}

export interface RecoveryRequest extends SnapshotFields, Window {
  targetSlot: 2;
  currentKeyHash: Hex;
  expectedPQKeyVersion: Hex;
  newAlgorithm: typeof ML_DSA_44;
  newKeyHash: Hex;
}

export interface RecoveryCancelRequest extends SnapshotFields, Window {
  queuedRecoveryDigest: Hex;
}

export interface RecoveryState {
  recoveryNonce: bigint;
  queuedDigest: RpcHex;
  executeAfter: number;
  queuedValidUntil: number;
}

export class RecoveryError extends TypeError {
  readonly field: string;
  constructor(field: string) {
    super("Invalid recovery field: " + field);
    this.name = "RecoveryError";
    this.field = field;
  }
}

function check(condition: unknown, field: string): asserts condition {
  if (!condition) throw new RecoveryError(field);
}

function exact(value: object, fields: string[]) {
  check(value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(f => Object.hasOwn(value, f)), "shape");
}

function fixed(value: Hex, size: number, field: string, nonzero = true): Buffer {
  let data;
  try { data = decodeHex(value, size); } catch { throw new RecoveryError(field); }
  check(!nonzero || data.some(b => b !== 0), field);
  return Buffer.concat([Buffer.alloc(32 - size), data]);
}

function rpcBytes(value: RpcHex, size: number, field: string) {
  try { return bytes(value, size); } catch { throw new RecoveryError(field); }
}

const day = 86400;
const u48 = (n: number) => Number.isInteger(n) && n >= 0 && n < 2 ** 48;

function windowWords(w: Window) {
  check(u48(w.validAfter) && u48(w.validUntil) && w.validUntil > 0 &&
    w.validUntil >= w.validAfter && w.validUntil - w.validAfter <= 30 * day, "window");
  return [word(w.validAfter), word(w.validUntil)];
}

/** queueTime is the expected block timestamp of the second distinct approval. */
export function validateRecoveryWindow(w: Window, queueTime: number, delay: number): number {
  windowWords(w);
  check(u48(delay) && delay >= day && delay <= 30 * day, "recoveryDelay");
  check(u48(queueTime) && queueTime >= w.validAfter && w.validUntil >= queueTime + delay + day, "queueTime");
  return queueTime + delay;
}

function prefix(context: RecoveryContext, domain: string) {
  exact(context, ["chainId", "account", "entryPoint"]);
  return [keccak(Buffer.from(domain)), fixed(context.chainId, 32, "chainId", false),
    fixed(context.account, 20, "account"), fixed(context.entryPoint, 20, "entryPoint")];
}

const common = ["version", "mode", "activeKeyId", "policyEpoch", "guardianSetVersion",
  "recoveryNonce", "validAfter", "validUntil"];

function snapshotWords(r: SnapshotFields) {
  check(r.version === 1, "version");
  check(r.mode === 3, "mode");
  return [word(r.version), word(r.mode), fixed(r.activeKeyId, 32, "activeKeyId"),
    fixed(r.policyEpoch, 8, "policyEpoch", false), fixed(r.guardianSetVersion, 8, "guardianSetVersion"),
    fixed(r.recoveryNonce, 8, "recoveryNonce", false)];
}

function requestWords(r: RecoveryRequest) {
  exact(r, [...common, "targetSlot", "currentKeyHash", "expectedPQKeyVersion", "newAlgorithm", "newKeyHash"]);
  check(r.targetSlot === 2, "targetSlot");
  check(r.newAlgorithm === ML_DSA_44, "newAlgorithm");
  check(r.newKeyHash !== r.currentKeyHash, "newKeyHash");
  return [...snapshotWords(r), word(r.targetSlot), fixed(r.currentKeyHash, 32, "currentKeyHash"),
    fixed(r.expectedPQKeyVersion, 8, "expectedPQKeyVersion"), word(r.newAlgorithm),
    fixed(r.newKeyHash, 32, "newKeyHash"), ...windowWords(r)];
}

function cancelWords(c: RecoveryCancelRequest) {
  exact(c, [...common, "queuedRecoveryDigest"]);
  return [...snapshotWords(c), fixed(c.queuedRecoveryDigest, 32, "queuedRecoveryDigest"), ...windowWords(c)];
}

export function recoveryDigest(context: RecoveryContext, request: RecoveryRequest): Buffer {
  return keccak(tuple(...prefix(context, "QuantumSafe.Recover.v1"), ...requestWords(request)));
}

export function recoveryCancelDigest(context: RecoveryContext, cancelRequest: RecoveryCancelRequest): Buffer {
  return keccak(tuple(...prefix(context, "QuantumSafe.RecoverCancel.v1"), ...cancelWords(cancelRequest)));
}

function integerHex(value: bigint, bits: number) {
  try { return uint(value, bits).toString(16).padStart(bits / 4, "0"); }
  catch { throw new RecoveryError("uint" + bits); }
}

export function recoveryContext(snapshot: Pick<WalletSnapshot, "account" | "entryPoint" | "chainId">): RecoveryContext {
  const context = { chainId: integerHex(snapshot.chainId, 256),
    account: rpcBytes(snapshot.account, 20, "account").toString("hex"),
    entryPoint: rpcBytes(snapshot.entryPoint, 20, "entryPoint").toString("hex") };
  prefix(context, "QuantumSafe.Recover.v1");
  return context;
}

type Snapshot = Pick<WalletSnapshot, "registry" | "guardianSetVersion" | "guardians">;

function snapshotFields(s: Snapshot, state: RecoveryState): SnapshotFields {
  check(s.registry.mode === 3 && s.registry.ready, "registry");
  return { version: 1, mode: 3, activeKeyId: rpcBytes(s.registry.keyId, 32, "activeKeyId").toString("hex"),
    policyEpoch: integerHex(s.registry.policyEpoch, 64), guardianSetVersion: integerHex(s.guardianSetVersion, 64),
    recoveryNonce: integerHex(state.recoveryNonce, 64) };
}

export function buildRecoveryRequest(s: Snapshot, state: RecoveryState, newHash: RpcHex,
  w: Window, queueTime: number, delay: number): RecoveryRequest {
  validateRecoveryWindow(w, queueTime, delay);
  const newKeyHash = rpcBytes(newHash, 32, "newKeyHash").toString("hex");
  check(!s.guardians.some(g => g.pkHash.toLowerCase() === "0x" + newKeyHash), "newKeyHash");
  const r: RecoveryRequest = { ...snapshotFields(s, state), targetSlot: 2,
    currentKeyHash: rpcBytes(s.registry.publicKeyHash, 32, "currentKeyHash").toString("hex"),
    expectedPQKeyVersion: integerHex(s.registry.keyVersion, 64), newAlgorithm: ML_DSA_44, newKeyHash,
    validAfter: w.validAfter, validUntil: w.validUntil };
  requestWords(r);
  return r;
}

export function buildRecoveryCancelRequest(s: Snapshot, state: RecoveryState, w: Window): RecoveryCancelRequest {
  const c = { ...snapshotFields(s, state),
    queuedRecoveryDigest: rpcBytes(state.queuedDigest, 32, "queuedDigest").toString("hex"),
    validAfter: w.validAfter, validUntil: w.validUntil };
  cancelWords(c);
  return c;
}

const head = "uint8,uint8,bytes32,uint64,uint64,uint64";
const requestType = "(" + head + ",uint8,bytes32,uint64,uint16,bytes32,uint48,uint48)";
const cancelType = "(" + head + ",bytes32,uint48,uint48)";

function vote(signature: string, fields: Buffer[], index: number, proof: RpcHex) {
  check(index === 0 || index === 1 || index === 2, "guardianIndex");
  return hex(Buffer.concat([selector(signature),
    tuple(...fields, word(index), dynamic(rpcBytes(proof, SIGNATURE_BYTES, "proof")))]));
}

export function encodeApprovePQRecovery(r: RecoveryRequest, index: number, proof: RpcHex) {
  return vote("approvePQRecovery(" + requestType + ",uint8,bytes)", requestWords(r), index, proof);
}

export function encodeApproveRecoveryCancellation(c: RecoveryCancelRequest, index: number, proof: RpcHex) {
  return vote("approveRecoveryCancellation(" + cancelType + ",uint8,bytes)", cancelWords(c), index, proof);
}

export function encodeFinalizePQRecovery(r: RecoveryRequest, material: RpcHex, pop: RpcHex) {
  return hex(Buffer.concat([selector("finalizePQRecovery(" + requestType + ",bytes,bytes)"),
    tuple(...requestWords(r), dynamic(rpcBytes(material, PUBLIC_KEY_BYTES, "newKeyMaterial")),
      dynamic(rpcBytes(pop, SIGNATURE_BYTES, "newKeyPoP")))]));
}

export function encodeExpireRecovery(r: RecoveryRequest) {
  return hex(Buffer.concat([selector("expireRecovery(" + requestType + ")"), ...requestWords(r)]));
}

export function encodeRecoveryState() {
  return hex(selector("recoveryState()"));
}

export function decodeRecoveryState(result: unknown): RecoveryState {
  try {
    const data = words(result, 4);
    return { recoveryNonce: uint(bigEndian(data[0]!), 64), queuedDigest: hex(data[1]!),
      executeAfter: Number(uint(bigEndian(data[2]!), 48)), queuedValidUntil: Number(uint(bigEndian(data[3]!), 48)) };
  } catch { throw new RecoveryError("recoveryState"); }
}
