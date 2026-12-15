import { randomBytes } from "node:crypto";
import { object } from "../../packages/sdk/bundler/errors.ts";
import { encodeRegisterAT } from "../../packages/sdk/migration/index.ts";
import {
  buildRecoveryCancelRequest, buildRecoveryRequest, decodeRecoveryState, encodeRecoveryState,
  recoveryContext, recoveryDigest,
} from "../../packages/sdk/recovery/index.ts";
import { Mode } from "../../packages/sdk/types/index.ts";
import type { RpcHex } from "../../packages/sdk/types/index.ts";
import { bigEndian, bytes, hex, quantity, rpcQuantity, ZERO_WORD } from "../../packages/sdk/userop/abi.ts";
import type { Actions } from "../cli/actions.ts";
import { calldata, publicStatus } from "../cli/chain.ts";
import { CliError, hash, saveProfile } from "../cli/local.ts";
import { gasAccount } from "../relayer/gas.ts";
import { createRelay, RelayError } from "../relayer/relay.ts";

const day = 86400;
export type RecoveryAction = "start" | "cancel" | "expire" | "finalize" | "simulate-lost" | "time-warp";

function requireState(ok: unknown, code: string, message: string): asserts ok {
  if (!ok) throw new CliError(code, message);
}

export function createRecovery(actions: Actions) {
  const { chain } = actions;
  const { rpc } = chain;
  const lost = new Set<string>();
  const finalized = new Map<string, RpcHex>();
  // The demo Anvil starts with --accounts 0. Unlock only this random gas address
  // during a relay submission, without importing a wallet or signer credential.
  const gas = gasAccount(hex(randomBytes(20)), undefined);
  const relay = createRelay({ rpc, gas, gasLimit: 5_000_000n, allow: new Set() });

  async function submit(action: string, body: object) {
    await chain.assertLocal();
    await rpc.call("anvil_setBalance", [gas.address, rpcQuantity(10n ** 18n)]);
    await rpc.call("anvil_impersonateAccount", [gas.address]);
    try {
      const mined = await relay.mutate(action, body);
      if (mined.status !== "success") throw new CliError("RECOVERY_REVERTED", "Recovery transaction reverted.", mined);
      return mined.txHash;
    } catch (error) {
      if (error instanceof RelayError) {
        throw new CliError(error.message, "Recovery relayer rejected the operation.", error.details);
      }
      throw error;
    } finally {
      await rpc.call("anvil_stopImpersonatingAccount", [gas.address]);
    }
  }

  async function read(name: string) {
    const profile = await actions.profile(name);
    const { account, pendingRecovery: pending } = profile;
    const snapshot = await chain.read(account);
    const at = { blockHash: snapshot.blockHash, requireCanonical: true };
    const call = (data: RpcHex) => rpc.call("eth_call", [{ to: account, data }, at]);
    const [raw, block, delay] = await Promise.all([
      call(encodeRecoveryState()), rpc.call("eth_getBlockByHash", [snapshot.blockHash, false]), call(calldata("recoveryDelay()")),
    ]);
    const state = decodeRecoveryState(raw);
    const now = Number(quantity(object(block)?.timestamp, 48));
    const recoveryDelay = Number(bigEndian(bytes(delay, 32)));
    const queued = state.queuedDigest !== ZERO_WORD;
    const context = recoveryContext(snapshot);
    const matches = pending && hex(recoveryDigest(context, pending.request)) === state.queuedDigest;
    const current = publicStatus(snapshot);
    const guardians = profile.guardianKeys;
    const recorded = current.pqGuardiansReady && guardians?.length === 3 &&
      snapshot.guardians.every((g, i) => guardians[i]?.pkHash === g.pkHash);
    const collecting = pending && !queued && BigInt("0x" + pending.request.recoveryNonce) === state.recoveryNonce &&
      pending.request.policyEpoch === current.policyEpoch.toString(16).padStart(16, "0") &&
      pending.request.validUntil >= now + recoveryDelay + day;
    const phase = queued ? now > state.queuedValidUntil ? "expired" : now >= state.executeAfter ? "ready" : "queued"
      : collecting ? "collecting" : finalized.get(name) === current.pkHash ? "finalized" : "idle";
    const status = {
      profile: name, ...current, derivedKeyId: snapshot.derivedKeyId, recoveryState: state, now, recoveryDelay,
      phase, simulatedLost: lost.has(name), guardiansRecorded: Boolean(recorded),
      approvals: queued || phase === "finalized" ? 2 : collecting ? pending.approvals : 0,
      replacementPkHash: matches || collecting ? "0x" + pending!.request.newKeyHash : null,
    };
    return { profile, account, snapshot, context, state, queued, matches, status };
  }

  async function mutate(name: string, action: RecoveryAction, seconds?: number) {
    if (action === "time-warp") {
      await chain.assertLocal();
      requireState(seconds && Number.isSafeInteger(seconds) && seconds > 0 && seconds <= 30 * day + 1,
        "INVALID_SECONDS", "Choose a positive whole number of seconds up to 30 days plus one second.");
    }
    const { profile, account, snapshot, context, state, queued, matches, status } = await read(name);
    requireState(snapshot.registry.mode === Mode.PostQuantum, "POLICY_MODE", "The recovery demo requires post-quantum mode.");
    const { now, recoveryDelay } = status;
    const txHashes: RpcHex[] = [];
    const preparation: RpcHex[] = [];
    let pending = profile.pendingRecovery;

    if (action === "simulate-lost") {
      lost.add(name);
      finalized.delete(name);
    } else if (action === "time-warp") {
      await rpc.call("evm_increaseTime", [seconds]);
      await rpc.call("evm_mine", []);
    } else if (action === "start" || action === "cancel") {
      requireState(action === "start" ? !queued : queued, "RECOVERY_QUEUE", "Refresh the recovery queue before proceeding.");
      requireState(status.guardiansRecorded, "GUARDIANS_NOT_RECORDED",
        "Configure three ML-DSA guardians through this demo in the current signer session first.");
      const signer = actions.requireSigner();
      const window = { validAfter: now, validUntil: now + 30 * day };
      const guardians = profile.guardianKeys!;
      const cancelRequest = action === "cancel" ? buildRecoveryCancelRequest(snapshot, state, window) : undefined;
      if (cancelRequest) {
        requireState(matches, "RECOVERY_MISSING", "Guardian signing requires the matching queued recovery request.");
      } else {
        if (!pending || status.phase !== "collecting") {
          const key = await signer.createKey();
          const request = buildRecoveryRequest(snapshot, state, hex(key.pkHash), window, now, recoveryDelay);
          pending = profile.pendingRecovery = { keyHandle: key.keyHandle, request, approvals: 0 };
          await saveProfile(name, profile);
        }
        const key = await signer.getKey(pending.keyHandle);
        requireState(hex(key.pkHash) === "0x" + pending.request.newKeyHash, "MLDSA_MISMATCH", "Replacement key mismatch.");
        // A/T registration is public. A wallet EXECUTE would require the lost key.
        for (const part of await chain.missingAT(snapshot.mldsaKeyFactory, hex(key.pkHash))) {
          const receipt = await chain.setupTx(snapshot.mldsaKeyFactory, encodeRegisterAT(part, hex(key.publicKey)));
          preparation.push(hash(receipt.transactionHash));
        }
      }
      for (let guardianIndex = cancelRequest ? 0 : pending!.approvals; guardianIndex < 2; guardianIndex++) {
        const guardian = guardians[guardianIndex]!;
        requireState(hex((await signer.getKey(guardian.keyHandle)).pkHash) === guardian.pkHash,
          "GUARDIAN_MISMATCH", "Guardian key does not match this signer session.");
        const input = cancelRequest ? { kind: "guardian-cancel", context, cancelRequest, queuedRequest: pending!.request } as const
          : { kind: "guardian-approve", context, request: pending!.request } as const;
        const proof = hex((await signer.signRecovery(guardian.keyHandle, input)).signature);
        txHashes.push(await submit(cancelRequest ? "cancel" : "approve", {
          account, guardianIndex, proof, ...(cancelRequest ? { cancelRequest } : { request: pending!.request }),
        }));
        if (!cancelRequest) {
          pending!.approvals++;
          await saveProfile(name, profile);
        }
      }
      if (!cancelRequest) {
        const after = await read(name);
        requireState(after.matches, "RECOVERY_QUEUE", "The chain has not queued the expected request.");
        return { ...after.status, txHashes, preparation };
      }
    } else {
      requireState(pending && (matches || (!queued && action === "finalize")), "RECOVERY_MISSING",
        "No matching recovery request in this profile. Check the account and signer session.");
      const { request, keyHandle } = pending;
      if (action === "expire") {
        txHashes.push(await submit("expire", { account, request }));
      } else if (queued) {
        requireState(now >= state.executeAfter, "RECOVERY_TOO_EARLY", "The recovery timelock is still active.");
        requireState(now <= state.queuedValidUntil, "RECOVERY_EXPIRED", "Expire this request and start again.");
        const signer = actions.requireSigner();
        const key = await signer.getKey(keyHandle);
        const pop = await signer.signRecovery(keyHandle, { kind: "replacement-pop", context, request });
        txHashes.push(await submit("finalize", { account, request, newKeyMaterial: hex(key.publicKey), newKeyPoP: hex(pop.signature) }));
      }
    }

    if (action === "finalize" || action === "cancel" || action === "expire") {
      const after = await read(name);
      // A retry after a mined finalize and a failed local write can reconcile here.
      const nonce = action === "finalize" ? BigInt("0x" + pending!.request.recoveryNonce) : state.recoveryNonce;
      requireState(!after.queued && after.state.recoveryNonce === nonce + 1n,
        "RECOVERY_UNCONFIRMED", "The chain has not consumed this recovery request.");
      if (action === "finalize") {
        const { request, keyHandle } = pending!;
        const key = after.snapshot.registry;
        requireState(key.ready && key.mode === Mode.PostQuantum && key.publicKeyHash === "0x" + request.newKeyHash &&
          key.keyId === after.snapshot.derivedKeyId && key.keyId === "0x" + request.activeKeyId &&
          key.policyEpoch === BigInt("0x" + request.policyEpoch) + 1n &&
          key.keyVersion === BigInt("0x" + request.expectedPQKeyVersion) + 1n,
          "RECOVERY_UNCONFIRMED", "Replacement key and policy have not been confirmed.");
        profile.mldsaKeyHandle = keyHandle;
        profile.mldsaPkHash = key.publicKeyHash;
      }
      delete profile.pendingRecovery;
      await saveProfile(name, profile);
      if (action === "finalize") {
        lost.delete(name);
        finalized.set(name, profile.mldsaPkHash);
      } else finalized.delete(name);
    }
    return { ...(await read(name)).status, txHashes, preparation };
  }

  return { status: async (name: string) => (await read(name)).status, mutate, isLost: (name: string) => lost.has(name) };
}
