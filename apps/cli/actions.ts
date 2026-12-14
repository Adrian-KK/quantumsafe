import { isDeepStrictEqual } from "node:util";
import { BundlerClient } from "../../packages/sdk/bundler/index.ts";
import { PQCSignerClient } from "../../packages/sdk/signer/index.ts";
import { ECDSA_SECP256K1, ML_DSA_44, Mode } from "../../packages/sdk/types/index.ts";
import type { KeyInfo, RpcHex } from "../../packages/sdk/types/index.ts";
import { addressWord, EMPTY, hex, rpcQuantity, ZERO_WORD } from "../../packages/sdk/userop/abi.ts";
import type { EcdsaSigner, WalletSnapshot } from "../../packages/sdk/wallet/index.ts";
import { calldata, chainId, entryPoint, executeStep, networkError, options, publicStatus } from "./chain.ts";
import type { Chain, ExecuteControl } from "./chain.ts";
import { address, CliError, disposableName, knownFactory, newSalt, readProfile, reportError, saveProfile, withEcdsa } from "./local.ts";
import type { Profile, StorageMode } from "./local.ts";

const recipient = address("0x000000000000000000000000000000000000beef");
const eth = 10n ** 18n;
type Source = { stdin?: boolean | undefined; file?: string | undefined; keySupplyHint?: string };
const demoSource = { keySupplyHint: "QS_ECDSA_KEY" };
type Management = "register" | "migrate" | "rotate" | "guardian";
type ManagementInput = Source & { keyHandle?: string; index?: number; algorithm?: "ml-dsa-44" | "ecdsa"; newFile?: string };

export class Actions {
  readonly chain: Chain;
  readonly signer: PQCSignerClient | undefined;

  constructor(chain: Chain, signer?: PQCSignerClient) {
    this.chain = chain;
    this.signer = signer;
  }

  requireSigner() {
    if (!this.signer) throw new CliError("SIGNER_CONFIG", "Set QS_SIGNER_ENDPOINT and QS_SIGNER_TOKEN_FILE for the local signer.");
    return this.signer;
  }

  async profile(name: string) {
    const profile = await readProfile(name);
    if (!profile) throw new CliError("PROFILE_NOT_FOUND", "Create or import the local account profile first.");
    if (profile.chainId !== rpcQuantity(chainId) || profile.entryPoint !== entryPoint) {
      throw new CliError("PROFILE_CHAIN", "The profile requires local chain 31337 and EntryPoint v0.7.");
    }
    return profile;
  }

  async create(name: string, mode: StorageMode, deploy: boolean, source: Source, explicitFactory?: RpcHex) {
    const signer = this.requireSigner();
    const existing = await readProfile(name);
    if (existing && (!deploy || existing.storageMode !== mode || (explicitFactory && explicitFactory !== existing.factory))) {
      throw new CliError("PROFILE_EXISTS", "Choose a new name or deploy the existing prediction with the same configuration.");
    }
    const predict = async (factory: RpcHex, owner: RpcHex, salt: Buffer) =>
      address("0x" + String(await this.chain.call(factory, "getAddress(address,bytes32)", addressWord(owner), salt)).slice(-40));
    let profile: Profile;
    if (existing) {
      profile = await this.profile(name);
      if (!profile.mldsaKeyHandle || await this.chain.factoryConfig(profile.factory, mode) !== profile.validator ||
          await predict(profile.factory, profile.ecdsaAddress, newSalt(profile)) !== profile.account) {
        throw new CliError("PROFILE_MISMATCH", "The saved profile does not describe this factory prediction.");
      }
      if (hex((await signer.getKey(profile.mldsaKeyHandle)).pkHash) !== profile.mldsaPkHash) {
        throw new CliError("MLDSA_MISMATCH", "The local signing key does not match the profile.");
      }
    } else {
      profile = await withEcdsa({ ...source, generate: true }, async (ecdsa) => {
        const { factory, validator } = await this.chain.factory(mode, explicitFactory);
        const key = await signer.createKey();
        const salt = newSalt({ mldsaKeyHandle: key.keyHandle });
        return {
          account: await predict(factory, ecdsa.address, salt), storageMode: mode, chainId: rpcQuantity(chainId),
          entryPoint, factory, validator, mldsaKeyHandle: key.keyHandle, mldsaPkHash: hex(key.pkHash), ecdsaAddress: ecdsa.address,
        };
      });
      await saveProfile(name, profile);
    }
    if (!deploy) return { profile: name, ...profile, deployed: false, mode: "LEGACY", policyEpoch: 1n };
    if (await this.chain.code(profile.account) === EMPTY) {
      await this.chain.setupTx(profile.factory,
        calldata("createAccount(address,bytes32)", addressWord(profile.ecdsaAddress), newSalt(profile)));
    }
    const current = await this.chain.read(profile.account);
    if (current.deposit === 0n) await this.chain.setupTx(entryPoint, calldata("depositTo(address)", addressWord(profile.account)), 2n * eth);
    if (current.ethBalance === 0n) await this.chain.setupTx(profile.account, EMPTY, eth);
    return { profile: name, ...profile, deployed: true, ...publicStatus(await this.chain.read(profile.account)), chainId: profile.chainId };
  }

  async import(name: string, account: RpcHex, keyHandle: string | undefined, source: Source, explicitFactory?: RpcHex) {
    const signer = keyHandle ? this.requireSigner() : undefined;
    const snapshot = await this.chain.read(account);
    const old = await readProfile(name);
    if (old && old.account !== account) throw new CliError("PROFILE_EXISTS", "The chosen profile already belongs to another account.");
    const { storageMode, validator } = await this.chain.accountConfig(account);
    const factory = explicitFactory ?? old?.factory ?? await knownFactory(storageMode);
    if (!factory || await this.chain.factoryConfig(factory, storageMode) !== validator) {
      throw new CliError("FACTORY_MISMATCH", "Supply the deployed AccountFactory address with --factory.");
    }
    if (snapshot.registry.publicKeyHash !== ZERO_WORD && !keyHandle) {
      throw new CliError("MLDSA_HANDLE_REQUIRED", "Supply the local handle for the registered on-chain ML-DSA key.");
    }
    if (keyHandle && hex((await signer!.getKey(keyHandle)).pkHash) !== snapshot.registry.publicKeyHash) {
      throw new CliError("MLDSA_MISMATCH", "The local ML-DSA handle does not match the on-chain key hash.");
    }
    if (snapshot.registry.mode !== Mode.PostQuantum) {
      await withEcdsa({ ...source, expected: snapshot.registry.ecdsaSigner }, async () => {});
    } else if (source.file || source.stdin || process.env.QS_ECDSA_KEY) {
      throw new CliError("ECDSA_NOT_ACTIVE", "Post-quantum accounts have no on-chain ECDSA signer to match.");
    }
    await saveProfile(name, {
      account, storageMode, chainId: rpcQuantity(chainId), entryPoint, factory, validator,
      mldsaKeyHandle: keyHandle ?? null, mldsaPkHash: snapshot.registry.publicKeyHash,
      ecdsaAddress: snapshot.registry.ecdsaSigner,
    });
    return { profile: name, storageMode, factory, validator, mldsaKeyHandle: keyHandle ?? null,
      mldsaHandleVerified: Boolean(keyHandle), ...publicStatus(snapshot) };
  }

  async status(name: string) {
    const profile = await this.profile(name);
    if (await this.chain.code(profile.account) === EMPTY) {
      return { profile: name, ...profile, deployed: false, mode: "LEGACY", policyEpoch: 1n };
    }
    return { profile: name, storageMode: profile.storageMode, deployed: true, ...publicStatus(await this.chain.read(profile.account)) };
  }

  async authorize<T>(snapshot: WalletSnapshot, source: Source, action: (ecdsa?: EcdsaSigner) => Promise<T>) {
    return snapshot.registry.mode === Mode.PostQuantum ? action() :
      withEcdsa({ ...source, expected: snapshot.registry.ecdsaSigner }, action);
  }

  async send(name: string, to: RpcHex, value: bigint, source: Source) {
    const p = await this.profile(name);
    const s = await this.chain.read(p.account);
    return this.authorize(s, source, async (ecdsa) => {
      const signer = s.registry.mode === Mode.Legacy ? undefined : this.requireSigner();
      const step = await executeStep(s, to, value, p, signer, ecdsa);
      return (await this.chain.submit(step)).receipt;
    });
  }

  async prepareAT(profile: Profile, snapshot: WalletSnapshot, key: KeyInfo, ecdsa?: EcdsaSigner) {
    const orchestrator = this.chain.orchestrator(profile, this.requireSigner());
    const preparation = [];
    for (const part of await this.chain.missingAT(snapshot.mldsaKeyFactory, hex(key.pkHash))) {
      const step = await orchestrator.prepareAT(part, key.keyHandle, options(snapshot, profile, ecdsa, "prepare"));
      preparation.push({ part, ...(await this.chain.submit(step)).receipt });
    }
    return preparation;
  }

  async manage(command: Management, name: string, input: ManagementInput = {}) {
    const signer = this.requireSigner();
    const profile = await this.profile(name);
    const snapshot = await this.chain.read(profile.account);
    const mode = snapshot.registry.mode;
    if ((command === "register" && mode !== Mode.Legacy) || (command === "migrate" && mode === Mode.PostQuantum) ||
      (command === "rotate" && input.algorithm === "ecdsa" && mode === Mode.PostQuantum) ||
      (command === "rotate" && input.algorithm !== "ecdsa" && mode === Mode.Legacy) ||
      (command === "guardian" && input.algorithm === "ecdsa" && mode === Mode.PostQuantum)) {
      throw new CliError("POLICY_MODE", "This management operation is unavailable in the current signing mode.");
    }
    if (command === "migrate" && !snapshot.registry.ready) {
      throw new CliError("PQ_KEY_NOT_READY", "Register and prepare the ML-DSA key before migrating.");
    }
    if (command === "migrate" && mode === Mode.Hybrid && !publicStatus(snapshot).pqGuardiansReady) {
      throw new CliError("PQ_GUARDIANS_NOT_READY", "Configure three distinct ML-DSA guardians before migrating to post-quantum mode.");
    }
    const orchestrator = this.chain.orchestrator(profile, signer);
    return this.authorize(snapshot, input, async (ecdsa) => {
      const sign = options(snapshot, profile, ecdsa, "proof");
      const complete = async (
        step: Awaited<ReturnType<typeof orchestrator.rotateKey>>, binding?: Partial<Profile>,
        preparation: Awaited<ReturnType<Actions["prepareAT"]>> = [],
      ) => {
        const result = await this.chain.submit(step);
        if (binding) await saveProfile(name, { ...profile, ...binding });
        return { operation: command, before: result.before, after: result.after, preparation, receipt: result.receipt };
      };
      if (command === "migrate") {
        const active = profile.mldsaKeyHandle;
        if (!active) throw new CliError("MLDSA_HANDLE_REQUIRED", "Register the local ML-DSA key before migrating.");
        const step = mode === Mode.Legacy ? await orchestrator.migrateLegacyToHybrid(active, sign) :
          await orchestrator.migrateHybridToPQ({ ...sign, gas: { ...sign.gas, callGasLimit: 250_000n } });
        return complete(step);
      }
      if (input.algorithm === "ecdsa") {
        return withEcdsa({ replacement: true, generate: true, file: input.newFile }, async (newSigner) => {
          const key = { algorithm: ECDSA_SECP256K1, signer: newSigner } as const;
          const budget = { ...sign, gas: { ...sign.gas, callGasLimit: 250_000n } };
          return command === "rotate"
            ? complete(await orchestrator.rotateKey(key, budget), { ecdsaAddress: newSigner.address })
            : complete(await orchestrator.configureGuardian(input.index!, key, budget), guardianBinding(null));
        });
      }
      const candidate = input.keyHandle ?? (command === "register" ? profile.mldsaKeyHandle : undefined);
      const key = candidate ? await signer.getKey(candidate) : await signer.createKey();
      const pkHash = hex(key.pkHash);
      if ((command === "rotate" || command === "register") && pkHash === snapshot.registry.publicKeyHash) {
        throw new CliError("KEY_UNCHANGED", "Select a different ML-DSA key handle.");
      }
      const preparation = await this.prepareAT(profile, snapshot, key, ecdsa);
      const replacement = { algorithm: ML_DSA_44, keyHandle: key.keyHandle } as const;
      const binding = { mldsaKeyHandle: key.keyHandle, mldsaPkHash: pkHash };
      if (command === "register") return complete(await orchestrator.registerCandidate(key.keyHandle, sign), binding, preparation);
      if (command === "rotate") return complete(await orchestrator.rotateKey(replacement, sign), binding, preparation);
      return complete(await orchestrator.configureGuardian(input.index!, replacement, sign),
        guardianBinding({ keyHandle: key.keyHandle, pkHash }), preparation);

      function guardianBinding(key: { keyHandle: string; pkHash: RpcHex } | null) {
        const guardianKeys = profile.guardianKeys?.slice() ?? [null, null, null];
        guardianKeys[input.index!] = key;
        return { guardianKeys };
      }
    });
  }

  async negative(name: string, control: ExecuteControl, canonical?: BundlerClient) {
    const p = await this.profile(name);
    const before = await this.chain.read(p.account);
    const build = (ecdsa?: EcdsaSigner) => executeStep(before, recipient, 1n, p, this.signer, ecdsa,
      canonical && control === "verification-500k" ? undefined : control);
    const step = control === "pq-downgrade" ? await withEcdsa({ ...demoSource, expected: p.ecdsaAddress }, build) :
      await this.authorize(before, demoSource, build);
    try {
      await (canonical ?? this.chain.bundler).sendUserOperation(step.userOperation, entryPoint);
    } catch (error) {
      const rejection = reportError(networkError(error));
      const code = String(rejection.code), reason = rejection.reason;
      const gasRejection = canonical
        ? /verification\s*gas\s*limit is \d+ but must be at most 500000\b/iu.test(reason)
        : /AA23|AA26|verification\s*gas|out of gas/iu.test(code + reason);
      const matched = control === "bad-signature" ? /AA24|signature/iu.test(code + reason) :
        control === "verification-500k" ? gasRejection :
          /AA23|PolicySnapshotMismatch|0x8bc3962b/iu.test(code + reason);
      if (!matched) throw new CliError("UNEXPECTED_REJECTION", "Bundler rejected the control for an unexpected reason.", { control, rejection });
      const after = await this.chain.read(p.account);
      const stable = ({ blockHash: _hash, blockNumber: _block, ...state }: WalletSnapshot) => state;
      if (!isDeepStrictEqual(stable(before), stable(after))) throw new CliError("CONTROL_STATE_CHANGED", "The rejected control changed account state.");
      return { control, rejected: true, unchanged: true, ...rejection,
        ...(control === "verification-500k" && { verificationCap: 500_000, enforcement: canonical ? "canonical-bundler" : "userop-gas-limit" }) };
    }
    throw new CliError("CONTROL_ACCEPTED", "Bundler accepted an operation expected to fail.", { control });
  }

  async demo(mode: StorageMode, canonicalEndpoint?: string, name = disposableName()) {
    const canonical = canonicalEndpoint ? new BundlerClient(canonicalEndpoint, 150_000) : undefined;
    if (canonical && !(await canonical.supportedEntryPoints()).includes(entryPoint)) {
      throw new CliError("ENTRYPOINT", "The canonical Bundler must support EntryPoint v0.7.");
    }
    const run = async <T>(stage: string, action: () => Promise<T>): Promise<T> => {
      try {
        return await action();
      } catch (error) {
        const { code, reason, ...details } = reportError(networkError(error));
        throw new CliError(String(code), reason, { ...details, stage, profile: name });
      }
    };
    const created = await run("create", () => this.create(name, mode, true, {}));
    const legacy = await run("send-legacy", () => this.send(name, recipient, 1n, demoSource));
    const badSignature = await run("bad-signature", () => this.negative(name, "bad-signature"));
    const register = await run("register", () => this.manage("register", name, demoSource));
    const oldEpoch = await run("old-epoch", () => this.negative(name, "old-epoch"));
    const preparedKeys = await run("prepare-public-key-data", async () => {
      const profile = await this.profile(name);
      const snapshot = await this.chain.read(profile.account);
      return this.authorize(snapshot, demoSource, async (ecdsa) => {
        const keys = [];
        // The guardian and rotation keys need identical public A/T data in any signing mode.
        for (const role of ["guardian-0", "guardian-1", "guardian-2", "rotation"]) {
          const key = await this.requireSigner().createKey();
          const preparation = await this.prepareAT(profile, snapshot, key, ecdsa);
          keys.push({ role, keyHandle: key.keyHandle, preparation });
        }
        return keys;
      });
    });
    const hybridMigration = await run("migrate-hybrid", () => this.manage("migrate", name, demoSource));
    const hybrid = await run("send-hybrid", () => this.send(name, recipient, 1n, demoSource));
    const guardians = [];
    for (const index of [0, 1, 2]) {
      const keyHandle = preparedKeys[index]!.keyHandle;
      guardians.push(await run(`guardian-${index}`, () => this.manage("guardian", name, { ...demoSource, index, keyHandle })));
    }
    const pqMigration = await run("migrate-pq", () => this.manage("migrate", name, demoSource));
    const pq = await run("send-pq", () => this.send(name, recipient, 1n, demoSource));
    const downgrade = await run("pq-downgrade", () => this.negative(name, "pq-downgrade"));
    const cap = await run("verification-500k", () => this.negative(name, "verification-500k"));
    const canonicalCap = canonical && await run("canonical-500k", () => this.negative(name, "verification-500k", canonical));
    const rotate = await run("rotate", () => this.manage("rotate", name, { ...demoSource, keyHandle: preparedKeys[3]!.keyHandle }));
    const status = await run("status", () => this.status(name));
    return {
      profile: name, created, preparedKeys, positive: { legacy, register, hybridMigration, hybrid, guardians, pqMigration, pq, rotate },
      negative: [badSignature, oldEpoch, downgrade, cap], ...(canonicalCap && { canonicalCap }), status,
    };
  }
}
