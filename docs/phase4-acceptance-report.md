# QuantumSafe Phase 4 acceptance report

## Implemented

- Pinned SKALE `088fee22dcacfc788fbf79bcc1b62daf4f26a5cf` and its `IPQVerifier` gitlink as SHA-256-verified source archives. Windows and Linux installers place them in ignored `contracts/lib/`. Foundry 1.5.1 and Solidity `0.8.30+commit.73712a01` compiled the pinned sources. [Dependency and source decision record](dependencies.md) · [Connectivity probe](../connectivity-probe.json)
- Added the immutable, stateless `MLDSAValidator`. It derives A/T from the fixed factory, SKALE parameter set `0` and `pkHash`. It verifies exact lengths, `STOP` prefixes and observed code hashes before using the registered-only Pure ML-DSA-44 path. The account supplies a raw 32-byte digest.
- Enabled Legacy `operation=1` registration and replacement. `validateUserOp` checks the canonical payload and the current ECDSA authorization. Execution checks the snapshot again, binds the stable candidate ID, public-key hash and exact version, checks independently deployed A/T, and verifies the seven-word `QuantumSafe.Register.v1.PoP` digest. Success writes the new key version, ready bit, parameter set `0`, observed A/T hashes and the next epoch, then emits `PQKeyRegistered`. Mode A stores a byte-identical public-key copy. Mode B omits the copy. Legacy authorization still expects active key ID zero.
- Generated four account-bound hedged PoPs with the existing Phase 3 daemon. The test-only ACVP exporter reuses the Phase 3 decoder and both locked Rust libraries. New fixture records contain only `pk`, `msg`, `sig` and `expected`. [Public fixture provenance and SHA-256](archive/phase4/fixture-provenance.json)

## Files changed

| Area | Changes |
|---|---|
| Production Solidity | `AccountFactory.sol`, `QuantumSafeAccount.sol`, `IMLDSAValidator.sol`, `MLDSAValidator.sol` |
| Dependency and replay | `foundry.toml`, Windows and Bash dependency installers, constructor and gas budget updates in `Phase2Demo.s.sol`, `ExportPhase4Calls.s.sol`, Python test-vector export and Anvil replay |
| Test coverage | Updated the factory and account regressions. Added preparation and verifier measurements, adapter tests, differential cases, EntryPoint registration and replacement, scope audit, shared helpers and three public fixture files. |
| Rust | `crypto/ml-dsa-rs/src/vectors.rs` under `cfg(test)` exports public vectors using the existing decoder. The SDK and signing service product paths are unchanged. |
| Evidence | Dependency record, connectivity probe, this report, fixture checksums, compressed disassemblies, scoped Foundry measurements, Anvil receipts and the local JSON receipt. |

## Commands run

Run the Solidity commands from `contracts/` with the pinned `forge`, `cast`, `anvil` and `solc` available. Run Cargo from the repository root.

| Purpose | Command |
|---|---|
| Baseline and dependency verification | `forge test` at `a6f36cb`, `./script/install-dependencies.ps1 -ArchiveDirectory <verified-archives>`, and `bash script/install-dependencies.sh <verified-archives>` in a fresh Git Bash staging tree |
| Explicit SKALE build | `forge build lib/mldsa-solidity/src/MLDSAVerifier.sol lib/mldsa-solidity/src/MLDSAKeyFactory.sol` |
| Preparation, adapter and differential tests | `forge test --match-contract MLDSAFactoryBaselineTest -vv`, `forge test --match-contract MLDSAValidatorTest -vv`, `forge test --match-contract 'Phase4(Registration\|Differential)Test'` |
| Existing Rust signer and public fixtures | `cargo build --locked`, `cargo fmt --all`, `cargo test --locked`, and `cargo test --locked phase4_export_public_vectors -- --ignored` with `QS_PHASE4_EXPORT_DIR` pointing at `contracts/test/fixtures/`. Run `python -B script/phase4_vectors.py <signer-executable>` from `contracts/` to generate new hedged test keys and PoPs. Replay uses the committed public vectors. |
| Scope audit | `cast disassemble` on the compiled runtime bytecode for both objects and `forge test --match-contract Phase4ValidationAuditTest -vvv` |
| Anvil gas and live replay | `python -B script/phase4_anvil.py --both-modes` and `python -B script/phase4_anvil.py`. Both launch and stop their own loopback Anvil on chain `31337`, Prague, and a 60,000,000 block gas limit. The live replay sends each transaction with an explicit, checked gas limit and at least 100,000 gas above the RPC estimate. |
| Final checks | `forge fmt --check`, `forge build --force`, `forge test`, and `git diff --check` |

The locally available Foundry paths did not contain the executables. The Windows v1.5.1 release archive was downloaded into the ignored tool directory and matched the Phase 3 SHA-256. The compiler matched the official manifest. Rust 1.98.0 used its bundled LLD, the installed Windows SDK and the checksum-verified x64 desktop static CRT. The Windows CRT libraries emitted missing-PDB debug information warnings. The build and tests completed.

The four lint warnings carried over from baseline `a6f36cb` in Forge 1.10.1 are `encode-packed-collision` for the fixed creation bytecode and fixed-width constructor arguments in `AccountFactory.sol`, `reentrancy-eth` for the `nonReentrant` execution path in `QuantumSafeAccount.sol`, and two test-only `environment-read-across-mutation` findings in `QuantumSafeAccount.t.sol` and `LegacyUserOp.sol` from the intentional chain-ID replay test.

## Tests

| Check | Result |
|---|---|
| Phase 2 starting baseline | 41 passed across six suites before implementation and again after installing the locked source. |
| Phase 4 Foundry | 68 passed across 11 suites, including the 41 baseline regression cases. Six fuzz tests each completed 1,024 runs. |
| Differential | 20 cases across SKALE fast and slow paths, 40 matching outcomes. Includes both Golden signatures and six negative classes for each, two ACVP `sigGen` positives, two ACVP `sigVer` negatives, an independent RustCrypto hedged positive and a context-signed rejection. |
| Rust | 12 existing tests passed. The normally ignored public fixture exporter passed in its explicit run. Both Rust libraries agreed on the four ACVP and two additional cross-library outcomes. Four account-bound PoPs also passed daemon verification and on-chain registration. |
| EntryPoint and security | Each storage mode verified all 48 registry slots after first registration and replacement. Tests covered `AA24` without nonce consumption after external PoP tampering, signed invalid PoP with a consumed nonce and unchanged registry, the same-bundle old-epoch race, missing A/T combinations, malformed ABI, wrong binding fields, stale or redundant candidates, and counterfactual creation. The `initCode` fixture uses a 3M verification budget to cover the Phase 4 code deposit and checks the same Legacy behavior. Operations 2–4 revert with `UnsupportedOperation`. |
| ERC-7562 | Four audit tests passed. Both validation operations read only `S+0` and `S+1`, write zero slots and call only the ECDSA precompile in the funded trace. The adapter accessed only deployed derived A/T on the ready path and touched zero storage slots. The opcode audit covers missing A and missing T with A deployed. |

The single-call audit uses `missingAccountFunds = 0`, so the trace excludes the prefund `CALL` to the EntryPoint that ERC-7562 permits when funds are missing. [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562)

## Evidence

The Golden A runtime was 12,289 B with codehash `0x91d5fa2db84b3f1554083cb32c1c045be21f6d76293728aab663344a8f76b50c`. T was 3,137 B with codehash `0x92651a613f6d6662903b5392ebab6a0f1dc8f3e28904e127d1912104a700842b`. Both began with `0x00`. The adapter trace observed two 1-byte prefix checks at offset 0, then T copies of 64 B at offset 1 and 3,072 B at offset 65, and an A copy of 12,288 B at offset 1. The valid adapter trace recorded 11 derived-code accesses. The unprepared adapter issued one size probe and reverted before entering `MLDSAKeys.verify`. The direct upstream control probed the missing T address and entered the slow verifier. [SKALE measurements](archive/phase4/skale-baseline.json) · [Disassembly checks and checksums](archive/phase4/disassembly-check.json) · [Foundry opcode and access assertions](archive/phase4/foundry-validation-audit.log.txt)

| Foundry cold external call | Gas | ABI calldata bytes |
|---|---:|---:|
| `registerA` | 5,493,615 | 1,412 |
| `registerT` | 2,238,818 | 1,412 |
| `commitA` control | 2,840,074 | 1,412 |
| `storeA` control | 2,655,199 | 12,420 |
| SKALE fast verify, raw 32 B message | 2,648,372 | 2,660 |
| SKALE slow verify, raw 32 B message | 5,754,283 | 4,004 |

The Foundry frame figures use Forge 1.5.1 metering, and the Anvil receipt `gasUsed` figures are on-chain measurements that reproduced across the reviewed versions. The Foundry call measurements exclude transaction intrinsic gas and calldata pricing. The full adapter frame used 2,675,747 gas on the Golden signature. The four independent Anvil preparation transactions used 5,531,099 and 5,533,614 gas for A and 2,280,824 and 2,280,908 gas for T.

| Anvil `handleOps` | `validateUserOp` frame | `executeUserOp` frame | Receipt gas used | RPC estimate | Declared gas limit | ABI calldata bytes |
|---|---:|---:|---:|---:|---:|---:|
| Mode A first | 32,443 | 3,752,578 | 3,932,376 | 4,827,971 | 4,927,971 | 5,220 |
| Mode A replacement | 32,443 | 2,960,990 | 3,123,568 | 4,810,751 | 4,910,751 | 5,220 |
| Mode B first | 32,443 | 2,841,780 | 3,021,518 | 4,827,911 | 4,927,911 | 5,220 |
| Mode B replacement | 32,411 | 2,750,040 | 2,912,514 | 4,810,647 | 4,910,647 | 5,220 |

The declared verification budget was 500,000 gas for deployed senders. Actual validation stayed below the canonical 500,000 reference and the private Rundler 8M reference. The call gas limit was 4,500,000. Each registration calldata includes a 2,420 B PoP, 1,312 B public key and 65 B ECDSA signature. The fixture set `preVerificationGas` to 100,000. Prague EIP-7623 outer transaction floors ranged from 191,040 to 191,520 gas including the 21,000 base charge. The actual receipts exceeded those floors. Both storage modes use the same registration ABI. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) · [Gas measurement receipts](archive/phase4/anvil-gas.json)

**Green.** Fast verification was under 3.5M, Mode A first registration was under 6M, all registration estimates and limits were under the 8.39M selection target, and each separate preparation transaction was under 8M. The maximum declared gas across the fresh live run was 5,671,122, below the 15.10M builder cap reference and the 16,777,216 hard cap. The Prague harness checked the latter explicitly. Two observed adapter frames sum to about 5.35M before account and EntryPoint overhead. Phase 6 must measure that path with its actual rotation calldata and state writes. [Gas verdict and thresholds](archive/phase4/gas-verdict.json) · [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825)

| Fresh Mode A live transaction | `UserOperationEvent.success` | Nonce afterward | Registry version and epoch | Hash |
|---|---|---:|---|---|
| First registration | `true` | 1 | 1 and 2 | `0x3cbfa1a93a50d141dc686ad6a026c5811f778f308e9e1293cc66814c97a1bcbf` |
| Candidate replacement | `true` | 2 | 2 and 3 | `0xa0f0d4c3120e8021d1a0835f625109f48014dbb59b76b0eb99af418814758f23` |
| Authorized wrong PoP | `false` | 3 | 2 and 3 | `0xa192a0d62f53798f1f140446db9730601dbf3b50c2d211226c0450072779fb03` |

The live archive includes infrastructure and A/T transaction receipts, both `PQKeyRegistered` events, the invalid-PoP revert event, and post-transaction `registryState`, `publicKeyCopy` and `precomputedCodeHashes` results. [Fresh Anvil evidence](archive/phase4/anvil-live.json)

## Known limitations

- The binding `phase4-final-plan.md` referenced by the brief was absent from the checkout. Execution used the four locked decisions and ten gates reproduced in the brief, with the adopted spec and ADR-013 for the remaining context. Comparison with the separate plan remains pending.
- Fireblocks differential and benchmarking move to Phase 8 under the brief’s staged deferral, superseding the earlier two-verifier Phase 4 wording in ADR-010. Real Rundler and Alto admission are Phase 7 work, with deployment and operational evidence in Phase 10.
- The Phase 1 spec sketches validation with full public-key loading in A and inline public keys in B. ADR-013 and the brief adopt the shared factory-derived fast path. Both modes transmit the full key in a registration payload. Their persistent copy policies differ.
- The official ACVP empty-context inputs are 4,608–8,192 bytes. They and the intentionally double-prefixed or hex-text Golden inputs retain their original lengths through SKALE's upstream fast and slow entry points. The project adapter's ABI admits a 32-byte digest. It rejects the separate context-signed vector under its fixed empty context, and the original Golden context mismatch was checked on both upstream context-capable paths.
- The PoP fixtures bind addresses derived from the Phase 4 account creation bytecode and constructor inputs. Re-export them after a change to those inputs so the test signer binds the new deterministic addresses.
- Measurements use project `0.8.30`, Prague, optimizer 200 and via IR. SKALE's upstream build pins `0.8.37`. The mounted local EntryPoint v0.7 runtime was 11,908 B. The canonical mainnet runtime is 16,035 B. The recompiled fixture exercised the actual v0.7 flow locally. Its bytecode and gas should be treated as local reference data. Two mutability suggestions are in the pinned SKALE sources.
- The Bash installer passed a fresh checksum-verified extraction under Git Bash on Windows. Execution on a native Linux host remains pending. The Phase 4 scope audit is local and does not claim Bundler admission or independent production security certification.

## Security considerations

- Legacy registration requires current ECDSA authorization and possession of the new ML-DSA key. A compromised Legacy ECDSA key can still authorize an attacker-controlled candidate. An external bit flip in `callData` invalidates the signed UserOp hash before nonce consumption. A genuinely authorized bad PoP consumes a nonce and fees once included, with business state rolled back.
- Preparing A/T is permissionless and separate from the registration bundle. The fixed upstream functions return the existing addresses on duplicate preparation. The account trusts deterministic derivation by the fixed factory and checks the observed code, size and prefix before binding it. It derives A/T from `pkHash`. A replacement preserves its account-derived key ID.
- The three A/T readiness checks are intentional. `_register` captures the code hashes for the registry, `verifyRegistered` enforces the adapter's preconditions, and SKALE's `load` checks readiness when loading the data. Keeping each check in place preserves correctness and stays within the measured gas thresholds. Returning checked code hashes from a future verification interface could remove the account's separate inspection.
- ERC-7562 OP-012 permits `GAS` immediately **before** a call, as its gas argument. The account trace and compiled artifact follow that ordering. The adapter path has zero `GAS`, call, storage, blocked environment and creation opcodes. Its disassembly has an unreachable compiler `INVALID` separator after the final unconditional jump and before the trailing runtime data. A direct invalid call to the adapter can still touch one empty address during its size preflight. Real COD-010 revalidation remains a Bundler-stage check. [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562)
- Anvil uses the public test defaults only. The daemon generates test keys in an isolated transient keystore. Exported fixtures and replay records contain only public test data.

## Next-stage readiness

Before invoking the adapter during validation, Phase 5 must require the registry's `ready` binding (`S+4`) and use its stored `pkHash` (`S+3`). It must also confirm that the bundler treats the factory-derived A/T addresses as account-associated because a bundler may otherwise reject their `EXTCODE*` accesses during validation. Phase 4 invokes the adapter only during execution.

The delivered Phase 4 scope wires `operation=1` only, including independently prepared A/T, real PoP verification, first registration, replacement and epoch bump. Phase 5 wires Hybrid AND and PQ-only validation. Phase 6 wires operations 2, 3 and 4 and Guardian recovery. Phase 7 exercises actual private-pool admission and tracing. Phase 8 adds the deferred Fireblocks comparison. The measured SKALE fast path and split registration passed the Phase 4 green thresholds.
