# QuantumSafe Phase 6 acceptance report

## Implemented

- Operations 2–4 now run through EntryPoint v0.7 with shared validation and execution policy checks. Legacy registers a ready ML-DSA candidate before migrating to Hybrid. Hybrid migrates to PQ only with three distinct ML-DSA-44 Guardians, retaining the active key and clearing the ECDSA signer.
- Legacy ECDSA rotation is enabled for slot 1. Hybrid authorizes either slot with both keys. PQ authorizes only slot 2 with its current ML-DSA key. ML-DSA rotation preserves key ID and updates the version, hash, ready flag and A/T bindings. Mode A also updates the on-chain public-key copy.
- Guardian configuration and Invariant 7 are enforced on chain. The strongly typed recovery entries deterministically revert `RecoveryNotImplemented()`. [Migration](migration.md) · [Recovery design](recovery-design.md)

## Files changed

| Paths | Purpose |
|---|---|
| `contracts/src/account/QuantumSafeAccount.sol`, `contracts/src/registry/GuardianStorage.sol`, `contracts/src/recovery/IRecoveryManager.sol` | Phase 6 contract paths delivered in the continuation base `4d9343d`. |
| `contracts/test/QuantumSafeAccount.t.sol`, `contracts/test/Phase5Validation.t.sol` | Three named legacy assertion updates from the continuation base and the approved 4,000,000-gas counterfactual deployment budget. |
| `contracts/test/Phase6*.t.sol`, `contracts/test/helpers/Phase6Operations.sol`, `contracts/test/helpers/MockMLDSAValidator.sol` | Lifecycle tests, security matrix, invariant handler and validation audit. |
| `contracts/test/fixtures/`, `contracts/script/ExportPhase6Signatures.s.sol`, `contracts/script/phase6_*.py` | Public Rust/Solidity vectors, live replay and runtime disassembly. |
| `docs/archive/phase6/`, `docs/migration.md`, `docs/recovery-design.md`, architecture, cryptography, threat model and ADR-013 | Evidence, operator guide, recovery design and aligned authorization rules. |

## Commands run

The base and tag resolve to `e719e5a`. The continuation starts at `4d9343d`. Solidity is pinned to 0.8.30, Prague, optimizer 200 and via IR.

| Check | Commands |
|---|---|
| Historical regression | On Forge 1.5.1 and 1.10.1, `forge test --match-path test/QuantumSafeAccount.t.sol --match-test testHandleOpsInitCodeAndMissingAccountFunds -vvv`, then `forge test`. |
| Phase 6 Foundry | On both versions, `forge test`, `forge test --match-contract Phase6MigrationTest`, `forge test --match-contract Phase6MigrationInvariantTest`, and `forge test --match-test testAudit -vvv`. |
| Build and lint | `forge fmt --check`, `forge build --force`, `forge lint` on Forge 1.10.1, and `git diff --check`. |
| Signer and SDK | `cargo build --locked --bin quantumsafe-mldsa`, `cargo test --locked`, `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `npm ci`, `npm run typecheck`, `npm run lint`, `npm test`, `npm run test:security`. |
| Evidence | `python -B contracts/script/phase6_vectors.py target/debug/quantumsafe-mldsa.exe`, `python -B contracts/script/phase6_anvil.py` and `python -B contracts/script/phase6_disassembly.py`. |

## Tests

The approved counterfactual test now reserves 4,000,000 verification gas to cover 13,968 B of account runtime and two nested 63/64 forwarding steps. Both versions passed the focused test and all 94 historical tests before the Phase 6 fixture export. The accounting and behavior assertions are preserved.

Forge 1.5.1 and 1.10.1 each passed 125 tests, including six lifecycle cases, 16 security tests, eight Phase 6 audit tests and the policy invariant. The lifecycle cases check the registry, public-key words, A/T hashes, Guardian records, events, balances and nonce through the real EntryPoint and SKALE verifier. The security matrix covers invalid migrations, wrong key metadata and PoP, rotation authorization and A/T readiness, Guardian conflicts, recovery placeholders, replay, and five same-bundle races. The malformed-management property ran 1,024 cases. The policy invariant completed 256 sequences of depth 32 with a test-only ML-DSA adapter and zero counterexamples. Rust passed 12 tests with one export-only test ignored. The SDK passed all four tests and its separate security test. [Final tests](archive/phase6/foundry-final-tests.log.txt)

## Evidence

The public fixture contains 72 signed cases across both storage modes, generated in one temporary loopback Rust signer session. Current authorization digests cover operations 0, 2, 3 and 4. Independent PoP comparisons cover operations 1–4, with the deliberately stale-epoch and wrong-domain proofs also reconciled against their original digest contexts. All three fixture hashes and comparison counts are archived. [Fixture provenance](archive/phase6/fixture-provenance.json)

The prefunded validation audit checks the Legacy `S+0/S+1`, Hybrid `S+0..S+4` and PQ `S+1..S+4` read sets. There are zero Guardian reads or storage writes in the measured validation paths. PQ never calls ECDSA. The audit checks the external call targets, A/T code-copy bounds and allowed opcode paths. Static runtime disassembly shows zero `TIMESTAMP`. Account and factory runtimes are 13,968 B and 15,594 B, with 10,608 B and 8,982 B of EIP-170 headroom. The ML-DSA validator creation and 14,244 B runtime templates match Phase 5 byte for byte. [Disassembly and bytecode hashes](archive/phase6/disassembly-check.json) · [Forge 1.5.1 audit](archive/phase6/foundry-audit-1.5.1.log.txt) · [Forge 1.10.1 audit](archive/phase6/foundry-audit-1.10.1.log.txt)

Anvil 1.5.1 ran both complete journeys on Prague with the pinned EntryPoint and a 60,000,000 block limit. All 64 broadcast receipts passed under the 16,777,216 cap, including 40 successful UserOps. The two main journeys account for 34 UserOps. Six more measure alternate branches from snapshots. Every account mode change came through a real migration UserOp. The 34 negative calls record exact revert bytes and equal before/after S and G storage, nonce, deposit and balances. For execution failures, the replay first checks authorization then simulates the account execution frame, since EntryPoint catches that frame's revert. [Anvil receipts and reverts](archive/phase6/anvil-live.json)

| ML-DSA rotation | Receipt gas used | Declared outer gas |
|---|---:|---:|
| Mode A Hybrid | 5,865,088 | 7,650,639 |
| Mode A PQ | 5,849,279 | 7,637,451 |
| Mode B Hybrid | 5,650,951 | 7,647,473 |
| Mode B PQ | 5,643,502 | 7,638,703 |

The measured receipts are 34,912 to 256,498 gas below the lower Phase 5 estimate of 5.9M. All declared limits fall within the estimated 7.5M–8.5M interval. All three axes are green. Anvil `callTracer` gives a maximum validation frame of 2,730,737 gas and a maximum recommended verification limit of 3,376,885. The largest single-verification outer limit is 4,911,213. The largest dual-verification outer limit is 7,650,639, leaving 737,969 below the 8,388,608 default selection target. The archive records versioned Forge standalone frames, estimates, authorization bytes, management material and PoP bytes, remaining ABI/calldata bytes, EIP-7623 floor and signed pre-verification gas. [Gas verdict](archive/phase6/gas-verdict.json)

## Known limitations

- Guardian recovery execution is a placeholder. Approval thresholds, time locks, cancellation and replacement are specified in the recovery design. The on-chain entry points fail closed.
- Spec §7.1 limits safe migration to an ECDSA key that is still uncompromised. The PoP cannot rescue a compromised Legacy authorization.
- Real Bundler admission and N2 tracing belong to Phase 7. Halmos and the formal security campaign belong to Phase 9.
- The forced build emits the two upstream SKALE Solidity 2018 notices. Forge 1.10.1 lint reports nine warnings. The account factory concatenates a fixed bytecode prefix with fixed-width arguments. OpenZeppelin's reentrancy guard protects the value transfer. The export loop reaches the codec's intentional unknown-operation revert. Two chain-ID warnings concern the historical replay test and signing helper. Of the four continuation-base warnings, three concern deliberate zero initialization of the unused ECDSA address or A/T codehash fields. The fourth concerns the `inspectPrecomputed` addresses, which the validator checks and the account can derive again, while persisting the returned code hashes. [Build output](archive/phase6/foundry-final-build.log.txt) · [Lint output](archive/phase6/foundry-final-lint.log.txt)
- The Forge 1.5.1 build also emits four forge-lint diagnostics. The historical shift sets a bit at the checked slot offset. Three test-only casts use a Guardian index bounded by modulo three and the short literals `main` and `rotation`, both of which fit in `bytes32`.

## Security considerations

**Spec §7.1.** Migration is secure only while the existing ECDSA private key is still uncompromised. A PoP establishes control of the candidate key, so a party already controlling ECDSA can supply its own legitimate PQ PoP. QuantumSafe makes no guarantee of safe migration or recovery after compromise, including harvest-now-decrypt-later scenarios. [Threat model §10.4](threat-model.md#104-威胁方与残余影响)

Hybrid authorization requires both current keys and preserves both signature checks even when one fails. PQ validation excludes ECDSA and both execution and validation reject obsolete policy snapshots. Validation failure preserves the nonce. EntryPoint may consume the nonce and charge gas for a validated operation that reverts in execution, including a losing same-bundle race. The real-cryptography suites cover these checks using public inputs. The invariant suite isolates the policy layer.

## Next-stage readiness

The largest observed outer limit uses about 45.60% of the EIP-7825 cap. Phase 7 can retain the 0.5 selection ratio for these measured operations and check admission against the real Bundler tracer. Run review and independent reproduction from the committed evidence and the separate local receipt.
