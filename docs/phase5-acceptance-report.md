# QuantumSafe Phase 5 acceptance report

## Implemented

- EntryPoint v0.7 ordinarily executes Legacy UserOps after ECDSA verification, Hybrid UserOps after independent ECDSA and ML-DSA-44 verification, and PQ UserOps after ML-DSA-44 verification alone. Both Hybrid legs receive the same raw 32-byte digest and execute even when ECDSA fails.
- Validation and execution share the mode, epoch and key ID checks. The non-Legacy branches require a nonzero active key ID, a nonzero stored public key hash, ML-DSA-44 and the ready flag before calling the registered-key verifier. Registration remains a Legacy operation.

## Files changed

| Paths | Purpose |
|---|---|
| `contracts/src/account/QuantumSafeAccount.sol` | Mode routing, readiness gate and shared validation/execution snapshot |
| `contracts/test/QuantumSafeAccount.t.sol`, `contracts/test/Phase5Validation.t.sol` | Two selector updates, security and time tests, directed fuzz, six validation traces and an A/B gas control |
| `contracts/test/fixtures/phase4-pop.json`, `contracts/test/fixtures/phase5-userops.json` | Rebound Phase 4 PoPs and public Phase 5 PoP, ECDSA and hedged ML-DSA vectors |
| `contracts/script/ExportPhase5Signatures.s.sol`, `contracts/script/phase5_vectors.py`, `contracts/script/phase5_disassembly.py`, `contracts/script/phase5_anvil.py` | Reproducible fixture export, static opcode checks and Anvil replay |
| `docs/architecture.md`, `docs/archive/phase5/`, this report | Bundler limits, evidence and acceptance |
| `delivery-receipt-phase5.json` | Independent local receipt written after the commit so it can record and verify that commit |

## Commands run

Phase 5 baseline tests and gas metering are pinned to Forge 1.5.1 and Anvil 1.5.1, with 94/94 tests passing. Solidity commands use local solc `0.8.30+commit.73712a01` with Prague, optimizer 200 and via IR, and Forge 1.10.1 is used for cross-version tests and lint.

| Check | Commands |
|---|---|
| Base and tools | `git rev-parse main phase4-accepted`, `git tag -l phase4-accepted`, `forge --version`, `solc --version`, `forge test`, `forge lint` |
| Compile and export | `forge build --force`, `python contracts/script/phase4_vectors.py target/debug/quantumsafe-mldsa.exe`, `python contracts/script/phase5_vectors.py target/debug/quantumsafe-mldsa.exe` |
| Foundry | `forge test --match-contract Phase5ValidationTest`, `forge test --match-contract Phase5ValidationTest --match-test testAudit -vvv`, `forge test` |
| Static and on-chain evidence | `python contracts/script/phase5_disassembly.py` invokes `cast disassemble`. `python contracts/script/phase5_anvil.py` mounts the pinned EntryPoint fixture and broadcasts capped test transactions on loopback Anvil. |
| Final quality | `forge fmt --check`, `forge build --force`, `forge lint`, and `git diff --check` on the staged delivery |

## Tests

| Check | Result |
|---|---|
| Baseline and regressions | 94/94 final tests passed. All 68 Phase 4 cases passed, including the 41 Phase 2 cases. The only Phase 2 assertion changes are the two Legacy envelope-mode selectors, now `PolicySnapshotMismatch()`. |
| Cross-stack fixtures and differential | 40 public Phase 5 vectors, including 30 positive and 10 negative vectors. All 14 Rust UserOp digests matched Solidity byte for byte. The existing differential suite passed 7/7 tests and 40 SKALE fast/slow outcomes across 20 cases. |
| Directed fuzz | Seven properties completed 1,024 runs each. The new malformed-envelope property covers lengths, policy mode, key ID, epoch, both `uint48` bounds and a reversed interval. The existing canonical Register fuzz properties also passed. |
| Signature and snapshot failures | Missing Hybrid legs, a canonical dummy signature, independent signature tampering, cross-op splicing, domain tampering, Legacy downgrade, stale epoch and wrong key ID failed on the intended channels. The four unready registry states failed before calling the adapter. Register and operations 2–4 fail closed under non-Legacy policy. The same-bundle test exercised the execution-time snapshot check after an epoch change. |
| Time and prefund | Hybrid and PQ accepted both window endpoints and rejected requests outside the window. Changing signed `validUntil = 0` to the maximum or changing `validAfter` produced AA24. Hybrid high-s returned AA24 and illegal v produced AA23. Both modes prefunded the EntryPoint when requested. |
| Audits | Six per-policy A/B traces and the Foundry matched-input control passed. Both runtime disassemblies passed. Format, forced build and lint commands finished with zero errors. |

Forge 1.10.1 reports five lint findings. Explicit initialization of `activeKeyId` eliminated `uninitialized-local` and preserved the account and factory bytecode. Four baseline findings are documented in the Phase 4 report. The `require-revert-in-loop` finding points to the exhaustive `ManagementCodec.domain` lookup used by the fixture export loop. Forge 1.5.1 flags `1 << offset` in the audit, where a checked registry offset selects the bit for the observed slot. Declaring the test-only export entry point `pure` resolved its compiler hint. Solc reports two upstream SKALE mutability notices. [Phase 4 report](phase4-acceptance-report.md) · [Final tests](archive/phase5/foundry-final-tests.log.txt) · [Lint output](archive/phase5/foundry-final-lint.log.txt) · [Forced build](archive/phase5/foundry-final-build.log.txt)

## Evidence

The loopback Anvil run mounted the locked EntryPoint v0.7 fixture on Prague with chain ID 31337 and a 60M block gas limit. All 21 broadcast receipts are archived. The maximum declared limit across deployments, preparation and UserOps was 5,670,652 under the imposed 16,777,216 cap. Independent A/T preparation preceded both real registrations. Each account then executed one ordinary transfer in each policy. Both accounts independently reproduced `AA24 signature error` for the missing Hybrid ML-DSA leg, `AA22 expired or not due` for the expired Hybrid operation, and `AA23 reverted` with inner `PolicySnapshotMismatch()` for the PQ downgrade. The six `eth_call` reverts preserved the nonce, registry, prefund deposit and wallet and recipient balances. [Raw receipts, logs and read-backs](archive/phase5/anvil-live.json)

### ERC-7562 validation scope

| Policy | Account registry reads | Static calls | Adapter code reads |
|---|---|---|---|
| Legacy | S+0 and S+1 | ECDSA precompile `0x01` once | 0 |
| Hybrid | S+0 through S+4 | ECDSA precompile `0x01` once and ML-DSA adapter once | 11 accesses to deployed derived A/T |
| PQ | S+1 through S+4 | ML-DSA adapter once | 11 accesses to deployed derived A/T |

The funded validation frames had zero banned opcodes and zero storage writes. The adapter had zero storage reads and writes. The shortened opcode traces reused all five A/T copy offsets and sizes. The successful Foundry access traces and Anvil call traces covered the full verification path. As required by ERC-7562 OP-012, each `GAS` immediately precedes its call. This is the instruction order used by the Phase 4 assertion and corrects the reversed wording in the brief. The funded audit used `missingAccountFunds = 0`, with positive prefund behavior covered separately. [Foundry trace assertions](archive/phase5/foundry-validation-audit.log.txt) · [Static disassembly checks](archive/phase5/disassembly-check.json) · [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#opcode-rules)

### N2 source closure

Factory-derived A/T are visited code dependencies. ERC-7562 OP-041 and OP-042 govern deployed-code presence and its sender exception. COD-010 requires their code hashes to be stable through revalidation. The STO rules govern storage association and stake. The adapter and A/T use no storage in validation, so they do not require storage association or staking. [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#validation-rules)

Rundler `ea3deb99` records the code length for each visited `EXTCODE*` address in `validationTracerV0_7.ts` lines 324–364 and classifies undeployed code in `simulation/v0_7/context.rs` lines 458–484 and `simulator.rs` lines 308–339. Its separate storage rules start at `simulator.rs` line 574. Lines 397–437 hash the visited set, `uo_pool.rs` lines 730–743 persist that hash, and `bundle_proposer.rs` lines 851–860 supply it on revalidation. Alto `2fef849b` records the same addresses in `BundlerCollectorTracerV07.ts` lines 286–340, checks code size in `TracerResultParserV07.ts` lines 757–780 and compares referenced code hashes in `SafeValidator.ts` lines 145–172. Alto's length threshold of two bytes is below both deployed A/T runtimes. [Exact source paths, rule mapping and pinned hashes](archive/phase5/n2-source-closure.json) · [Preflight](archive/phase5/preflight.json)

The static review found no A/T code-address restriction that requires a custom rule. If Phase 7 runtime tracing finds one, check legitimate `--mempool_config_path` rules before escalating to an architecture or ADR decision. The delivery configuration retains the tracer under ADR-009. [ADR-009](adr/ADR-009.md) · [ADR-013](adr/ADR-013.md)

### Gas

The Anvil 1.5.1 `callTracer` validation figures govern the gate. Forge 1.5.1 frame measurements are a separate metering point. Forge 1.10.1 counts simulated-call calldata byte costs in `vm.lastCallGas()`, producing A/B differences of about 24–36 gas, so the Foundry matched-input control allows up to 100 gas on both versions and Anvil `callTracer` remains authoritative for exact on-chain equality. The archive also records the Forge execution and `handleOps` frames. The recommended verification limit rounds up `1.2 × validation frame + 100,000` to cover the EntryPoint validation prologue and AA26 budget. The declared outer limit adds 100,000 to the RPC estimate.

| Storage and policy | Forge validate | Anvil validate | Anvil execute | Receipt gas used | RPC estimate | Declared outer limit | Recommended verification limit |
|---|---:|---:|---:|---:|---:|---:|---:|
| A Legacy | 17,903 | 21,903 | 21,029 | 108,355 | 349,498 | 449,498 | 126,284 |
| B Legacy | 17,935 | 21,935 | 21,029 | 108,387 | 349,530 | 449,530 | 126,322 |
| A Hybrid | 2,702,288 | 2,717,288 | 21,654 | 2,845,404 | 3,085,927 | 3,185,927 | 3,360,746 |
| B Hybrid | 2,701,241 | 2,716,241 | 21,654 | 2,844,369 | 3,084,892 | 3,184,892 | 3,359,490 |
| A PQ | 2,693,009 | 2,708,509 | 21,680 | 2,835,259 | 3,075,757 | 3,175,757 | 3,350,211 |
| B PQ | 2,693,689 | 2,709,189 | 21,680 | 2,836,059 | 3,076,557 | 3,176,557 | 3,351,027 |

Anvil's identical-signature controls used exactly 21,799 gas in both Legacy frames, 2,716,355 in both Hybrid frames and 2,710,083 in both PQ frames. Those controls ran full-length canonical rejected signatures to hold signature work constant. The independently signed successful rows give the actual variation. The Legacy pair uses different canonical v values and executes a different number of comparisons. The Hybrid and PQ pairs use different ML-DSA bytes, which affect the locked verifier's hint work. [Anvil traces](archive/phase5/anvil-live.json) · [ECDSA validator](../contracts/src/validators/ECDSAValidator.sol) · [SKALE verifier](https://github.com/skalenetwork/mldsa-solidity/blob/088fee22dcacfc788fbf79bcc1b62daf4f26a5cf/src/MLDSA.sol#L497-L534)

| Storage and policy | Envelope bytes | Whole calldata bytes | Zero / nonzero bytes | Calldata gas | EIP-7623 floor incl. base | Calldata gas over Legacy |
|---|---:|---:|---:|---:|---:|---:|
| A Legacy | 448 | 1,348 | 1,188 / 160 | 7,312 | 39,280 | 0 |
| B Legacy | 448 | 1,348 | 1,188 / 160 | 7,312 | 39,280 | 0 |
| A Hybrid | 2,880 | 3,780 | 1,157 / 2,623 | 46,596 | 137,490 | 39,284 |
| B Hybrid | 2,880 | 3,780 | 1,156 / 2,624 | 46,608 | 137,520 | 39,296 |
| A PQ | 2,784 | 3,684 | 1,139 / 2,545 | 45,276 | 134,190 | 37,964 |
| B PQ | 2,784 | 3,684 | 1,129 / 2,555 | 45,396 | 134,490 | 38,084 |

The fixed raw signature sizes are 65 B ECDSA and 2,420 B ML-DSA. Both storage modes use zero public-key bytes per ordinary operation. The signed `preVerificationGas` was 100,000 across the six records, with the table isolating the per-operation calldata contribution. The EIP-7623 floor is an outer transaction constraint. The live Bundler estimate is a Phase 7 measurement. [Machine-readable gas evidence](archive/phase5/gas-verdict.json) · [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)

**Green on both axes.** The worst validation frame was 2,717,288 and its recommended verification limit was 3,360,746, leaving 1,639,254 below the 5M Rundler default after the formula buffer. ADR-009 configures 8M for slower experiments. The worst outer EXECUTE limit was 3,185,927, below the 5.5M green threshold, 8.39M builder selection target, 15.10M builder cap and exact 16,777,216 transaction cap. The 500k canonical validation figure remains a public-pool control. Hybrid and PQ are expected to exceed it. [Gas verdict](archive/phase5/gas-verdict.json) · [ADR-009](adr/ADR-009.md) · [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825)

Phase 6 rotation is estimated at 5.9–6.2M gas used and a 7.5–8.5M declared outer limit. The estimate assumes predeployed A/T, about 2.70M for current-key validation, about 3.0M for execution including new-key PoP, 7,108 B of calldata, the AA95 63/64 forwarding constraint and an outer RPC estimation buffer. The upper end is about 111k above the default selection target and remains below the hard builder cap. Keep the builder ratio for Phase 5 and measure Phase 6 rotation before tuning selection. [Gas evidence and assumptions](archive/phase5/gas-verdict.json)

## Known limitations

- The binding staged plan limits Phase 5 to ordinary Hybrid and PQ validation. Test nodes registered keys through a real operation 1, then changed the fixture mode bits at S+1 and cleared S+0 for PQ. End-to-end Legacy-to-Hybrid migration and the subsequent ordinary transaction belong to Phase 6, along with Rotate and GuardianConfig.
- This implementation follows ADR-013's A/B update over the inline-public-key design in spec §6.2 and §9.4. A stores a diagnostic public-key copy and B omits the copy. Both modes use the same derived A/T verification path.
- Tracer-enabled Rundler and Alto admission remains a Phase 7 runtime measurement. Phase 10 covers the public-network control, where rejection due to the verification budget or mempool rules is an expected result.

## Security considerations

Hybrid requires both keys for every ordinary transaction. Losing either key stops ordinary transactions until the Phase 6 Guardian recovery path is available. The registered ML-DSA key hash and current epoch bind the PQ authorization, and an old envelope cannot bypass a mode change. Mode A and B registration depend on a trusted Legacy signer. Migration must occur before compromise of that signer, as set out in the threat model. [Threat model](threat-model.md)

Malformed envelopes and invalid snapshots fail with AA23, failed cryptographic verification with AA24, and out-of-window signatures with AA22. EntryPoint rolls back the whole bundle for validation failures. It can consume the nonce and emit an unsuccessful operation event when a previously validated operation fails the execution-time snapshot check. Fixtures contain public keys or test signer addresses, digests, signatures and expected outcomes. [Fixture provenance and SHA-256](archive/phase5/fixture-provenance.json)

## Next-stage readiness

The Phase 5 acceptance gates pass on the locked development toolchain. S1 assigns operation 1 registration, A/T readiness, PoP and epoch bump to Phase 4. Phase 5 adds Hybrid AND and PQ-only verification. Phase 6 implements operations 2, 3 and 4 for Migrate, Rotate and GuardianConfig, plus Guardian recovery. Phase 7 retains the real Bundler tracer verification. The fixture re-export and successful validation receipts are available for the Phase 6 handoff.
