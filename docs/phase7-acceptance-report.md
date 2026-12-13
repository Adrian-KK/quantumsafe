# QuantumSafe Phase 7 acceptance report

## Implemented

The SDK and CLI ran both storage modes from Legacy through Hybrid to Post-Quantum on a local ERC-4337 stack. Each journey deployed an account, sent funds, registered a candidate, prepared public A/T data, configured three Guardians, migrated and rotated the PQ key. The CLI exposes account creation, import, status and rejection diagnostics. The signer keeps ML-DSA secret material local.

**The 0.5 selection target was exceeded.** Rundler included every T5 positive operation, but eight dual-ML-DSA Guardian or rotation proposals crossed the target. Tuning is deferred to Phase 8. T6 closes N5 and N6 in the [migration](migration.md#rotation-and-replay) and [recovery](recovery-design.md#future-relay-authorization-invariant) guides and documents [local reproduction](../README.md#reproduce-the-phase-7-local-bundler-and-cli-demo). Contract and Rust sources remain unchanged.

## Files changed

Each row starts at its own exclusive baseline. Paths are grouped by purpose within that range. The Phase 6 tag and main resolve to `0bb13b3`. No tracked files were deleted.

| Range | Additions and updates |
|---|---|
| T0 `0bb13b3..db3c007` | Added `docs/archive/phase7/preflight.json`. |
| T1 `db3c007..4dcf36f` | Added `bundler/README.md`, Alto safe template and Rundler chain spec, profiles, launcher and health check. |
| T2 Run 6 `4dcf36f..a6f3ae5` | Added `scripts/phase7_n2_tracer.py`, `bundler/rundler/secp256k1_pure.py`, N2 trace and compressed logs. Updated profiles, launcher and guide. Added the T2 receipt, run log, done marker and L1 review files. |
| T2 Run 7 `a6f3ae5..eecc230` | Revised launcher, guide and tracer harness. Refreshed N2 archives, T2 receipt and log. Added Run 7 review files. |
| T3 `eecc230..e2113b8` | Added SDK bundler, migration, UserOp and wallet modules and tests under `packages/sdk/`. Updated types, dependency guide, package manifest and lockfile. |
| T3 fixes `e2113b8..985f0b0`, then `985f0b0..5bbeb3d` | First updated UserOp and wallet validation and added the Phase 6 fixture checksum. Then revised Bundler errors, transport-facing API, migration, ABI and tests. |
| T4 `5bbeb3d..329a193` | Added `apps/cli/` actions, chain access, command parser, local storage, live audit, configuration and guide. Updated `.gitignore` and npm scripts. Added the historical T4 receipt. |
| T4 fixes `329a193..48f9297`, `48f9297..4c894ba`, `4c894ba..dd8063f`, `dd8063f..c7e6de3` | Added local tests and tightened key persistence and permissions, missing-key reporting, hint scope and demo propagation respectively. Each range includes its historical receipt update. |
| T4 follow-up `c7e6de3..cb6137a` | Extended missing-key coverage in `apps/cli/local.test.ts`. |
| T5 `cb6137a..3cc7689` | Added `scripts/phase7_e2e.ts`, `scripts/phase7_e2e_stack.ts` and the integration and gas JSON archives. |
| T6 relative to `3cc7689` | Updated both READMEs, `docs/migration.md` and `docs/recovery-design.md`. Added this report and `docs/archive/phase7/t6-regression.log.txt`. |

## Commands run

The earlier integration runs produced the archives. T6 read and cross-checked them without regenerating the chain data.

| Stage | Commands |
|---|---|
| T1 in WSL | `python3 -B bundler/rundler/start_local.py --profile env.default.example --check-only` and `python3 -B bundler/rundler/health_check.py` against the running stack. |
| T2 from the then-current checkout root | `python -B scripts/phase7_n2_tracer.py --repo . --profile all --reset-archive` (root path abbreviated). This replaces evidence. |
| T5 in Windows | `node scripts/phase7_e2e.ts` and, on a fresh stack, `npm run test:security:cli`. |
| T6 in `contracts/` | `forge fmt --check`, `forge build --force`, `forge test` using each Foundry binary with separate output and cache directories. |
| T6 at the root | `cargo test --locked`, `cargo clippy --locked --all-targets -- -D warnings`, `npm run typecheck`, `npm run lint`, `npm test`, `npm run test:security`, `git diff --check`. |

## Tests

[T6 regression log](archive/phase7/t6-regression.log.txt) covers the fresh checks. Separate invocations can exercise overlapping tests.

| Suite | Outcome |
|---|---|
| Foundry | Forge 1.5.1 and 1.10.1 each passed formatting, forced build and 125/125 tests across 16 suites, with zero failures or skips. Builds emitted compiler and lint warnings. Forge 1.10.1 also flagged deprecated `lastCallGas()` usage. |
| Rust | 11 library tests plus one service integration test passed, zero failed. One fixture exporter was intentionally ignored. Clippy passed with warnings denied. |
| TypeScript | Typecheck passed. Oxlint reported zero errors and zero warnings. SDK passed 83/83 and the security subset passed 5/5. |
| Documentation | Whitespace check passed. The manual signer wrapper started and stopped successfully with CLI help substituted for a live send. |

The first Rust run reused a test binary compiled for the former checkout path. Both file-backed vector tests failed to locate their fixtures. A fresh `CARGO_TARGET_DIR` rebuilt the same locked sources and passed the full suite, including ACVP and Phase 4 golden vectors.

Earlier checks include the SDK's byte-exact comparison of 72 Phase 6 vectors (T3 receipt, `fixtureConsistency`) and 11/11 CLI security tests (T5 receipt). In both T5 modes, bad signature and missing Hybrid proof returned RPC `-32507` with AA24 on EntryPoint replay. A structurally empty Hybrid field, old epoch, PQ downgrade and the signed 500k limit gave AA23. All 12 before/after snapshot pairs matched.

## Evidence

**Stack and lanes.** [Preflight](archive/phase7/preflight.json) confirmed JavaScript `debug_traceCall` with state overrides. Lane A (N2 validation) and Lane B (CLI integration) shared the Anvil 1.5.1 Prague configuration, chain 31337, block limit 60,000,000 and EntryPoint v0.7. Storage modes A/B are independent of these lanes. Preflight predates the WSL build. The later [runtime archive](archive/phase7/n2-runtime-trace.json) verifies the executable and disabled unsafe mode and unsafe fallback across all profiles.

| Bundler | Locked commit | SHA-256 and execution |
|---|---|---|
| Rundler 0.11.0 | `ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd` | WSL binary `c9cfd5f3aa7b8adaa0ff3392c6702d5e1c4f492c6c3efb6bb33c52f9d28af255` ran T2 and T5. |
| Alto 0.0.21 | `2fef849bce646e8139846d5ff0cc0c5b4612db7f` | Source archive `ece00b3f3047560a0da5dfd97809cf3bc9512c60c243940a3d11d85bab7eab44`. Cross-check **not-run**. No locked executable was built. |

**N2 real tracer, Run 7.** The [Rundler logs](archive/phase7/n2-rundler-logs.txt.gz) and trace JSON pair 69 single-op proposals by exact selected UserOp hash. The 5,000,000 and 8,000,000 verification profiles each included 17 steps per storage mode. All 68 steps passed all 11 assertions. Overall the harness recorded 115 passes, one warning and zero failures. With EntryPointSimulations unavailable, the harness replayed the locked `validationTracerV0_7.js` via Anvil on `handleOps` up to `BeforeExecution`. The JSON's `rawTracerReturns` are those replays. Live admission, selection and receipts came from Rundler. COD-010 compares pre-submit and inclusion-block code hashes as an external proxy. Internal revalidation hashes were not captured.

Validation read S offsets 0–1 for Legacy, 0–4 for Hybrid and 1–4 for PQ. The replays showed no Guardian reads, validation writes, banned opcodes or out-of-gas flags. PQ skipped ecrecover. The ready-key path observed the validator and nonempty A/T code. In the OP-041 controls, the account stopped at AA23 `PQKeyNotReady` before probing empty code. An isolated empty-code `EXTCODESIZE` probe triggered Rundler `-32502`. Bad signature, expiry, stale epoch and downgrade were also rejected with unchanged state.

**Canonical 500k control.** The remaining inclusion was Legacy at 500,000. Under `env.canonical-500k.example`, Hybrid and PQ each declared 3,500,000 and failed RPC precheck with `-32000`, leaving state unchanged. T5 instead signed a 500,000 budget against the ADR-009 pool. Its AA23 measures insufficient operation budget, a separate control.

**CLI and gas.** The [T5 lifecycle archive](archive/phase7/e2e-integration.json) shows 20 successful UserOps per mode, 56 block-pinned status comparisons with zero differences, and final `POST_QUANTUM` key version 2 in both modes. The [gas archive](archive/phase7/bundler-gas-comparison.json) matches 20 operations to the [Phase 6 verdict](archive/phase6/gas-verdict.json). Another 20 A/T preparations have no baseline. Estimates omitted the three gas fields to force simulation, changing its hash. Submission used the original signed payload. Keys, signed limits and outer gas methods differ, so deltas cannot isolate Bundler overhead.

All eight over-target operations are shown below. Receipt columns measure transaction gas used. Outer columns are declared transaction limits. The proposal precedes the builder buffer.

| Mode | Stage | Phase 6 receipt | T5 receipt | Phase 6 outer | T5 proposal | T5 outer |
|---|---|---:|---:|---:|---:|---:|
| A | guardian-0 | 5,726,259 | 5,739,041 | 7,647,248 | 8,708,091 | 9,165,545 |
| A | guardian-1 | 5,724,578 | 5,723,740 | 7,647,288 | 8,708,247 | 9,165,709 |
| A | guardian-2 | 5,688,833 | 5,724,365 | 7,645,648 | 8,708,247 | 9,165,709 |
| A | rotate | 5,849,279 | 5,855,273 | 7,637,451 | 8,707,719 | 9,165,154 |
| B | guardian-0 | 5,722,069 | 5,743,208 | 7,644,887 | 8,708,355 | 9,165,822 |
| B | guardian-1 | 5,722,708 | 5,725,069 | 7,646,833 | 8,708,259 | 9,165,721 |
| B | guardian-2 | 5,689,012 | 5,725,461 | 7,646,472 | 8,708,439 | 9,165,910 |
| B | rotate | 5,643,502 | 5,642,546 | 7,638,703 | 8,707,467 | 9,164,890 |

**Ratio 0.5 failed the selection target for eight proposals.** Phase 6's maximum outer limit was 7,650,639. The N2 fixture peak proposal was 8,209,027, leaving 179,581 gas. In T5, Mode B `guardian-2` peaked at **8,708,439 vs 8,388,608 (+3.8%)**. The archived raw margin is **-319,831**. Applying the T6 brief's 21,000 intrinsic correction gives **8,388,608 - 8,708,439 - 21,000 = -340,831 gas**. This derived margin is separate from the archive's `summary.proposalMargin`. The peak operation's signed verification and pre-verification budgets rose from 3,500,000 and 160,000 to 4,000,000 and 275,000. Its call limit stayed at 4,500,000.

All 40 packed at 0.5. Rundler retains a qualifying operation that crosses the target and then skips subsequent candidates (gas archive, `methods`). Eight buffered outer limits also exceeded the target. The largest was 9,165,910 (margin -777,302), below the 15,099,494 builder hard cap and 16,777,216 transaction cap. Peak receipt gas used was 5,855,273 and peak UserOp `actualGasUsed` was 6,134,491. No tuning was applied.

**Packet capture.** T4's `packetCapture` and T5's `verification["npm run test:security:cli"].liveCapture` recorded zero private-key matches. T5's 26 commands produced 1,868 Anvil and 473 Rundler request/response pairs, 52 output streams and three public profiles. The audit used four ECDSA canaries and six expanded ML-DSA canaries with 16-byte fragment checks. No key leakage was detected within those surfaces. See the [audit implementation](../apps/cli/security.live.test.ts) and [receipt extract](archive/phase7/t6-regression.log.txt).

## Known limitations

- F0 wallet design is shelved. Delivery is CLI only. Sepolia and public Bundler trials are deferred to Phase 10.
- Local sequential single-operation bundles do not establish behavior under contention. Local timings are not network TPS.
- Alto was **not-run**. The host lacked the locked binary, build tooling and complete source dependencies. No cross-client result is claimed.
- The runtime evidence depends on a separately provisioned WSL Ubuntu stack and pinned artifacts. The replay cutoff and COD-010 proxy limit visibility into Rundler internals. T6 verified archived integration and capture evidence without repeating the live runs.
- The corrected margin is negative. Successful inclusion does not establish sufficient selection headroom. Recovery execution still reverts.

## Security considerations

Keep the RPC, Bundler and signer on loopback with disposable credentials. Generated ECDSA keys persist locally under restricted permissions. External ECDSA inputs must be supplied again when needed. Keep signer tokens private. The capture checks cannot exclude compromise of the host or leakage outside the monitored surfaces. Migration assumes an uncompromised ECDSA key.

N5 permits fresh, authorized same-index, same-hash Guardian configuration to invalidate prior recovery snapshots. Same-key rotation fails. N6 requires the account-bound 17-word recovery digest and a fresh proof check on each relayed call. Synchronize interface NatSpec and negative tests before Phase 9 or Option A.

## Next-stage readiness

**Ready for Phase 8 Benchmark with the ratio question open.** Carry forward the pinned stack and profiles, Phase 6 baseline, N2 traces and logs, T5 operation hashes, signed limits, estimates, proposals, buffered limits and receipts. Reproduce the eight crossings first. Compare signed-budget changes and candidate ratios against unchanged 0.5 controls, including multi-operation selection. Track the intrinsic correction, hard caps, inclusion, rejection and unused gas separately. Decide from those measurements whether to tune the ratio or the signed budgets. No public deployment or production readiness is implied.
