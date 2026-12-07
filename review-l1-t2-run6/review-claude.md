I printed the review below and wrote nothing to the repo. One disclosure: to grep the 13 MB log quickly I decompressed it to a temporary file, `/tmp/rl.txt`, outside the repo. I deleted it afterwards.

---

# L1 Re-review — Phase 7 T2, Run 6 (fix round 4)

**VERDICT: PASS-WITH-N.** There are no M findings. The S finding and the nits do not block Gate 2.

**Basis.**
- `phase7-t2-run.log` has 112 PASS, 1 WARN (`locate_entrypoint_simulations`, the documented fallback) and 0 FAIL.
- `n2-runtime-trace.json` records `checkSummary.totalChecks=113, failures=0`, `status: "completed"`, and the receipt records `run.exitCode: 0`.
- The SHA-256 hashes I computed match the receipt for the script (`c57bc90b…`), the trace JSON (`584b66bc…`), the run log (`53a833b8…`) and the log archive (`cccd5836…`).

**Scope limits.**
- The plan file is only on the VM, so I could not check the receipt's claim that plan §6 R3 was updated.
- The Rundler source is not on this PC. The M1 point about where Rundler applies the target is therefore checked from the logs, not the source (see Q5).

## Findings

### M (must fix before Gate 2)
None.

### S (should fix)

**S-A. The receipt wait is hard-coded to the same 90s as the tracer.**
- **Evidence:** `scripts/phase7_n2_tracer.py:1983-1984` calls `wait_userop_receipt(uo_hash, timeout=90.0)`. That wait covers Rundler's builder re-check (a second tracer simulation), then sending the bundle and mining it.
- **Problem:** if the builder's re-check approaches the 90s tracer limit, the script gives up first. So the README's claim that "`TRACER_TIMEOUT=90s` remains the binding per-trace limit" is not quite true for this part of the run.
- **Observed margin:** for the heaviest op (default/ModeA.hybridMLDSARotate) the wait part was about 46s (submit started 04:42:41, receipt seen 04:44:12, submit itself took 45.95s). That leaves about 44s of slack, so this is not a Gate 2 blocker.
- **Fix:** derive the wait from the profile, e.g. `parse(TRACER_TIMEOUT) + 60s`, or just use `HTTP_TIMEOUT_SECONDS` (150s).

### N (nits)

**N-A. Only 10 of 17 steps per mode have their raw trace archived.**
- **Evidence:** `:2074-2086` keeps a fixed list of 10 steps. These 7 steps per mode have their 11 assertions in the JSON but no raw tracer output to re-check them against: legacyGuardian, hybridECDSARotate, hybridNewOwner, hybridGuardian1, hybridGuardian2, hybridNewKey, pqNewKey.
- The assertions were computed from the live trace (`evaluate_tracer_output`), so nothing is unbacked at run time. They just can't be re-verified from the archive.
- **Fix:** archive all 34 per profile, or state in the JSON that only a representative subset is archived.

**N-B. The OP-062 label claims more than the check does.**
- **Evidence:** `:1056-1090` checks two things: no value-carrying calls except to the EntryPoint (this is OP-061), and no ecrecover in PQ mode, which is a project rule, not ERC-7562.
- OP-062 (calls only to allowed precompiles) is never checked.
- **Fix:** relabel as `OP-061 + project PQ-no-ecrecover`, or add a precompile allow-list check over `calls[].to`.

**N-C. OP-020 is undersold, and the "11/11" headline counts it anyway.**
- **Evidence:** `:857-887`. The locked tracer only writes `oog` when it is true, so a missing `oog` field is positive evidence that no out-of-gas happened.
- Labelling it `not-applicable` while still counting `pass: true` in "11/11" muddles the meaning.
- **Fix:** call it `pass (absent ⇒ no OOG per tracer semantics)`, or report "10 substantive + 1 n/a".

**N-D. The 500k-profile legacy record is thinner than the others, and the receipt mislabels a hash.**
- **Evidence:** in `profiles["env.canonical-500k.example"].canonical500kControl.legacyExecute`, `txStatus`, `userOpSuccess` and `assertions` are missing. Only `passed: true` is stored, while the run log shows `txStatus=0x1 uoSuccess=True`.
- `delivery-receipt-phase7-t2.json` → `measurements.canonical500kControl.legacyExecute` calls `0xd602d19a…` a txHash. That is the userOpHash; the actual txHash is `0xa3a7c175…`.
- **Fix:** store the same fields as the journey steps and correct the receipt wording.

**N-E. Proposal-line pairing is sound but could be exact.**
- **Evidence:** `:1473-1537` pairs ops and proposal lines by order, then checks each line falls inside the op's time window. It does not require the line count to equal the op count, and does not check the op hash.
- It fails closed: an extra line shifts the order and then fails the time-window check.
- **Fix:** pair by op hash using the next `Selected bundle … Ops: [(sender, hash)]` log line.

**N-F. The README timing figures are from Run 5.**
- **Evidence:** `bundler/README.md:31` and the `RPC_TIMEOUT_SECONDS` row still say "~1.7× Rundler's observed 52.8s max" and "replay up to 60.7s".
- Run 6 figures: script trace max 55.27s, Rundler submit max 52.17s, i.e. about 1.63× headroom.

**N-G. The S3 override refusal only sees the Windows environment.**
- **Evidence:** `:1213-1221` checks `RUNDLER_BIN`/`ANVIL_BIN` on the Windows side, at `:1270` and `:3661`.
- A `RUNDLER_BIN` set inside WSL itself would reach `start_local.py:103-106` unnoticed. The risk is low, because `wsl -- python3` does not load the login shell profile.
- **Fix:** have `start_local.py` print the resolved binary path and its sha256 into the Rundler log, and have the script assert both.

**N-H. A missing tracer timeout silently defaults.**
- **Evidence:** `load_profile_tracer_timeout` (`:1224-1237`) quietly falls back to "90s" if the setting is absent.
- This is harmless today, because `start_local.py:48` rejects any profile that differs from the locked settings, but it should fail loudly instead.

**N-I. The commit (S5) has not been made yet.**
- **Evidence:** `scripts/`, `bundler/rundler/secp256k1_pure.py`, both evidence files, the receipt and the run log are still untracked (`??`). The receipt says `commit: "pending … after L1 re-review passes"`.
- That ordering is fine. The condition: the commit must include these files, or `start_local.py` will fail to import `secp256k1_pure`.

**N-J. The 500k-profile rejection shows the configured cap, not ML-DSA's gas need.**
- The precheck (-32000) rejects Hybrid/PQ ops signed with a verification limit of 3.5M before any simulation runs. That shows the 500k cap is enforced; it does not on its own show that ML-DSA verification needs more than 500k.
- That need is shown elsewhere: the Hybrid/PQ steps in the default and adr009 profiles. This is correct for LIM-060 and not a tracer gap, but the receipt should say where the evidence lives.

## Q1 — Is the tracer evidence genuine?
- **(a) Real tracer structure.** Each `rawTracerReturns.*.rawTracerOutput` has `callsFromEntryPoint[]` with `topLevelMethodSig 0x19822f7c`, `access{reads,writes}`, `opcodes` counts, `extCodeAccessInfo` and `contractInfo{length,opcode,header}`, plus `calls`, `keccak`, `logs` and `expectedStorage`. That is the locked `validationTracerV0_7.js` output shape. The JS file and the Rundler binary are both checked by hash before the run (`:3664-3679`), and both are logged as PASS.
- **(b) Labels.** The harness-replay label (S2) is present on every raw return, on `compiledTracerJs.harnessReplayNote`, on the OP-041 controls and on the 500k record. I found no remaining claim that the replays are Rundler's own simulation output. Rundler's own verdicts appear separately, as its RPC errors and inclusions.
- **(c) Assertions come from the trace.** Spot-checked on the trace for default/A.hybridMLDSARotate:
  - Banned opcodes: `[]`.
  - Storage reads: only offsets S+0..S+4 of the sender's own storage.
  - Guardian slots read: `guardianSlotReads []`.
  - Code lengths read from `contractInfo`: derived A 12,289 B and T 3,137 B (both with header `0x00…`), MLDSAValidator 14,244 B.
  - All 16 PQ steps (2 profiles × 2 modes × 4 cases) have `ecrecoverCallCount: 0`.
- **(d) Nothing else posing as the tracer.**
  - `unsafe_mode: false` and `enable_unsafe_fallback: false` in all 3 startup dumps; no unsafe-true form anywhere.
  - No Alto safe-mode run, no Foundry trace, and no `callTracer`. The only tracer passed to `debug_traceCall` is the hash-checked JS (`:1651-1690`).

## Q2 — ERC-7562 rule mapping
- **OP-041:** correct. The check fails on any `contractInfo` entry with length 0, and control B shows that path actually firing.
- **STO-010 / STO-021 / STO-031..033:** correct and stricter than the rules require (no writes and no non-sender storage reads at all).
- **OP-012:** correct only if the tracer counts GAS solely when it is not followed by a CALL. That is the documented tracer behaviour; I could not confirm it in the JS source here.
- **OP-062:** overclaimed (N-B). **OP-020:** undersold (N-C).
- **COD-010:** the new name `codehash_identical_pre_submit_vs_inclusion_block` plus the "harness proxy" note now describe what is actually compared: `eth_getCode` hashes at latest before submit versus the inclusion block, over 4 addresses (sender, validator, A, T). It is honestly labelled as not Rundler's internal first-simulation-versus-recheck comparison.

## Q3 — Anti-fake-green controls
- **(a) Control B genuinely isolates OP-041 in Rundler's tracer.**
  - The probe's harness trace shows validation would otherwise succeed: `RETURN` with data `0x00…00`, and opcodes include a single `EXTCODESIZE` and no `REVERT`.
  - `contractInfo` shows the empty target with `length 0, opcode EXTCODESIZE`.
  - Rundler's error is -32502, "account tried to access code at … not a contract". That is the tracer-driven undeployed-contract violation, not a revert, precheck or signature failure.
  - Control A is a separate case: an on-chain revert (AA23 with selector 0xbc31e535) and `emptyCodeProbed []`.
- **(b) Security negatives:** the error codes and messages are exactly as expected (-32507, -32500 ×3, with selectors `0x8bc3962b`). For all 6 rejections I checked programmatically that `stateBefore` and `stateAfter` both exist and are equal (nonce, deposit, balance, the S+0..4 and G+0..5 slots).
- **(c) 500k profile:** the outcome is correct (see N-J).
- **(d) Alto:** `not-run`, with the specific missing prerequisites listed. That is honest. Nothing else is claimed that was not run.

## Q4 — M2 parser fix: verified
- **Raw Run-6 logs:**
  - `unsafe_mode: false` appears ×3 (one per profile section, lines 99, 86402 and 87172).
  - `enable_unsafe_fallback: false` appears ×3 (lines 107, 86410 and 87180).
  - Total case-insensitive lines containing "unsafe": 6.
  - These forms appear 0 times: `unsafe: true`, `unsafe=true`, `unsafe_mode: true`, `enable_unsafe_fallback: true`, `--unsafe`.
  - The dump is Rundler's `CommonArgs` struct printed one field per line, so the line-anchored patterns fit it.
- **Code (`:1393-1435`):**
  - Colour codes are stripped first.
  - The patterns are anchored to the start of a line (`^\s*`, multiline).
  - Each field must match exactly once and be `false`, and `--unsafe` must be absent.
  - A missing field gives 0 matches and therefore FAIL. This is genuinely implemented, not just claimed.
- **Regression tests (`:3113-3219`) are real:**
  - (a) real excerpt passes, also when wrapped in colour codes;
  - (b) each value flipped to true fails;
  - (c) empty log, either field missing, or a duplicate field fails;
  - (d) `--unsafe` fails;
  - plus positive and negative chain-spec structure tests and a sweep of every profile section in the archive.
- **Residual:** if Rundler ever printed the struct on one line after the timestamp, the anchored patterns would miss. That fails closed (FAIL), not falsely green. No unsafe form would be missed.
- **Verdict: fixed.**

## Q5 — M1 proposal-gas recompute: verified
- **Per-op records:** all 68 journey steps plus the 500k legacy op have `rundlerProposalGasLimit`, `outerTxGasLimit`, `proposalMatched: true` and `rundlerProposalOps: 1`. Every proposal line falls inside its op's time window.
- **Raw logs:**
  - 69 `Bundle proposal after gas limit` lines (34 + 34 + 1), all `1 ops`.
  - Max 8,209,027, which appears twice: default and adr009, ModeA.hybridMLDSARotate.
  - 8,388,608 − 8,209,027 = 179,581 gas, i.e. 2.14% margin.
- **Log sequence at the max:** `after gas limit … 8209027` (bundle_proposer.rs:315), then `succeeded … 8641528` (:365), then a transaction sent with gas limit 8,641,528. This is consistent with the target being applied to the pre-buffer proposal figure, with the sent gas limit (+~5% buffer) above target but under the 0.9 cap (15,099,494).
- **Strongest evidence:** Rundler actually selected and mined that bundle at ratio 0.5. The corrected answer stands: **0.5 does include a double-ML-DSA-verification UserOp, as a single-op bundle, with ~2.1% margin.**
- **Caveat for the Gate 2 write-up:** the margin depends on the fixture's signed `callGasLimit=4,500,000` (the receipt already says so). Ops signed with about 180k more gas limit would fall outside the 0.5 target.
- **No sign of tuning:** the ratio is 0.5 in all profiles, and `start_local.py:48` rejects any profile that differs from the locked settings.
- **Matching:** sound (see N-E).

## Q6 — S1 timeout scheme A: verified
- `TRACER_TIMEOUT=90s` is set in all 3 env files, in `start_local.py:43`, in `EXPECTED_TRACER_TIMEOUT` (`:179`), and appears in all 3 Rundler startup dumps (`tracer_timeout: "90s"`).
- The provider and RPC timeouts are 120s (dump shows `provider_client_timeout_seconds: 120`, `timeout_seconds: "120"`). The script's HTTP timeout is 150s (`:182`).
- No hard-coded `"60s"` remains at the trace call sites. The only remaining `60s` is inside the embedded Run-5 test fixture (`:2766`). The trace call sites `:1928`, `:2220`, `:2271`, `:2498` and `:2510` receive the profile's value, loaded at `:3476` and passed through at `:3522-3562`.
- **Run 6 headroom:** script trace max 55.27s (34.7s / 39% under the limit); Rundler submit max 52.17s; builder re-check about 42–46s.
- The order is 90 < 120 ≤ 120 < 150, so nothing collides, apart from S-A.
- I would have chosen the same 90s. 120s would have let the tracer timeout equal the provider/RPC limits, which is a worse ordering.

## Q7 — S2–S5, N1–N6, T1 N-1/N-2/N-3
| Fix | Status |
| --- | --- |
| S2 harness-replay label | Present everywhere relevant |
| S3 override refusal | Present (`:1213`, `:1270`, `:3661`); `start_local.py:103` still supports overrides; residual gap N-G |
| S4 COD-010 rename + proxy label | Present (`:1093-1110`) |
| S5 untracked files included | Files exist; commit still pending (N-I) |
| N1 banned-opcode list | SETCODEFROM/SLOTNUM removed (`:210-215`) |
| N2 not-applicable labels | Present (OP-020, PQ-skipped-S0) |
| N3 `rundlerEstimate` note | Present on every step |
| N5 deduped binary resolution | Single `resolve_binaries()` |
| N6 zero-side-effects note | Present on all rejections |
| T1 N-1 citations | README line references updated |
| T1 N-2 env overrides | `RUST_LOG`/`*_BIN` passthrough present |
| T1 N-3 key-to-address pairing | `verify_key_address_pair` at `start_local.py:116-119` |

No secrets: the default Anvil test key occurs 0 times in the trace JSON, the logs and the run log, and the signer key appears only as `SecretBox([REDACTED])`.

## Q8 — Gate 2 readiness
**Run 6 exited 0 with all 113 checks passing (112 PASS + 1 documented WARN, 0 FAIL).**
- All 68 journey steps were included with 11/11 assertions each.
- Both OP-041 controls, the 4 security negatives and the 500k control passed.
- Safe mode is verified from the raw logs in all 3 profiles.
- The proposal-gas figure is recomputed and below target.

**T2 supports Gate 2 passing.** Before or at the commit:
1. Commit the untracked files with the 5 modified ones (N-I).
2. Carry the ~2.1% / signed-`callGasLimit` caveat into the Gate 2 statement.

S-A and N-A…N-H are recommended clean-ups, not blockers.
