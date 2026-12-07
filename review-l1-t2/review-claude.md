**VERDICT (run 5 as it stands): FAIL**

There are two reasons. The run exited 1 with 3 failed checks. Separately, I found that the Gate 2 builder-ratio answer is based on the wrong gas figure (M1 below). The safety evidence itself is genuine and sound: the tracer is real and active, and Rundler ran safe in all 3 profiles.

Scope note: `phase7-final-plan.md` is not on this PC (`docs/` has no Phase 7 plan). Where the brief says "the plan says…", I took the plan's wording from the brief. I checked the brief's README line-citation claims against `docs/adr/ADR-009.md` only.

---

## Findings

### M — must fix before Gate 2

**M1. The "24 off-target steps" compare the wrong number with the 0.5 target, so the Gate 2 answer is probably reversed.**
- What the script does: it sets `withinDefault05BuilderTarget` from the gas limit on the bundle transaction Rundler finally sent (`scripts/phase7_n2_tracer.py:1683-1684, 1747-1749`, compared with `SELECTION_TARGET_GAS = 8_388_608` at `:170`).
- That sent figure includes a buffer Rundler adds when sending. Rundler applies the target to its own pre-buffer bundle figure.
- What the raw logs show (`n2-rundler-logs.txt.gz`):
  - Startup line, once per profile: `Builder bundle limits: ... Target bundle gas: 8388608. Max bundle gas: 15099494`.
  - 69 log lines read `Bundle proposal after gas limit had 1 ops and G gas limit`. They fall into four groups: 9 at ~0.7M, 28 at ~3.8M, 8 at ~5.1M, and 24 at ~8.2M.
  - The largest G is **8,209,027, below 8,388,608. None of the 69 is over the target.**
  - The 24 at ~8.2M are exactly the 24 double-ML-DSA ops. Their sent gas limit of ~8.64M is the same ~5% buffer seen elsewhere: 790,370 → 851,938 and ~3.83M → 4,042,308.
- So by Rundler's own selection accounting, each double-ML-DSA op fits inside the 0.5 target, with about 180k gas (~2.1%) to spare.
- The receipt's statement (`measurements.within05BuilderTargetFalse`, "Outer gas limit ~8.64M vs 0.5 target") is not supported as written.
- One more thing to record with the answer: the margin depends on the fixture's signed `callGasLimit` of 4,500,000. Actual gas used was 5.64–5.87M (`txReceiptGasUsed`).
- Fix:
  - For each op, parse the Rundler proposal gas limit (for example, match the log line to the op by tx nonce or block).
  - Record both `rundlerProposalGasLimit` and `outerTxGasLimit`, and compute the target check on the proposal figure.
  - Confirm in the locked Rundler `bundle_proposer` source which value is compared with the target.
  - Restate the Gate 2 answer. Recording only, no tuning.

**M2. The 3 FAILs come from a bug in the check script (confirmed). Fix the parser and add a test.** Details in the Q4 section below.

### S — should fix

**S1. Raising `TRACER_TIMEOUT` to 120s is aimed at the wrong timer and creates a timeout clash.** Details in the Q5 section below.

**S2. Label where the raw tracer output comes from.**
- `rawTracerReturns` are not Rundler's own simulation output. The script runs them itself: Anvil `debug_traceCall`, using Rundler's SHA-checked `validationTracerV0_7.js`, on `handleOps`, at `latest` before submitting (`:1363-1399, :1631`).
- Rundler's own enforcement shows up separately: 69 ops accepted and mined, and control B's Rundler-specific rejection.
- Both are real, but the archive and receipt should say "harness replay of the locked Rundler tracer." Calling it "Rundler's trace returns" over-claims.

**S3. The binary that is SHA-checked may not be the binary that runs.**
- The SHA check hashes the fixed `WSL_RUNDLER_BIN` (`:143, :2927-2930`).
- `start_local.py:24, 105-108` runs `RUNDLER_BIN` if it is set, and the script passes `RUNDLER_BIN` through via `WSLENV` (`:1160`).
- If the override is set, an unhashed binary runs.
- Fix: hash the resolved path, or make T2 refuse to run when an override is set.

**S4. The COD-010 label overstates what was checked.**
- `codehash_set_identical_before_and_after_revalidation` compares code hashes at `latest` before submit with those at the mined block (`:1646, :1689`).
- That is not Rundler's comparison between first simulation and revalidation, and the tracer does not supply this data.
- Fix: rename it (for example "pre-submit vs inclusion-block") and describe it as a harness proxy.

**S5. Required files are untracked.**
- `bundler/rundler/secp256k1_pure.py` is untracked (`??`), but `start_local.py:17` imports it.
- `scripts/` and both evidence files are also untracked.
- Committing only the tracked `M` files would break `start_local.py`.

**S6. README is out of date.**
- `bundler/README.md` says `TRACER_TIMEOUT=60s remains the binding per-trace limit` and "~43s".
- Observed figures: Rundler path 42–53s; script trace up to 60.7s and not aborted.

### N — nits

- **N1. Banned-opcode list:** `ERC7562_BANNED_OPCODES_OP011` (`:184-188`) contains `SETCODEFROM` and `SLOTNUM`, which are not opcodes. Harmless, but remove them.
- **N2. Weak or vacuous fields:**
  - `pqSkippedS0` is hard-coded `True` for non-PQ modes (`:878`).
  - The OP-020 `oog` check passes when the key is absent.
  - `levelCount>=1` is weak with the `handleOps` cutoff.
  - Label these as non-applicable rather than passed.
- **N3. `rundlerEstimate` is not an independent estimate.** It exactly matches the signed limits for every op (e.g. `0x3567e0` = 3,500,000, `0x44aa20` = 4,500,000). Don't cite it as one.
- **N4. Weak startup-log matching:** chain-spec checks are substring matches over a ~6 MB log (`"31337"`, `"60000000"`, `"7623"` at `:1281-1286`). The dump has structured fields (`id: 31337`, `block_gas_limit: 60000000`, `transaction_gas_limit: 16777216`, `eip7623_enabled: true`). Parse those.
- **N5. Duplicate code:** `start_local.py:23-24` and `:105-108` resolve the binary overrides twice.
- **N6. Tautological "zero side effects":** for ops rejected at the RPC layer, "zero side effects" is close to automatic, since they never reach the mempool. The read-backs are real, though (see Q3).

---

## Q1–Q3, Q7 (short)

### Q1. Is the tracer evidence authentic?

**Yes.**
- `A.pqGuardian` has the full tracer structure:
  - Opcode counts: 28 kinds, including `MULMOD` 12,628, `SLOAD` 4, `STATICCALL` 1 and `EXTCODESIZE` 4; no `GAS`.
  - `access`: 4 sender reads, no writes.
  - `extCodeAccessInfo` and `contractInfo`: validator 14,244 B; A 12,289 B (header `0x00…`); T 3,137 B.
  - `calls`: the validator `RETURN` used 2,680,851 gas and validation used 2,721,509.
- The tracer JS SHA is checked (`:542`) and the Rundler SHA is checked (`:2929`). There is no `--unsafe` and no Alto safe-mode setting. Not used anywhere: Foundry traces, `callTracer`, or static analysis.
- The `handleOps(BeforeExecution_cutoff)` fallback is honestly labelled in every record. The receipt also lists it as a warning.
- All 11 assertions are computed from the raw trace (`:779-1025`), except COD-010, which uses `eth_getCode`-style hashes (see S4).

### Q2. Rule mapping spot-check

- **OP-011:** correct; no banned opcodes appear in the opcode map.
- **OP-012:** correct; `GAS` is absent even though `STATICCALL` is present, which matches the tracer counting only unpaired `GAS`.
- **STO-010:** reads are at S+1..S+4 only for mode 3, with no G-slot reads. This is stricter than ERC-7562 (it follows the project's ADR-013), which is fine.
- **OP-041/042:** lengths are present, and control B's `contractInfo` entry has `length: 0`.
- **OP-061/062:** the `ecrecover` count is 1 for legacy and 0 for PQ. That shows precompile calls are visible, so the PQ "0" is meaningful.
- Nothing is mis-mapped. COD-010 is the only one not backed by the tracer.

### Q3. Anti-fake-green controls

**(a) Control B: genuine tracer-layer rejection.**
- In the raw trace the probe returns `0x…00`, meaning validation succeeded at the EntryPoint level.
- Rundler's rejection is `-32502 "account tried to access code at 0x9aD4…C954 during validation, but that address is not a contract"`. That is Rundler's tracer-derived violation, not a precheck: prechecks return `-32000`.
- Control A: `-32500 AA23 reverted`, `revertData 0xbc31e535`, and `emptyCodeProbedAddresses []`.

**(b) Security negatives: errors are exact.**
- AA24: `-32507 Invalid account signature`.
- AA22: `-32500 … expired … validUntil 1970-01-01 00:00:01`.
- AA23 (old policy epoch) and AA23 (PQ downgrade): both `-32500 AA23 reverted`, `0x8bc3962b`.
- `stateBefore` and `stateAfter` are present and identical: nonce, deposit, balance, S and G slots. The PQ-downgrade account is the real post-journey account (nonce 17, mode slot `…0c03`).

**(c) 500k profile: the precheck rejection is correct and hides no gap.**
- Hybrid/PQ validation really uses ~2.72M gas (from the trace above), more than 500k.
- The tracer did see these op types in the default (5M) and adr009 (8M) profiles.

**(d) Alto: the "not-run" record is honest** and lists the missing prerequisites. Nothing else is claimed as run when it wasn't, apart from the COD-010 "revalidation" wording (S4).

### Q7. N-1/N-2/N-3 fixes

- **N-1:** the README ADR-009 citations (lines 16/20, 15/20 and 7/14/20) match `ADR-009.md`. I could not check the plan line references (81/320) because the plan isn't on this PC.
- **N-2:** the overrides are present and work. Two caveats: the SHA check doesn't follow the override (S3), and the code is duplicated (N5).
- **N-3:** `verify_key_address_pair` (`secp256k1_pure.py:161-171`) is correct and does not leak the key; it is called at `start_local.py:118-121`. The file must be committed (S5).

---

## Q4 — parser-bug verdict: the coordinator is right

Raw-log counts across the whole archive:

| Form | Count |
|---|---|
| `unsafe_mode: false` | **3** (lines 99, 88238, 88990: one per profile, inside the `CommonArgs` dump) |
| `enable_unsafe_fallback: false` | **3** (lines 107, 88246, 88998) |
| `unsafe: true`, `unsafe=true`, `unsafe_mode: true`, `enable_unsafe_fallback: true`, `--unsafe` | **0** each |
| `unsafe: false`, `unsafe=false` | 0 |

- Only 6 log lines mention "unsafe" at all, and all are the `false` lines above.
- `start_local.py:157-158` passes a fixed argument list with no unsafe flag.
- It also passes `env={profile + key + RUST_LOG}` only, and `load_profile` requires the profile to match exactly. So no `UNSAFE*` environment variable can leak in.
- Line `:1274` flags any occurrence of the substring `enable_unsafe_fallback`, so with this Rundler version the check could never pass. **Rundler ran safe in all 3 profiles.**

The proposed fix is correct but incomplete. Make it:
1. Strip ANSI codes, then read each profile's dump with an anchored regex: `^\s*unsafe_mode:\s*(true|false)` and `^\s*enable_unsafe_fallback:\s*(true|false)`.
2. Require both fields to be present, exactly once per profile section, and both `false`.
3. **Treat absence as FAIL** (or a separate "not verified" result), not PASS. The current leniency (`:1275` `or (not unsafe_flag_present)`) would pass a log in which the startup dump never got captured. Since `enable_unsafe_fallback=true` would quietly allow non-traced simulation (my understanding of Rundler's behaviour, not checked against the source here), absence must not count as safe.
4. Regression tests:
   - The real excerpt (archived lines 97–108) → PASS.
   - The same excerpt with each value flipped to `true` → FAIL.
   - The excerpt with the dump removed → FAIL.
   - `--unsafe` in the text → FAIL.

## Q5 — timeout verdict: the proposed fix is aimed at the wrong timer

- The **60.672s figure is the script's own Anvil trace (`traceMs`), not Rundler's.**
  - The script hard-codes `"timeout": "60s"` (`:1380, :1397`), independent of the `TRACER_TIMEOUT` env setting.
  - Its `handleOps` replay runs the whole execution phase under the JS tracer, including the second ML-DSA verification. The tracer only stops collecting data at `BeforeExecution`; execution keeps going.
  - That is why script trace times (50–61s) are longer than Rundler's submit times on the same ops (42–53s).
- Rundler's path, where `TRACER_TIMEOUT` actually applies: largest `submitMs` is **52.844s** (default ModeA hybridGuardian2), which includes Rundler's simulation. That is about 12% headroom under 60s.
- The Rundler logs contain no timeout or timed-out events.
- Because 60.672 > 60 still passed, Anvil 1.5.1 evidently did not enforce the 60s limit on the script's call. It may not enforce it for JS tracers at all, or the extra ~0.7s may be client-side overhead. I can't tell which from the evidence.
- So the flake risk sits on Rundler's 52.8/60 margin, not on the script's 60.7s.
- If the env value goes to 120s, the limits collide:
  - It would equal `RPC_TIMEOUT_SECONDS=120`, `PROVIDER_CLIENT_TIMEOUT_SECONDS=120`, and the script's HTTP timeout of 120s (`:1650`). The RPC server and HTTP client would then cut off first, producing `RemoteDisconnected` instead of a clean tracer error.
  - `wait_userop_receipt(…, 90.0)` (`:1678`) would also become a binding limit: revalidation is ~45–53s.
- Recommendation: either set `TRACER_TIMEOUT=90s` (about 1.7× Rundler's observed maximum) with RPC/provider kept at 120s and the script's HTTP timeout around 150s, or keep the 120s tracer value and raise all the others to about 180s.
  - In both cases, make the script's trace timeout follow the profile value.
  - Update `start_local.py:45` (it requires "60s" exactly), `EXPECTED_TRACER_TIMEOUT` (`:179`) and the README together.
- `TRACER_TIMEOUT=60s` is cited as a locked setting (plan §6 R3), so changing it needs explicit parent approval.

## Q6 — off-target verdict

- The script was right to record these as data and not fail the run. Step PASS depends only on inclusion plus the 11/11 assertions (`:1707`).
- There is no sign of tuning: signed limits match the fixture, and every off-target op was still bundled, one op per block.
- **The conclusion is wrong, though.** By Rundler's own target accounting (see M1), the double-ML-DSA ops fit inside 0.5×16,777,216, with a ~2% margin that depends on the fixture's `callGasLimit`. The "does NOT include" answer should be restated after the M1 fix.
- Optional, if the parent wants it: a 2-op concurrent submission would show directly that a second heavy op cannot share the bundle.

## Q8 — Gate 2 readiness

**Not ready yet, even after fix round 4 as currently proposed.** Gate 2 can pass after these four steps:
1. The parser fix with absence counted as FAIL, plus the regression tests (M2).
2. Recompute the builder-ratio figure from Rundler's proposal gas limit and restate the Gate 2 answer (M1).
3. Redesign the timeout change as in Q5. Drop the bare 120s change, and get parent sign-off for altering a locked value.
4. A clean re-run that exits 0, followed by an L1 check of the new evidence.

The safety side needs no further work: tracer activity, the OP-041 controls, the negative tests, safe mode and the 500k behaviour are all supported. S2–S5 should be fixed in the same round; none of them by itself would block Gate 2.
