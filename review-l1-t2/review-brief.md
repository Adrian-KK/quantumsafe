# Claude L1 Review — QuantumSafe Phase 7 T2 (N2 core real-Bundler tracer measurement)

## Role and execution mode (read first)

You are the L1 reviewer for QuantumSafe Phase 7 task T2. This is a READ-ONLY review.
You run headless (`claude -p`); you CANNOT write files — do not try. Print your entire
review to stdout only; the coordinator saves it. Do not run any command that writes,
moves, deletes, commits, pushes, or otherwise changes state (no git write commands, no
`--check-only` re-runs of the tracer script, no starting Anvil/Rundler — the live run
already finished and the stacks are stopped). Reading files and grepping is fine.
Do NOT review your own output: the implementation was written by agy (another agent);
you are the independent L1 reviewer. Do not write implementation code.

## What T2 is

Real self-hosted Bundler (Rundler, locked binary SHA-256
c9cfd5f3aa7b8adaa0ff3392c6702d5e1c4f492c6c3efb6bb33c52f9d28af255,
/root/rundler/target/release/rundler) with the ERC-7562 JS validation tracer, run on the
user's own Windows PC via WSL2 Ubuntu. The script `scripts/phase7_n2_tracer.py` (written
by agy) ran the full measurement and archived the evidence. Final plan:
`~/workspace/quantumsafe-review/phase7-final-plan.md` (on the VM; the PC repo has the
same plan under `docs/` if present — if you cannot find it on the PC, review from the
evidence files alone and say so).

Run 5 (live, 2026-12-07 02:05–04:09 CST) finished with exit 1: checks 107, failures 3.
All 3 failures are the same check, one per env profile:
`rundler_startup_log_unsafe_false_<profile>`. The coordinator's diagnosis (which you
must INDEPENDENTLY verify, not take on trust) is that this is a script-check bug in
`parse_rundler_startup_log`, not a safety violation — see question 4 below.

## Files to read (all paths on this PC, repo root D:\Codex\quantumsafe-phase4)

- `D:\Codex\quantumsafe-phase4\scripts\phase7_n2_tracer.py` (the measurement script)
- `D:\Codex\quantumsafe-phase4\bundler\rundler\env.default.example`,
  `bundler\rundler\env.adr009.example`, `bundler\rundler\env.canonical-500k.example`
- `D:\Codex\quantumsafe-phase4\bundler\rundler\start_local.py` (N-2/N-3 fixes live here)
- `D:\Codex\quantumsafe-phase4\bundler\README.md`
- `D:\Codex\quantumsafe-phase4\docs\archive\phase7\n2-runtime-trace.json` (~1 MB)
- `D:\Codex\quantumsafe-phase4\docs\archive\phase7\n2-rundler-logs.txt.gz`
  (uncompressed ~13 MB; use `zcat`/`Select-String` sparingly — grep for the specific
  strings named below, do not dump the whole log)
- `D:\Codex\quantumsafe-phase4\delivery-receipt-phase7-t2.json` (coordinator's receipt)
- `D:\Codex\quantumsafe-phase4\phase7-t2-run.log` (103 PASS + 3 FAIL lines)

## Review questions (answer every one, with file:line or JSON-path evidence)

1. **Tracer evidence authenticity.** Is the archived evidence a genuine real-Bundler
   ERC-7562 tracer measurement, or could it be faked/approximated? Check: (a) the raw
   `debug_traceCall` returns in `rawTracerReturns` (per mode A/B, 10 op types each) —
   do they carry real tracer structure (`callsFromEntryPoint`, `access`, `opcodes`,
   `extCodeAccessInfo`)? (b) The trace entry method is recorded as
   `handleOps(BeforeExecution_cutoff)` because `EntryPointSimulations.json` was not
   found under /root/rundler — is this fallback honest and correctly labelled, or does
   it over-claim? (c) Are the 11 assertions per step actually asserted from the raw
   trace (zero banned opcodes, only sender S slots, zero G-slot reads, deployed-code
   sizes 12,289/3,137 B in the access set), or are any asserted without trace backing?
   (d) Is there any use of `--unsafe`, Alto `"safe-mode": false`, static source
   analysis, Foundry trace, or Anvil `callTracer` masquerading as the N2 tracer?

2. **ERC-7562 rule mapping.** The steps assert rules OP-020, OP-011, OP-012,
   OP-031/OP-032, OP-041/OP-042, OP-061/OP-062, OP-070, OP-080, STO-010,
   STO-010/STO-021/STO-031-033, COD-010. Spot-check at least 3 different rules against
   the raw trace data they cite. Is any mapping wrong, overstated, or vacuous?

3. **Anti-fake-green controls.** (a) OP-041: control A (PQ key not ready → AA23
   reverted, 0xbc31e535) and control B (isolated EXTCODESIZE on an empty address
   0x9aD441386Afdb63Bef5D97C8bFfd1a29ad40C954 → rejected -32502 by the real tracer).
   Does control B genuinely prove the SAME tracer catches an isolated OP-041
   violation, or could it be rejected by a different layer (e.g. a precheck)?
   (b) Security negatives AA24 (wrong signature, -32507), AA22 (expired validUntil,
   -32500), AA23 old policyEpoch and AA23 PQ downgrade (both -32500 AA23 reverted):
   are the RPC errors exact, and are the zero-side-effect read-backs real (stateBefore
   vs stateAfter present and equal)? (c) 500k canonical control: Legacy passed and
   included; Hybrid and PQ rejected at precheck (-32000, verificationGasLimit 3500000
   > 500000). Is that the CORRECT expected outcome for the 500k profile, or does the
   precheck rejection hide a tracer gap (i.e. the tracer never saw the Hybrid/PQ op)?
   (d) Alto cross-check is recorded `not-run` with reasons — is that honest, and is
   anything else claimed that was not actually run?

4. **The 3 FAILs — independently verify the coordinator's parser-bug diagnosis.**
   The coordinator claims `parse_rundler_startup_log` (around line 1271 of the script)
   treats ANY occurrence of the substring `enable_unsafe_fallback` as
   unsafe-flag-present, and only recognises the literal forms `unsafe: false` /
   `unsafe=false`, while the real Rundler startup dump writes `unsafe_mode: false` and
   `enable_unsafe_fallback: false`. Verify from the RAW archived logs
   (`n2-rundler-logs.txt.gz`): count occurrences of `unsafe_mode: false`,
   `enable_unsafe_fallback: false`, and of ANY unsafe-true form (`unsafe: true`,
   `unsafe=true`, `unsafe_mode: true`, `enable_unsafe_fallback: true`, `--unsafe`).
   Is the coordinator right that Rundler ran safe in all 3 profiles and the 3 FAILs
   are a script-check bug? Or is there any evidence Rundler actually ran unsafe?
   Also judge the proposed fix: (i) recognise `unsafe_mode: false` and
   `enable_unsafe_fallback: false` as safe, and flag unsafe only when the VALUE is
   true/enabled; (ii) add a regression unit test with a realistic startup-log sample.
   Is that fix correct and complete, or does it miss a form that should also be
   recognised/flagged? Note the related leniency the coordinator already flagged:
   the parser sets `unsafeFalseVerified=True` when the log never mentions unsafe at
   all — is that acceptable, or should absence be a distinct outcome?

5. **Trace-time fragility.** The heaviest trace (env.default.example ModeA.pqGuardian,
   nonce 16) took 60.672s, ABOVE the nominal 60s TRACER_TIMEOUT, yet passed with
   txStatus 1 / 11/11 assertions. The same op took 53.62s / 51.39s / 51.72s in the
   other three mode/profile combinations. What does a 60.672s trace against a 60s
   timeout imply about how the timeout is enforced, and how likely is a flaky failure
   on re-run? Judge the proposed mitigation (raise TRACER_TIMEOUT 60s → 120s in all
   three env profiles, matching the 120s provider-client and RPC timeouts): is it
   correct, and is 120s enough headroom given the observed 43–61s range? Any other
   timeout that would then become the binding limit?

6. **The 24 off-target steps.** 24 of 68 journey steps exceed the 0.5 builder-ratio
   target (outer gas limit ~8.64M vs target 8,388,608): all are double-ML-DSA-
   verification ops (hybridGuardian0/1/2, hybridMLDSARotate, pqMLDSARotate,
   pqGuardian; 6 per mode × 2 modes × 2 profiles). Plain PQ EXECUTE fits (outer
   ~4.04M). The plan says: measure whether the 0.5 ratio includes a double-ML-DSA-
   verification UserOp — record gas, do NOT tune. Was the script correct to record
   these as PASS-with-data (withinDefault05BuilderTarget=false) rather than failing
   the run? Does the evidence support the Gate 2 question being ANSWERED (the ratio
   does NOT include a double-ML-DSA-verification UserOp), and is there any sign the
   script tuned or hid anything?

7. **N-1/N-2/N-3 fixes (from T1's L1 review).** N-1: citation line numbers corrected.
   N-2: `ANVIL_BIN` / `RUNDLER_BIN` env overrides added to `start_local.py`. N-3:
   key-to-address pairing check added to `start_local.py`. Verify each fix is present
   and correct in the current files. Any fix incomplete or wrong?

8. **Gate 2 readiness.** Given the evidence above, does T2 support Gate 2 passing
   AFTER the proposed fix round 4 (parser fix + TRACER_TIMEOUT 120s) and a clean
   re-run with exit 0 — or is there something that would still block Gate 2 even
   after that? State your verdict plainly.

## Output format (print to stdout only)

- VERDICT: PASS / PASS-WITH-N / FAIL (for the T2 evidence as it stands, run 5)
- Findings tiered M (must fix before Gate 2) / S (should fix) / N (nit), each with
  file:line or JSON-path evidence and a concrete fix suggestion.
- A short section answering questions 4, 5, 6 explicitly (parser-bug verdict,
  timeout verdict, off-target verdict).
- A short section on Gate 2 readiness (question 8).
- Do not include a summary .md file, do not write anything to disk, do not print
  secrets. The Anvil test keys are test-only; do not reproduce any private key.
