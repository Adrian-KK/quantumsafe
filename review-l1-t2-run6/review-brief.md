# Claude L1 Re-review — QuantumSafe Phase 7 T2, Run 6 (fix 4)

## Role and execution mode (read first)

You are the L1 reviewer for QuantumSafe Phase 7 task T2, Run 6. This is a READ-ONLY review.
You run headless (`claude -p`); you CANNOT write files — do not try. Print your entire
review to stdout only; the coordinator saves it. Do not run any command that writes,
moves, deletes, commits, pushes, or otherwise changes state (no git write commands, no
`--check-only` re-runs of the tracer script, no starting Anvil/Rundler — the live run
already finished and the stacks are stopped). Reading files and grepping is fine.
Do NOT review your own output: the implementation was written by agy (another agent);
you are the independent L1 reviewer. Do not write implementation code.

## What T2 is, and what changed since your Run-5 review

Real self-hosted Bundler (Rundler, locked binary SHA-256
c9cfd5f3aa7b8adaa0ff3392c6702d5e1c4f492c6c3efb6bb33c52f9d28af255,
/root/rundler/target/release/rundler) with the ERC-7562 JS validation tracer, run on the
user's own Windows PC via WSL2 Ubuntu. The script `scripts/phase7_n2_tracer.py` (written
by agy) ran the full measurement and archived the evidence. Final plan:
`~/workspace/quantumsafe-review/phase7-final-plan.md` (on the VM; the PC repo does NOT
have the plan — review from the evidence files alone and say so if a plan claim needs
checking).

Run 5 (2026-12-07 02:05–04:09 CST) exited 1 with 3 FAILs and your review returned FAIL
(2 M / 6 S / 6 N). Fix round 4 (agy, VM) addressed every finding. **Run 6 is the clean
re-run with the fixed script.** Your job now: verify the fixes actually work on the NEW
Run-6 evidence, re-check the safety evidence, and judge Gate 2 readiness.

Fix round 4 claims (verify each independently, do not take them on trust):
- **M2 parser fix:** `parse_rundler_startup_log` now strips ANSI codes, reads each
  profile's dump with anchored regexes `^\s*unsafe_mode:\s*(true|false)` and
  `^\s*enable_unsafe_fallback:\s*(true|false)`, requires each field exactly once and
  both `false`, and treats a missing field as FAIL (not PASS). 4 regression tests run
  in `--check-only`. Chain-spec checks now parse structured fields instead of
  substrings (N4).
- **M1 builder-ratio recompute:** the script now parses Rundler log lines
  `Bundle proposal after gas limit had N ops and G gas limit`, matches each included
  op to a proposal line (sequential order, cross-checked by timestamp window), records
  BOTH `rundlerProposalGasLimit` and `outerTxGasLimit` per op, and computes
  `withinDefault05BuilderTarget` from the proposal figure. Corrected answer: the 0.5
  ratio DOES include a double-ML-DSA-verification UserOp (Run-5 proposal max
  8,209,027 < 8,388,608, ~2.1% margin). Recording only, no tuning.
- **S1 timeout scheme A (user-approved 2026-12-07 12:09):** TRACER_TIMEOUT=90s (NOT
  120s — the receipt's stale "60s -> 120s" line was explicitly NOT followed);
  RPC/provider stay 120s; script HTTP ~150s; script trace timeout follows the profile
  value (the hard-coded `"60s"` at the old `:1380`/`:1397` is gone).
- **S2:** `rawTracerReturns` now carry a `"source": "harness replay of the locked
  Rundler tracer …"` label. **S3:** the script refuses to run when `RUNDLER_BIN` or
  `ANVIL_BIN` is set (so the SHA-checked fixed binary is necessarily the one that
  runs). **S4:** COD-010 renamed to `codehash_identical_pre_submit_vs_inclusion_block`
  and labelled "pre-submit vs inclusion-block harness proxy". **S5:** commit includes
  the untracked files. **N1–N6:** banned-opcode list cleaned (SETCODEFROM/SLOTNUM
  removed); weak fields labelled not-applicable; `rundlerEstimate` labelled as a
  signed-limit echo, not an independent estimate; `start_local.py` binary resolution
  deduped; "zero side effects" note added for RPC-layer rejections.

## Files to read (all paths on this PC, repo root D:\Codex\quantumsafe-phase4)

- `D:\Codex\quantumsafe-phase4\scripts\phase7_n2_tracer.py` (the fixed measurement script)
- `D:\Codex\quantumsafe-phase4\bundler\rundler\env.default.example`,
  `bundler\rundler\env.adr009.example`, `bundler\rundler\env.canonical-500k.example`
- `D:\Codex\quantumsafe-phase4\bundler\rundler\start_local.py`
- `D:\Codex\quantumsafe-phase4\bundler\README.md`
- `D:\Codex\quantumsafe-phase4\docs\archive\phase7\n2-runtime-trace.json` (~1 MB, Run 6)
- `D:\Codex\quantumsafe-phase4\docs\archive\phase7\n2-rundler-logs.txt.gz`
  (uncompressed ~13 MB; use `zcat`/`Select-String` sparingly — grep for the specific
  strings named below, do not dump the whole log)
- `D:\Codex\quantumsafe-phase4\delivery-receipt-phase7-t2.json` (coordinator's receipt,
  updated for Run 6)
- `D:\Codex\quantumsafe-phase4\phase7-t2-run.log` (Run 6 log — expect all PASS, exit 0)
- Fix-4 receipt (VM only, for reference if the coordinator shows it to you):
  `~/workspace/quantumsafe-review/phase7-t2-agy/agy-delivery-receipt-phase7-t2-fix4.json`

## Review questions (answer every one, with file:line or JSON-path evidence)

1. **Tracer evidence authenticity (Run 6).** Is the archived evidence a genuine
   real-Bundler ERC-7562 tracer measurement, or could it be faked/approximated? Check:
   (a) the raw `debug_traceCall` returns in `rawTracerReturns` (per mode A/B) — do
   they carry real tracer structure (`callsFromEntryPoint`, `access`, `opcodes`,
   `extCodeAccessInfo`)? (b) Is the harness-replay label (S2) present and accurate,
   and does anything still over-claim Rundler's own simulation output as the script's
   replay? (c) Are the 11 assertions per step actually asserted from the raw trace
   (zero banned opcodes, only sender S slots, zero G-slot reads, deployed-code sizes
   12,289/3,137 B in the access set), or are any asserted without trace backing?
   (d) Is there any use of `--unsafe`, Alto `"safe-mode": false`, static source
   analysis, Foundry trace, or Anvil `callTracer` masquerading as the N2 tracer?

2. **ERC-7562 rule mapping.** The steps assert rules OP-020, OP-011, OP-012,
   OP-031/OP-032, OP-041/OP-042, OP-061/OP-062, OP-070, OP-080, STO-010,
   STO-010/STO-021/STO-031-033, COD-010. Spot-check at least 3 different rules against
   the raw trace data they cite. Is any mapping wrong, overstated, or vacuous? Does
   the renamed COD-010 (`codehash_identical_pre_submit_vs_inclusion_block`) now
   describe what was actually checked?

3. **Anti-fake-green controls (Run 6).** (a) OP-041: control A (PQ key not ready → AA23
   reverted) and control B (isolated EXTCODESIZE on an empty address → rejected -32502
   by the real tracer). Does control B genuinely prove the SAME tracer catches an
   isolated OP-041 violation, or could it be rejected by a different layer?
   (b) Security negatives AA24 (wrong signature, -32507), AA22 (expired validUntil,
   -32500), AA23 old policyEpoch and AA23 PQ downgrade (both -32500): are the RPC
   errors exact, and are the zero-side-effect read-backs real (stateBefore vs
   stateAfter present and equal)? (c) 500k canonical control: Legacy passed and
   included; Hybrid and PQ rejected at precheck (-32000). Is that the CORRECT expected
   outcome for the 500k profile, or does the precheck rejection hide a tracer gap?
   (d) Alto cross-check is recorded `not-run` with reasons — is that honest, and is
   anything else claimed that was not actually run?

4. **M2 parser fix — verify on the Run-6 logs.** Read `parse_rundler_startup_log` in
   the fixed script and verify from the RAW archived Run-6 logs
   (`n2-rundler-logs.txt.gz`): count occurrences of `unsafe_mode: false`,
   `enable_unsafe_fallback: false`, and of ANY unsafe-true form (`unsafe: true`,
   `unsafe=true`, `unsafe_mode: true`, `enable_unsafe_fallback: true`, `--unsafe`).
   Does the fixed parser now correctly verify safe mode in all 3 profiles? Is the
   exactly-once + missing=FAIL discipline actually implemented (not just claimed)?
   Are the 4 regression tests real and adequate? Is there any unsafe form the fixed
   parser would still miss?

5. **M1 proposal-gas recompute — verify the corrected Gate 2 answer.** Check the
   per-op records in `n2-runtime-trace.json`: does every included op carry BOTH
   `rundlerProposalGasLimit` and `outerTxGasLimit`, with `proposalMatched: true`?
   Recompute from the RAW Run-6 logs: count the `Bundle proposal after gas limit`
   lines and their max — is the max below 8,388,608? Is the per-op matching sound
   (order + timestamp window), or could a proposal line be paired with the wrong op?
   Does the evidence support the corrected answer (the 0.5 ratio DOES include a
   double-ML-DSA-verification UserOp, single-op bundle, ~2.1% margin)? Is there any
   sign of tuning?

6. **S1 timeout scheme A — verify.** Confirm TRACER_TIMEOUT=90s in all three env
   profiles, `start_local.py`, and `EXPECTED_TRACER_TIMEOUT`; confirm the script's
   trace timeout follows the profile value (no hard-coded `"60s"` left at the trace
   call sites); confirm RPC/provider are still 120s and the script HTTP timeout is
   ~150s. From the Run-6 timings (Rundler submit max, script trace max), is 90s
   enough headroom, and does any timeout now collide or become the binding limit?
   Would you have chosen differently?

7. **S2–S5 + N1–N6 + N-1/N-2/N-3.** Verify each fix is present and correct in the
   current files: S2 harness-replay label; S3 override refusal (and that
   `start_local.py` still supports overrides — the refusal lives in the script, not
   by removing the feature); S4 COD-010 rename + proxy label; S5 untracked files
   present (`bundler/rundler/secp256k1_pure.py`, `scripts/`, evidence files);
   N1 banned-opcode list; N2 not-applicable labels; N3 `rundlerEstimate` note;
   N5 deduped binary resolution; N6 zero-side-effects note. Also re-verify the T1
   N-1/N-2/N-3 fixes (citations, env overrides, key-to-address pairing). Any fix
   incomplete or wrong?

8. **Gate 2 readiness.** Given the Run-6 evidence above, does T2 support Gate 2
   passing — or is there something that still blocks it? State your verdict plainly.
   If the run exited 0 and all checks pass, say so explicitly; if anything failed,
   name it.

## Output format (print to stdout only)

- VERDICT: PASS / PASS-WITH-N / FAIL (for the T2 evidence as it stands, Run 6)
- Findings tiered M (must fix before Gate 2) / S (should fix) / N (nit), each with
  file:line or JSON-path evidence and a concrete fix suggestion.
- A short section answering questions 4, 5, 6 explicitly (parser-fix verdict,
  proposal-gas verdict, timeout verdict).
- A short section on Gate 2 readiness (question 8).
- Do not include a summary .md file, do not write anything to disk, do not print
  secrets. The Anvil test keys are test-only; do not reproduce any private key.
