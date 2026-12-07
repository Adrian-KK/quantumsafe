# Claude L1 Re-review — QuantumSafe Phase 7 T2, Run 7 (fix 5)

## Role and execution mode (read first)

You are the L1 reviewer for QuantumSafe Phase 7 task T2, Run 7. This is a READ-ONLY review.
You run headless (`claude -p`); you CANNOT write files — do not try. Print your entire
review to stdout only; the coordinator saves it. Do not run any command that writes,
moves, deletes, commits, pushes, or otherwise changes state (no git write commands, no
`--check-only` re-runs of the tracer script, no starting Anvil/Rundler — the live run
already finished and the stacks are stopped). Reading files and grepping is fine. If you
need to decompress the log archive to grep it, use a temporary file OUTSIDE the repo
(e.g. `/tmp/rl.txt` in WSL) and delete it afterwards. Do NOT review your own output: the
implementation was written by agy (another agent); you are the independent L1 reviewer.
Do not write implementation code.

## What T2 is, and what changed since your Run-6 review

Real self-hosted Bundler (Rundler, locked binary SHA-256
c9cfd5f3aa7b8adaa0ff3392c6702d5e1c4f492c6c3efb6bb33c52f9d28af255,
/root/rundler/target/release/rundler) with the ERC-7562 JS validation tracer, run on the
user's own Windows PC via WSL2 Ubuntu. The script `scripts/phase7_n2_tracer.py` (written
by agy) ran the full measurement and archived the evidence. Final plan is VM-only
(`~/workspace/quantumsafe-review/phase7-final-plan.md` on the VM; the PC repo does NOT
have the plan — review from the evidence files alone and say so if a plan claim needs
checking).

Run 6 (2026-12-07 12:26–14:25 CST) exited 0 with 113 checks, 0 failures; your review
returned PASS-WITH-N (0 M / 1 S / 10 N). Fix round 5 (agy, VM) addressed your S-A finding
and all ten N findings. **Run 7 is the clean re-run with the fixed script.**
Your job now: verify the fix-5 items actually work on the NEW Run-7 evidence, re-check
the safety evidence, and judge Gate 2 readiness.

Run 7 (2026-12-07 15:48:18–17:48:15 CST) exit 0, 116 checks, 0 failures, 68 journey steps
all PASS (11/11). Coordinator-verified SHAs (verify them yourself from the files below):
- script `scripts/phase7_n2_tracer.py`: 30d43ba9497b0de18064fa4ea5cda7ef4a49644b06cbe666717ead5750d0f27a
- `bundler/rundler/start_local.py`: 750d9c80a1504d39a3c2ba7c3b4e2e3cec3b788641bf1cba1eda5c4c551977bc
- `bundler/README.md`: be19bcecb8b5841bf4bece955cc275a563a249d5d2aae77817ce3d9d5a58fffb
- `docs/archive/phase7/n2-runtime-trace.json` (Run 7): f54cc965bffa2651dc77fa6e4bf4f554b668d2b9efe099189d48d4ce10edada3
- `docs/archive/phase7/n2-rundler-logs.txt.gz` (Run 7): f50ffd65280cfcecf06638508c3988e56067804e5f4bc60b3b3fcf49cbc22851
- `phase7-t2-run.log` (Run 7): 36cc0cfed545210e25f3adb69b7f81dba2cdee652809380314047497791867e2

Fix round 5 claims (verify each independently, do not take them on trust):
- **S-A (your finding):** `wait_userop_receipt` is no longer hard-coded to 90.0. The wait is
  now derived from the loaded profile value: TRACER_TIMEOUT + 60s = 150s at the current
  90s profile, and the receipt records `waitUseropReceiptTimeoutSeconds: 150.0`. The wait
  is a polling loop (each poll a separate HTTP request with the 150s per-request timeout),
  so a 150s total wait does not collide with the 150s per-request timeout. The nesting
  rule is now tracer (90s) < wait (150s) <= script HTTP (150s).
- **N-A:** `rawTracerReturns` now archive ALL 34 steps per profile (17 per mode), up from
  10 of 17 per mode in Run 6. The JSON records
  `rawTracerArchivePolicy: "all-steps (17/17 per mode, 34/34 per profile)"`. Total raw
  trace entries should be 68 (34 x 2 profiles).
- **N-B:** a REAL precompile allow-list check was added over `calls[].to` (allowed:
  `0x01..0x11` and `0x100` in `0x0000..0xFFFF`), instead of just relabelling. The check
  name is `no_unauthorized_value_calls_allowed_precompiles_and_pq_excludes_ecrecover`.
  Verify the allow-list is actually enforced per step, and that the set is right.
- **N-C:** OP-020 is now labelled `pass (absent => no OOG per tracer semantics)` instead
  of `not-applicable`, while still counting in the 11/11 headline. Is the headline now
  honest and consistent between the JSON, the run log and the check summary?
- **N-E:** proposal pairing is now EXACT by op hash, using the next
  `Selected bundle ... Ops: [(sender, hash)]` log line, replacing order + time-window
  pairing. Fail-closed: an extra line, a missing line, or a hash mismatch must FAIL.
  Run 7 should show `pairing=exact_op_hash`, 69 proposal lines, 69/69 matched, max
  8,209,027, margin 179,581 (2.14%).
- **N-F:** README timing figures updated to Run 7: script trace max 57.44s
  (ModeB.pqMLDSARotate), Rundler submit max 46.31s (ModeB.pqGuardian), ~1.57x headroom
  under TRACER_TIMEOUT=90s. Zero stale Run 6 figures (55.27s / 52.17s / 1.63x) should
  remain.
- **N-G:** `start_local.py` now prints the resolved binary path AND its sha256 into the
  Rundler log, and the script asserts both (`rundler_startup_log_resolved_binary_*`
  checks, one per profile). Missing or mismatched path/hash = FAIL. This closes the
  WSL-side RUNDLER_BIN gap your S3 fix could not see.
- **N-H:** `load_profile_tracer_timeout` now FAILS LOUDLY if TRACER_TIMEOUT is absent
  (no silent default to 90s).
- **N-D / N-I / N-J (already resolved in fix 5, verify still in place):** N-D receipt hash
  mislabel fixed (500k legacy 0xd602d19a... is the userOpHash; txHash is 0xa3a7c175...);
  N-I commit a6f3ae5 made (Run 6); N-J receipt note added (500k rejection shows the cap
  is enforced; the ML-DSA gas need is shown by the Hybrid/PQ steps in default/adr009).

## Files to read (all paths on this PC, repo root D:\Codex\quantumsafe-phase4)

- `D:\Codex\quantumsafe-phase4\scripts\phase7_n2_tracer.py` (the fixed measurement script)
- `D:\Codex\quantumsafe-phase4\bundler\rundler\env.default.example`,
  `bundler\rundler\env.adr009.example`, `bundler\rundler\env.canonical-500k.example`
- `D:\Codex\quantumsafe-phase4\bundler\rundler\start_local.py`
- `D:\Codex\quantumsafe-phase4\bundler\README.md`
- `D:\Codex\quantumsafe-phase4\docs\archive\phase7\n2-runtime-trace.json` (~1.5 MB, Run 7)
- `D:\Codex\quantumsafe-phase4\docs\archive\phase7\n2-rundler-logs.txt.gz`
  (uncompressed ~13 MB; use `zcat`/`Select-String` sparingly — grep for the specific
  strings named below, do not dump the whole log)
- `D:\Codex\quantumsafe-phase4\delivery-receipt-phase7-t2.json` (coordinator's receipt —
  NOTE: this is still the Run 6 version; the Run 7 update is written AFTER your review
  passes, so do not expect Run 7 figures in it yet. Review the Run 7 evidence files,
  not the receipt, for Run 7 claims.)
- `D:\Codex\quantumsafe-phase4\phase7-t2-run.log` (Run 7 log — expect 115 PASS, 0 FAIL,
  1 WARN, checks=116)
- Fix-5 receipts (copied into this review directory for reference):
  `agy-delivery-receipt-phase7-t2-fix5.json`,
  `agy-delivery-receipt-phase7-t2-fix5-readme.json`
- Your Run-6 review (copied into this review directory for reference):
  `review-l1-t2-run6.md`

## Review questions (answer every one, with file:line or JSON-path evidence)

1. **Tracer evidence authenticity (Run 7).** Is the archived evidence a genuine
   real-Bundler ERC-7562 tracer measurement, or could it be faked/approximated? Check:
   (a) the raw `debug_traceCall` returns in `rawTracerReturns` (per mode A/B) — do
   they carry real tracer structure (`callsFromEntryPoint`, `access`, `opcodes`,
   `extCodeAccessInfo`)? Now that ALL 34 steps per profile are archived (N-A), spot-check
   at least one step that had NO raw trace in Run 6 (legacyGuardian, hybridECDSARotate,
   hybridNewOwner, hybridGuardian1, hybridGuardian2, hybridNewKey, pqNewKey) — is its
   raw trace real? (b) Is the harness-replay label still present and accurate, and does
   anything still over-claim Rundler's own simulation output as the script's replay?
   (c) Are the 11 assertions per step actually asserted from the raw trace (zero banned
   opcodes, only sender S slots, zero G-slot reads, deployed-code sizes 12,289/3,137 B
   in the access set), or are any asserted without trace backing? (d) Is there any use
   of `--unsafe`, Alto `"safe-mode": false`, static source analysis, Foundry trace, or
   Anvil `callTracer` masquerading as the N2 tracer?

2. **ERC-7562 rule mapping, including the new OP-062 check.** The steps assert rules
   OP-020, OP-011, OP-012, OP-031/OP-032, OP-041/OP-042, OP-061/OP-062, OP-070, OP-080,
   STO-010, STO-010/STO-021/STO-031-033, COD-010. Spot-check at least 3 different rules
   against the raw trace data they cite, and include the NEW OP-062 precompile
   allow-list check (N-B) among them: is the allow-list (`0x01..0x11` + `0x100`) the
   right set, is it actually enforced over `calls[].to` for every step, and does the
   check name now describe what was actually checked? Is any mapping wrong, overstated,
   or vacuous? Does the renamed COD-010
   (`codehash_identical_pre_submit_vs_inclusion_block`) describe what was actually
   checked?

3. **Anti-fake-green controls (Run 7).** (a) OP-041: control A (PQ key not ready → AA23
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

4. **M2 parser fix — re-verify on the Run-7 logs.** Read `parse_rundler_startup_log`
   in the fixed script and verify from the RAW archived Run-7 logs
   (`n2-rundler-logs.txt.gz`): count occurrences of `unsafe_mode: false`,
   `enable_unsafe_fallback: false`, and of ANY unsafe-true form (`unsafe: true`,
   `unsafe=true`, `unsafe_mode: true`, `enable_unsafe_fallback: true`, `--unsafe`).
   Does the fixed parser still correctly verify safe mode in all 3 profiles? Is the
   exactly-once + missing=FAIL discipline still implemented? Is there any unsafe form
   the parser would still miss? Also verify the NEW `rundler_startup_log_resolved_binary`
   checks (N-G): do the raw logs actually contain the `Resolved RUNDLER_BIN:` and
   `Resolved RUNDLER_BIN_SHA256:` lines with the locked path and hash, and does the
   script assert them?

5. **M1 proposal-gas + N-E hash pairing — verify the corrected Gate 2 answer on Run 7.**
   Check the per-op records in `n2-runtime-trace.json`: does every included op carry
   BOTH `rundlerProposalGasLimit` and `outerTxGasLimit`, with `proposalMatched: true`
   and `pairing=exact_op_hash`? Recompute from the RAW Run-7 logs: count the
   `Bundle proposal after gas limit` lines and their max — is the max below 8,388,608?
   Count the `Selected bundle` lines — is it 69, and does each proposal line pair with
   exactly one Selected-bundle op hash? Is exact-hash pairing sound, or could a
   Selected bundle line be paired with the wrong proposal (e.g. duplicate hashes,
   reordered lines)? Does the evidence support the corrected answer (the 0.5 ratio DOES
   include a double-ML-DSA-verification UserOp, single-op bundle, ~2.1% margin)? Is
   there any sign of tuning?

6. **S1 timeout scheme A + S-A wait fix — verify.** Confirm TRACER_TIMEOUT=90s in all
   three env profiles, `start_local.py`, and `EXPECTED_TRACER_TIMEOUT`; confirm the
   script's trace timeout follows the profile value (no hard-coded `"60s"` left at the
   trace call sites); confirm RPC/provider are still 120s and the script HTTP timeout is
   ~150s. Confirm the receipt wait is now profile-derived (TRACER_TIMEOUT + 60s = 150s)
   and NOT hard-coded to 90.0 at the call site, and that the wait is a polling loop
   (not a single 150s HTTP call). From the Run-7 timings (Rundler submit max 46.31s,
   script trace max 57.44s), is 90s enough headroom, and does any timeout now collide or
   become the binding limit? Is the README's claim that "`TRACER_TIMEOUT=90s` remains
   the binding per-trace limit" now true? Would you have chosen differently?

7. **Fix-5 items + S2–S5 + N1–N6 + N-1/N-2/N-3.** Verify each fix is present and correct
   in the current files: S-A (Q6), N-A (Q1a), N-B (Q2), N-C (Q2 — OP-020 label), N-E (Q5),
   N-F (README Run 7 figures — grep for stale 55.27s / 52.17s / 1.63x, expect zero),
   N-G (Q4), N-H (`load_profile_tracer_timeout` fails loudly on a missing setting —
   check the code, and say whether a test covers it); S2 harness-replay label; S3
   override refusal (and that `start_local.py` still supports overrides — the refusal
   lives in the script, not by removing the feature); S4 COD-010 rename + proxy label;
   S5 untracked files present; N1 banned-opcode list; N2 not-applicable labels; N3
   `rundlerEstimate` note; N5 deduped binary resolution; N6 zero-side-effects note.
   Also re-verify the T1 N-1/N-2/N-3 fixes (citations, env overrides, key-to-address
   pairing) and the N-D/N-I/N-J items (receipt hash labels, commit a6f3ae5, receipt
   note). Any fix incomplete or wrong?

8. **Gate 2 readiness.** Given the Run-7 evidence above, does T2 support Gate 2
   passing — or is there something that still blocks it? State your verdict plainly.
   If the run exited 0 and all checks pass, say so explicitly; if anything failed,
   name it.

## Output format (print to stdout only)

- VERDICT: PASS / PASS-WITH-N / FAIL (for the T2 evidence as it stands, Run 7)
- Findings tiered M (must fix before Gate 2) / S (should fix) / N (nit), each with
  file:line or JSON-path evidence and a concrete fix suggestion.
- A short section answering questions 4, 5, 6 explicitly (parser-fix verdict,
  proposal-gas verdict, timeout verdict).
- A short section on Gate 2 readiness (question 8).
- Do not include a summary .md file, do not write anything to disk, do not print
  secrets. The Anvil test keys are test-only; do not reproduce any private key.
