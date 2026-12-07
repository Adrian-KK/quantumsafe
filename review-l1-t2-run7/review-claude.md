I didn't write or change anything, and I created no temp files: I streamed the logs with `zcat` and checked the locked tracer JS through a read-only `wsl cat`. The final plan is only on the VM, so I couldn't check claims about plan §6 R3 and judged them from the evidence files alone. All six file hashes match the coordinator's values.

---

# L1 Re-review: QuantumSafe Phase 7 T2, Run 7 (fix 5)

## VERDICT: PASS-WITH-N (0 M / 0 S / 6 N)

Run 7 exited 0 with 116 checks: 115 PASS, 1 WARN and 0 FAIL. The WARN is `locate_entrypoint_simulations`, the documented fallback to the `handleOps` BeforeExecution cutoff. All 68 journey steps pass 11/11 assertions. All fix-5 items work on the Run-7 evidence; I re-derived the key figures myself from the raw files instead of trusting the receipts. None of the nits below blocks Gate 2.

## Findings

### M (must fix before Gate 2)
None.

### S (should fix)
None. The Run-6 S-A finding is fixed (see Q6).

### N (nits)

**N-1. Half of Run-6 N-D is still open: the 500k legacy record is thin.**
- **Evidence:** `profiles["env.canonical-500k.example"].canonical500kControl.legacyExecute` has `txStatus`, `userOpSuccess` and `assertions` all missing. The raw trace is archived, but no 11-assertion set is computed from it. The run log does show `txStatus=0x1 uoSuccess=True`, which the code checks at `phase7_n2_tracer.py:2786`.
- The fix-5 receipt marks N-D "already resolved", but only the receipt-label half was done.
- **Fix:** store `txStatus` and `userOpSuccess`, and run `evaluate_tracer_output` on `leg_trace`.

**N-2. The Run-7 receipt update must use the new txHash.**
- **Evidence:** the 500k legacy userOpHash `0xd602d19a…` is deterministic and identical across runs, but the Run-7 txHash is `0x353a4455…5743`.
- The current Run-6 receipt shows `0xa3a7c175…`, and the brief's N-D text also cites that Run-6 value.
- **Fix:** take every hash from the Run-7 JSON when writing the Run-7 receipt.

**N-3. The 500k Hybrid/PQ rejection checks accept any RPC error.**
- **Evidence:** `:2808` and `:2833` only test `err is not None` and that the state is unchanged.
- Run 7 did produce the right error (`-32000 precheck … must be at most 500000`), so the evidence is fine, but the check would also pass on, say, a signature error.
- **Fix:** also require `code == -32000` and that the message contains `at most 500000`.

**N-4. The startup-dump check doesn't assert the timeout and ratio fields.**
- **Evidence:** `parse_rundler_startup_log` (`:1536-1582`) does not assert `tracer_timeout: "90s"`, `timeout_seconds: "120"`, `provider_client_timeout_seconds: 120` or `target_bundle_transaction_gas_limit_ratio: 0.5`.
- I checked the raw logs by hand: all four appear 3/3 with the locked values (log lines 83/104/108/132, 89898/89919/89923/89947, 90580/90601/90605/90629).
- The risk is low, because `start_local.py:34-48` enforces the exact profile.
- **Fix:** add these fields to the per-profile structured check.

**N-5. `load_profile_tracer_timeout` can read the profile from a second location.**
- **Evidence:** `:1304` searches `(repo, REPO_GUESS)`. If the profile file is missing under `--repo`, a copy from the script's parent checkout is used without any notice. It is not a silent default, but it is a second source.
- **Fix:** search only `repo`, or log which file was used.

**N-6. The run log shows garbled arrow characters.**
- **Evidence:** the health-check lines in `phase7-t2-run.log` and `healthCheckOutput` show `��` where the arrow should be, an encoding mismatch on Windows.
- **Fix:** write the log explicitly as UTF-8. This is cosmetic only.

## Q1 — Is the Run-7 tracer evidence genuine?

**(a) Real tracer structure, now archived for every step.**
- Both modes of both profiles have exactly 17/17 `rawTracerReturns`, 68 in total, each with `rawTracerArchivePolicy: "all-steps (17/17 per mode, 34/34 per profile)"`.
- Each entry's `userOpHash` and `txHash` equal those of its step record.
- Every `rawTracerOutput` has `callsFromEntryPoint[{topLevelMethodSig 0x19822f7c, access, opcodes, extCodeAccessInfo, contractInfo}]`, plus `calls`, `keccak`, `logs`, `expectedStorage` and `debug`.

**Spot-check of a step that had no raw trace in Run 6 (default / A.hybridGuardian1):**
- The opcode profile is what pure-Solidity ML-DSA verification looks like: `MLOAD` 55,799, `MSTORE` 26,953, `XOR` 15,705, `MULMOD` 12,628, `ADDMOD` 1,024, `MOD` 2,048.
- It has 2 `STATICCALL`s (ecrecover 0x01 and the MLDSAValidator), 4 `EXTCODESIZE`, 5 `EXTCODECOPY` and 5 `SLOAD`.
- `contractInfo` shows: validator 14,244 B (header `0x6103c0`), derived A 12,289 B (header `0x006b74`), derived T 3,137 B (header `0x0010c9`).
- `access` shows only the sender, with 5 reads and 0 writes.

Opcode statistics at this level cannot be hand-written plausibly. The tracer JS is hash-checked before the run (`e8dcd6be…`, which I re-hashed in WSL and which matches), and so is the binary.

**(b) Labels.**
- All 68 raw returns carry `source: "harness replay of the locked Rundler tracer (Anvil debug_traceCall with locked Rundler validationTracerV0_7.js)"`, and the 3 control/500k records carry `traceSource` with the same text.
- I found no phrase anywhere in the JSON presenting the replays as Rundler's own simulation output.
- Rundler's own verdicts appear separately: as RPC errors, as inclusions, and as the "Bundle proposal" and "Selected bundle" log lines.

**(c) The assertions are backed by the trace. I recomputed all 68 independently:**
- I derived S and G myself with the repo's keccak, after checking it against the known keccak of the empty string.
- Result: zero banned, creation, transient or BALANCE opcodes; `GAS` count 0; no external storage reads or writes; no reads of the G slots.
- Sender read offsets: Legacy {0,1} (16 steps), Hybrid {0..4} (36 steps), PQ {1..4} with S+0 skipped (16 steps).
- `contractInfo` contains 12,289, 3,137 and 14,244 B on all 52 Hybrid/PQ steps, and no zero-length entry on any step.
- Recorded `assertions` match: 11 per step, all passing. **Issues found: none.**

**(d) No masquerading tracers.**
- `--unsafe` appears 0 times in the logs. The only `--unsafe` string in the script is the detector at `:1541`.
- There is no `callTracer`/`prestateTracer`, Foundry trace or Alto safe-mode=false. Every `debug_traceCall` passes the locked JS (`:1926-1946`).

## Q2 — ERC-7562 rule mapping (spot-checks)

**OP-062, the new N-B check, is now real and correct.**
- `ERC7562_ALLOWED_PRECOMPILES_OP062 = frozenset(range(1,18)) | {0x100}` (`:228`) is checked against every `calls[].to` within `0x0000..0xFFFF` (`:1142-1146`). Any hit outside the set fails the assertion (`:1149`, `:1154`).
- The set matches the locked tracer byte for byte: the JS contains `return s>0&&s<18||s==256`.
- It is enforced on every step. Live hits: 52 calls to 0x01, all in Legacy or Hybrid steps; 0 disallowed; 0 calls to 0x01 in PQ steps.
- The new check name `no_unauthorized_value_calls_allowed_precompiles_and_pq_excludes_ecrecover` and the rule `OP-061/OP-062 + project PQ-no-ecrecover` describe exactly what is checked.
- **Limitation:** there is no live negative case for OP-062. It is only covered by agy's unit test (0x12 and 0x00 fail), which I could not rerun.

**OP-012 is correct.**
- The locked JS counts `GAS` only when the next opcode is not a call (`this.lastOp==="GAS"&&!t.has(o)`), so `opcodes.GAS == 0` is the right test. All 68 steps show 0.

**OP-020 is correct, and the N-C headline is honest.**
- The locked JS only ever sets `this.currentLevel.oog=true`; it never writes false. So an absent `oog` is positive evidence of no out-of-gas.
- The verdict is now `pass (absent => no OOG per tracer semantics)` (`:187`, `:907`, `:919`).
- The level-count sub-verdict honestly stays "not-applicable (handleOps cutoff…)", and the assertion's real pass condition (`:915`) is substantive.
- "11/11" is consistent across the JSON, the run log and the check summary.

**STO-010 / STO-021 / STO-031..033 and OP-041/042:** correct and stricter than the rules require. Verified by my recompute above.

**COD-010:** the name `codehash_identical_pre_submit_vs_inclusion_block`, the label "harness proxy" and the note describe exactly what is compared: `eth_getCode` hashes for 4 addresses, pre-submit versus inclusion block. It is not Rundler's internal first-simulation-versus-recheck comparison, and doesn't claim to be.

**Overall:** no mapping is wrong or overstated. The only vacuous part is OP-020's level-count sub-check, and it is labelled as such.

## Q3 — Anti-fake-green controls

**(a) Control B genuinely isolates OP-041 in Rundler's own tracer.**
- The probe's trace shows validation would otherwise succeed: a single `EXTCODESIZE`, then `RETURN` with data `0x00…00`, no `REVERT`, an empty `access`, and no other calls.
- The only violation is `contractInfo[0x9aD4…C954] = {length 0, opcode EXTCODESIZE}`.
- Rundler answers -32502, "account tried to access code at … but that address is not a contract". That is the tracer-driven code-access violation, not a revert, precheck or signature failure.
- Control A is a different path: an on-chain revert (AA23 `0xbc31e535`) with no empty-code probe.

**(b) Security negatives.**
- The errors are exact: AA24 -32507 "Invalid account signature"; AA22 -32500 "expired…validUntil 1970-01-01 00:00:01"; AA23 old policyEpoch -32500 revertData `0x8bc3962b` (submitted 0 versus on-chain 1); AA23 PQ downgrade -32500 `0x8bc3962b` (on-chain mode 3 versus submitted 1).
- All 6 rejection records (2 OP-041 controls + 4 negatives) hold real `stateBefore` and `stateAfter` snapshots, each with nonce, deposit, balance and the S and G slots, and they are equal.

**(c) 500k profile.**
- Legacy op included; Hybrid and PQ rejected with -32000 "verificationGasLimit is 3500000 but must be at most 500000".
- That is the correct expected outcome for LIM-060, not a tracer gap. The ML-DSA gas need is shown by the 52 Hybrid/PQ inclusions in the default and adr009 profiles. The receipt note says so.
- See N-3 about how loosely the rejection is asserted.

**(d) Alto.** Recorded as `not-run`, with 4 concrete missing prerequisites. That is honest, and I found nothing else claimed that was not actually run.

## Q4 — Parser fix (M2) and N-G binary check: verified

Raw Run-7 logs (177,054 lines, colour codes stripped):

| String | Count |
| --- | ---: |
| `unsafe_mode: false` | 3 (lines 101 / 89916 / 90598) |
| `enable_unsafe_fallback: false` | 3 (lines 109 / 89924 / 90606) |
| `unsafe: true` | 0 |
| `unsafe=true` | 0 |
| `unsafe_mode: true` | 0 |
| `enable_unsafe_fallback: true` | 0 |
| `--unsafe` | 0 |
| Any line containing "unsafe" (case-insensitive) | 6 (exactly the six above) |

**Parser code (`:1482-1483`, `:1536-1554`):**
- Colour codes are stripped first, and the patterns are anchored to the start of a line, case-insensitive.
- Each field must appear exactly once and be `false`, and `--unsafe` must be absent. A missing field gives 0 matches and therefore FAIL.
- **Verdict:** still correct for all 3 profiles, and the discipline holds. The only residual is a one-line struct dump, which would fail closed (FAIL), not pass falsely.

**N-G:**
- The raw logs contain `Resolved RUNDLER_BIN: /root/rundler/target/release/rundler` and `Resolved RUNDLER_BIN_SHA256: c9cfd5f3…f28af255`, each exactly once per profile (lines 3/4, 89818/89819, 90500/90501).
- `start_local.py:162-170` resolves the path with `strict=True`, hashes it, prints both lines, then launches that same resolved path.
- `parse_resolved_rundler_binary_log` (`:1514-1533`) requires exactly one of each, with the exact locked path and hash. It produced the `rundler_startup_log_resolved_binary_*` PASS check for all 3 profiles.
- `start_local.py:104-105` still supports overrides; the refusal lives in the script (`:1291-1298`).
- This closes the WSL-side gap.

## Q5 — Proposal gas and exact-hash pairing (M1 / N-E): verified

**Raw logs:**
- 69 `Bundle proposal after gas limit` lines and 69 `Selected bundle` lines.
- I sliced each profile using `rundlerLogArchive.profileOffsets`. In every profile the lines strictly alternate proposal → Selected bundle, and every proposal has 1 op with exactly 1 `(sender, hash)` pair.

| Profile | Pairs | Duplicate hashes | Mismatches vs JSON | Max proposal gas |
| --- | ---: | ---: | ---: | ---: |
| default | 34 | 0 | 0 | 8,209,027 |
| adr009 | 34 | 0 | 0 | 8,209,027 |
| 500k | 1 | 0 | 0 | 790,370 |

- The maximum is ModeA.hybridMLDSARotate in both default and adr009. The margin is 8,388,608 − 8,209,027 = 179,581 gas, i.e. 2.14%.
- Every included op in the JSON has `rundlerProposalGasLimit`, `outerTxGasLimit`, `proposalMatched: true` and `rundlerProposalMatchedOpHash == userOpHash`. The summaries show `pairingMethod: exact_op_hash_via_selected_bundle`, 69/69 matched, 0 orphans, 0 unknown hashes.

**Is the pairing sound?** Yes.
- userOpHashes repeat across profiles because the fixture is deterministic (`0xd602d19a…` appears in every profile). Pairing is done per profile log, so this is safe.
- Within a profile:
  - a duplicate hash is rejected (`:1692`);
  - reordered lines are rejected (`:1696`);
  - a proposal with no following Selected bundle line is left unpaired, which breaks `count_exact` and `no_orphans`;
  - a Selected bundle line with no proposal is counted as an orphan and fails;
  - a hash with no matching op is rejected as unknown (`:1670`).
- The timestamp-window check is kept on top.
- I see no path where a proposal could be paired with the wrong op and still pass.

**Verdict:** the corrected Gate-2 answer stands. At ratio 0.5, a UserOp that verifies ML-DSA twice fits as a single-op bundle with about 2.1% margin. That margin depends on the fixture's signed `callGasLimit=4,500,000`, as `GATE2_BUILDER_RATIO_NOTE` says. No sign of tuning: the ratio is 0.5 and the target 8,388,608 in all 3 startup dumps.

## Q6 — Timeout scheme A and the S-A wait fix: verified

**Settings:**
- `TRACER_TIMEOUT=90s` in all 3 env files (line 7), in `start_local.py:43`, in `EXPECTED_TRACER_TIMEOUT` (`:182`), and `tracer_timeout: "90s"` in all 3 dumps.
- Provider and RPC timeouts are 120 in the env files and the dumps. The script's HTTP timeout is 150.0 (`:185`).
- No hard-coded `"60s"` remains at any trace call site. The only one left is in the embedded Run-5 test fixture (`:3044`). `run_js_debug_trace_call` refuses a missing or empty timeout (`:1915`).

**S-A (the receipt wait):**
- `wait_userop_receipt(userop_hash, tracer_timeout)` (`:705-717`) has no default. It derives its limit as `parse_duration_seconds(tracer_timeout) + 60`, which is 150.0.
- It is a polling loop (0.25s sleep, a separate request each time).
- Both call sites (`:2245`, `:2781`) pass the profile value.
- The JSON records `waitUseropReceiptTimeoutSeconds: 150.0` for every profile.

**Run-7 margins:**

| Limit | Observed max | Where | Headroom |
| --- | ---: | --- | --- |
| Tracer 90s, script trace | 57.44s | ModeB.pqMLDSARotate | 1.57× |
| Tracer 90s, Rundler submit | 46.31s | — | 1.94× |
| Receipt wait 150s, post-submit wait | 47.52s | adr009 / A.pqExecute | ~102s slack |

- Nothing collides, and 90s is the binding per-trace limit. The README claim is now true.
- A small wording point: "wait ≤ HTTP" isn't a real nesting rule, since a single poll could overrun the deadline by up to one request timeout. That has no practical effect.

**N-F:** I found zero stale figures (55.27, 52.17, 1.63, 52.8, 60.7) in `bundler/README.md`. The Run-7 figures 57.44s, 46.31s and ~1.57× are at `:31` and `:52`.

**Would I choose differently?** No. 90s is still the right choice.

## Q7 — Other fixes

| Item | Status |
| --- | --- |
| S-A, N-A, N-B, N-C, N-E, N-F, N-G | Fixed (see Q1–Q6) |
| N-H | Fixed. `:1301-1327` raises on a missing or empty value, on a bad format and on a missing file. A test exists (`n_h_missing_tracer_timeout_fails_loudly`, `:3160-3200`, temporary profiles that are missing / empty / nonexistent), but it only runs under `--check-only`. Agy reports it passing on the VM against this same script hash (`30d43ba9…`); I did not rerun it. Minor residual in N-5. |
| S2, S3, S4 | In place (labels, override refusal, COD-010 rename) |
| S5 / N-I | Tracked in commit `a6f3ae5`. The Run-7 changes are uncommitted, as expected before review. |
| N1 | Banned-opcode list at `:217-221` (no non-opcodes) |
| N2 | Not-applicable labels in place (`pqSkippedS0`) |
| N3, N6 | `rundlerEstimateNote` and `zeroSideEffectsNote` present |
| N5 | Binary resolution deduplicated |
| T1 N-1/N-2/N-3 | Citations in the README, env overrides in `start_local.py:104-105`, key-to-address pairing at `:124` |
| N-D | Receipt label correct for Run 6; the JSON half is still open (N-1) |
| N-J | Receipt note present |

## Q8 — Gate 2 readiness

Run 7 exited 0 with 116 checks: 115 PASS, 1 WARN (the documented fallback) and 0 FAIL. All 68 journey steps pass 11/11.

The evidence is a genuine measurement with the real, hash-locked Rundler binary and its ERC-7562 tracer, in safe mode:
- My own recomputation of all 68 raw traces agrees with the recorded assertions.
- The OP-041 control shows the same tracer rejecting an isolated violation.
- The security negatives give exact errors with no side effects.
- The 500k profile behaves as specified.
- The builder-ratio answer holds up against the raw logs with exact-hash pairing: 0.5 includes a double-ML-DSA UserOp with 2.14% margin.

**T2 supports Gate 2 passing.** Nothing blocks it. Two conditions:
- Update the receipt from the Run-7 files, with the new 500k txHash `0x353a4455…` (N-2), then commit the Run-7 evidence.
- User acceptance is still required.
