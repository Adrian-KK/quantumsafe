# Phase 8 · Bundler selection and signed gas limits

**Recommendation (a) · Keep the 0.5 ratio.** For ML-DSA guardian configuration and PQ rotation, sign 2,900,000 verification and 3,200,000 call gas with preVerificationGas (PVG) unchanged at 275,000. Across the paired A/B trials, the smallest measured spare capacity was 6.24% and the narrowest corrected selection margin was **+2,080,032 gas**. This is the smallest common passing pair on the tested grid. Adopted 2026-12-14 at the more conservative 3,000,000 verification / 3,300,000 call pair (L2 review margin) in the CLI default gas budget for guardian/rotate operations; ratio stays 0.5. Scope: no paymaster/initCode/aggregator, EntryPoint v0.7, Prague gas schedule — re-measure if any change. The CLI signs fixed budgets and never overwrites them with bundler estimates, so estimate values cannot undo the tightening.

## Decision

- **(a) Tighten both limits.** This preserves the target and passed the per-frame and aggregate checks below. The sample covers fresh local accounts, so remeasure for other validators, calldata and chain settings.
- **(b) Keep signed limits.** 0.55 is the smallest tested ratio with every single proposal inside target and no extra transactions for either mixed batch versus control. It raises the target from 13.981% to 15.379% of a block. Mixed proposals can still cross this soft target.
- **(c) Accept the crossings.** All 200 control operations mined successfully. The smallest gap between an outer limit and the builder hard cap was 5,933,533 gas. This is viable for inclusion on this setup, but leaves 40 single proposals over target and can defer other senders. Prefer (a) when target compliance matters.

## Reproduction and distribution

Each of five fresh accounts per storage mode completed the CLI demo, including three guardians, key rotation and four negative controls. The CLI and [T5 archive](archive/phase7/bundler-gas-comparison.json) both sign 4,000,000 verification and 4,500,000 call gas on the dual-proof path. The brief's 3,500,000 verification value is a sweep point. Each estimate omits only the three gas fields, as in T5. This changes the simulated hash. The original signed operation is submitted unchanged.

All 40 dual-proof controls exceeded the raw target by at least 318,787 gas. Every other stage stayed inside it. The peak was Mode B, round 3, guardian-1 at 8,708,487 raw and 8,729,487 corrected. Against 8,388,608 the margins were **-319,879 raw** and **-340,879 corrected**. Even the signed verification and call limits alone sum to 8,500,000, above target. The repeated crossings are structural.

![Distribution of corrected proposals against target](archive/phase8/distribution.svg)

The table pools both modes. The [summary archive](archive/phase8/summary.json) also gives per-mode min, median and max for all three limits and estimates, both proposals, frame usage, outer gas, receipt and UserOp usage, and unused transaction gas.

| Stage | Raw proposal · min / median / max | Corrected maximum | Lowest corrected margin |
| --- | ---: | ---: | ---: |
| `send-legacy` | 690,334 / 690,370 / 690,370 | 711,370 | 7,677,238 |
| `register/A` | 7,061,489 / 7,061,543 / 7,061,561 | 7,082,561 | 1,306,047 |
| `register/T` | 7,061,489 / 7,061,543 / 7,061,561 | 7,082,561 | 1,306,047 |
| `register` | 5,068,959 / 5,069,079 / 5,069,163 | 5,090,163 | 3,298,445 |
| `prepare/guardian-0/A` | 7,061,477 / 7,061,525 / 7,061,561 | 7,082,561 | 1,306,047 |
| `prepare/guardian-0/T` | 7,061,465 / 7,061,525 / 7,061,561 | 7,082,561 | 1,306,047 |
| `prepare/guardian-1/A` | 7,061,465 / 7,061,543 / 7,061,585 | 7,082,585 | 1,306,023 |
| `prepare/guardian-1/T` | 7,061,465 / 7,061,549 / 7,061,597 | 7,082,597 | 1,306,011 |
| `prepare/guardian-2/A` | 7,061,489 / 7,061,531 / 7,061,573 | 7,082,573 | 1,306,035 |
| `prepare/guardian-2/T` | 7,061,489 / 7,061,537 / 7,061,573 | 7,082,573 | 1,306,035 |
| `prepare/rotation/A` | 7,061,453 / 7,061,543 / 7,061,573 | 7,082,573 | 1,306,035 |
| `prepare/rotation/T` | 7,061,465 / 7,061,543 / 7,061,573 | 7,082,573 | 1,306,035 |
| `migrate-hybrid` | 5,047,815 / 5,047,887 / 5,048,055 | 5,069,055 | 3,319,553 |
| `send-hybrid` | 4,329,778 / 4,329,982 / 4,330,066 | 4,351,066 | 4,037,542 |
| `guardian-0` | 8,707,827 / 8,708,157 / 8,708,223 | 8,729,223 | -340,615 |
| `guardian-1` | 8,707,923 / 8,708,241 / 8,708,487 | 8,729,487 | -340,879 |
| `guardian-2` | 8,708,055 / 8,708,241 / 8,708,355 | 8,729,355 | -340,747 |
| `migrate-pq` | 4,331,014 / 4,331,284 / 4,331,386 | 4,352,386 | 4,036,222 |
| `send-pq` | 4,328,638 / 4,328,776 / 4,328,902 | 4,349,902 | 4,038,706 |
| `rotate` | 8,707,395 / 8,707,605 / 8,707,779 | 8,728,779 | -340,171 |

The raw value comes from Rundler’s pre-buffer gas-limit log. The T6 comparison adds 21,000 intrinsic gas once per transaction. Margin is target minus proposal on the indicated basis. The outer limit is the buffered transaction gas field. Unused transaction gas is outer limit minus receipt gasUsed. EntryPoint actualGasUsed is separate UserOp accounting that includes PVG and can exceed charged transaction gas.

## Signed-limit sweep

![Independent call and verification sweeps](archive/phase8/limits.svg)

Each row tests both operations with fresh keys. The control above supplies the starting pair. The two axes are reduced independently, then tested together near observed use in 100,000-gas increments. Mode A screens the grid and Mode B checks the boundary. The tests use first-slot guardian configuration and first PQ rotation. Anvil handleOps transactions establish prerequisite state outside measurement. Each measured attempt is freshly signed, traced by debug_traceCall and sent to Rundler. An admitted call can still fail execution. Rejected submissions have no proposal.

A pass requires successful inclusion, nonnegative corrected margin, and at least 5% over each measured account frame and over actualGasUsed using all three signed fields together. Spare is the minimum of those three limit / usage ratios minus one. Both frame limits must also exceed the respective worst control frames by at least 5% (2,731,044 verification, 2,962,908 execution). These are EntryPoint-to-account callTracer frames. They exclude EntryPoint work outside the account. Estimates are reported separately and can exceed the chosen limits.

| Mode | Verification | Call | Guardian · raw / margin / spare | Rotate · raw / margin / spare | Pass |
| --- | ---: | ---: | ---: | ---: | ---: |
| A | 4,000,000 | 4,000,000 | 8,200,178 / 167,430 / 38.36% | 8,199,470 / 168,138 / 35.12% | yes |
| A | 4,000,000 | 3,500,000 | 7,692,170 / 675,438 / 23.24% | 7,691,630 / 675,978 / 18.19% | yes |
| A | 4,000,000 | 3,000,000 | 7,184,233 / 1,183,375 / 5.61% | 7,183,693 / 1,183,915 / 1.26% | no |
| A | 3,500,000 | 4,500,000 | 8,208,379 / 159,229 / 28.27% | 8,207,443 / 160,165 / 28.55% | yes |
| A | 3,000,000 | 4,500,000 | 7,708,007 / 659,601 / 10.04% | 7,707,563 / 660,045 / 10.17% | yes |
| A | 2,900,000 | 3,200,000 | 6,287,576 / 2,080,032 / 6.35% | 6,286,892 / 2,080,716 / 6.24% | yes |
| B | 2,900,000 | 3,200,000 | 6,287,492 / 2,080,116 / 6.44% | 6,286,736 / 2,080,872 / 6.51% | yes |
| A | 2,900,000 | 3,100,000 | 6,186,025 / 2,181,583 / 6.30% | 6,185,029 / 2,182,579 / 4.75% | no |
| A | 2,900,000 | 3,000,000 | 6,084,389 / 2,283,219 / 4.99% | 6,083,585 / 2,284,023 / 1.32% | no |
| B | 2,900,000 | 3,000,000 | 6,084,617 / 2,282,991 / 4.94% | 6,083,765 / 2,283,843 / 6.52% | no |
| A | 2,900,000 | 2,900,000 | 5,982,670 / 2,384,938 / 2.07% | 5,982,070 / 2,385,538 / OOG | no |
| A | 2,900,000 | 2,800,000 | 5,881,179 / 2,486,429 / OOG | 5,880,579 / 2,487,029 / OOG | no |
| A | 2,900,000 | 2,600,000 | 5,678,016 / 2,689,592 / execution reverted | 5,677,284 / 2,690,324 / execution reverted | no |
| A | 2,800,000 | 4,500,000 | 7,508,343 / 859,265 / 2.52% | 7,507,467 / 860,141 / 2.92% | no |
| A | 2,700,000 | 3,200,000 | AA23 reverted (no proposal) | AA23 reverted (no proposal) | no |
| A | 2,600,000 | 4,500,000 | AA23 reverted (no proposal) | AA23 reverted (no proposal) | no |

Rounding the two control frame maxima up after applying the safety factor gives 2,900,000 and 3,200,000 gas on this grid. At 2,700,000 verification gas the guardian was rejected with AA23. Its replay shows a nested out-of-gas failure. At 2,800,000 call gas the guardian was included but ran out of gas (OOG) during execution. Generic reverts retain their observed labels.

In a separate Mode A replay at ratio 0.5 with the proposed limits, the guardian and one transfer shared one transaction. The guardian and two transfers also shared one transaction. Corrected proposals were 6,998,982 and 7,689,208 gas respectively. These trials are excluded from the unchanged-limit comparison.

## Ratio tiers and mixed selection

![Selection targets and mixed inclusion by ratio](archive/phase8/ratios.svg)

The control reuses all baseline rounds. Each higher tier repeats the same full stage list once per mode with unchanged limits. The selection target uses the floor of ratio × 16,777,216. The builder hard cap stays at 15,099,494 gas. Block shares use Anvil’s 60,000,000 gas limit.

| Ratio | Target | Block share | Singles over / total | Worst margin | Min cap gap · single | Min cap gap · mixed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.5 | 8,388,608 | 13.981% | 40 / 200 | -340,879 | 5,933,533 | 5,933,697 |
| 0.55 | 9,227,468 | 15.379% | 0 / 40 | 497,897 | 5,933,445 | 5,208,657 |
| 0.6 | 10,066,329 | 16.777% | 0 / 40 | 1,336,986 | 5,933,684 | 4,484,096 |
| 0.75 | 12,582,912 | 20.972% | 0 / 40 | 3,853,617 | 5,933,735 | 4,484,059 |

| Ratio | Queued | Selected per tx | First candidate gas | Outer limits | Outer % of block | Charged % of block |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.5 | 2 | 1 + 1 | 9,398,509 | 9,165,595 / 746,938 | 15.276 / 1.245 | 9.566 / 0.209 |
| 0.5 | 3 | 1 + 2 | 10,089,035 | 9,165,797 / 1,471,789 | 15.276 / 2.453 | 9.573 / 0.331 |
| 0.55 | 2 | 2 | 9,398,845 | 9,890,837 | 16.485 | 9.727 |
| 0.55 | 3 | 2 + 1 | 10,089,179 | 9,890,799 / 746,938 | 16.485 / 1.245 | 9.699 / 0.209 |
| 0.6 | 2 | 2 | 9,398,569 | 9,890,547 | 16.484 | 9.721 |
| 0.6 | 3 | 3 | 10,088,903 | 10,615,398 | 17.692 | 9.84 |
| 0.75 | 2 | 2 | 9,398,713 | 9,890,698 | 16.484 | 9.725 |
| 0.75 | 3 | 3 | 10,088,939 | 10,615,435 | 17.692 | 9.845 |

The smallest tier that packed both batches in one transaction each was 0.6. Its three-operation proposal still exceeded the corrected target by 43,574 gas. Requiring both complete batches to fit the corrected target raises that threshold to 0.75. These are stricter criteria than avoiding degradation versus the control.

For each ratio, a separate loopback-only builder in manual mode queued a Hybrid guardian at a higher tip ahead of one or two legacy transfers from distinct accounts. All submissions were admitted before the build. A split records deferral to a later transaction. Every selected hash was matched in order to EntryPoint events, with the Bundler receipt cross-checked against Anvil. Percentages show reserved outer gas and charged receipt gas per transaction.

Rundler logs candidate gas before final selection. When only a subset is selected, the archive keeps candidate gas separately and leaves the selected subset’s proposal and margins null. It never attributes a full candidate total to a subset or infers a proposal from an outer limit. The first two manual control attempts failed a strict count check on this split. Both remain archived and excluded from aggregates. The subsequent control run reconciled all selected hashes.

## Same transfer, storage and signing

Each send transfers one wei to the same destination with 324 bytes of account callData. The tables give medians across fresh rounds. Nonces, policy state, fees charged for validation and signed budgets vary by path.

| Mode / EXECUTE | ECDSA + ML-DSA (B) | Envelope (B) | Outer (B) | PVG signed / estimated | Floor | Tx gas used | UserOp gas used |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A / legacy | 65 + 0 | 448 | 1,348 | 100,000 / 51,900 | 39,220 | 150,632 | 223,982 |
| A / pq | 0 + 2420 | 2,784 | 3,684 | 275,000 / 119,578 | 134,460 | 2,836,764 | 3,048,252 |
| A / hybrid | 65 + 2420 | 2,880 | 3,780 | 275,000 / 123,401 | 137,610 | 2,845,531 | 3,055,673 |
| B / legacy | 65 + 0 | 448 | 1,348 | 100,000 / 51,900 | 39,250 | 150,632 | 223,950 |
| B / pq | 0 + 2420 | 2,784 | 3,684 | 275,000 / 119,578 | 134,580 | 2,836,595 | 3,047,963 |
| B / hybrid | 65 + 2420 | 2,880 | 3,780 | 275,000 / 123,401 | 137,490 | 2,843,852 | 3,054,042 |

The ML-DSA signature is fixed at 2,420 bytes. Both deployed modes use verifyRegistered with precomputed data. The EXECUTE envelopes contain **zero public-key bytes** in both modes. REGISTER, guardian configuration and rotation carry 1,312 key bytes in both. Mode B minus A estimated PVG medians are legacy 0, pq 0, hybrid 0. Signed PVG and outer byte deltas are zero. Byte composition and fresh keys can change the estimates.

The specification’s B-only key is a counterfactual for this implementation. Appending 1,312 unframed key bytes would add 5,248–20,992 ordinary calldata gas or 13,120–52,480 to the floor, depending on zero bytes. These bounds exclude ABI framing and are not measured PVG deltas.

For the mined handleOps input the EIP-7623 floor is 21,000 + 10 × (zero bytes + 4 × nonzero bytes). Control floors spanned 39,160–288,920 gas. The smallest gap between a receipt and its corresponding floor was 111,382 gas. The additional floor charge was zero throughout. The receipt column shows actual charges in gas.

The local debug service wraps ML-DSA from fips204. [Loopback signing samples](archive/phase8/sign.json) time 120 sequential SDK signUserOp calls with distinct hashes after 5 warm-ups. Nearest-rank **p50 1426.608 ms** and **p95 1492.596 ms** include local HTTP and SDK processing. These timings do not measure network throughput.

## Reproduce and verify

2026-12-14 UTC · Anvil v1.5.1 Prague, Rundler 0.11.0 (ea3deb99), Node v26.14.0. The [T1 prerequisites](../bundler/README.md) and [CLI artifacts](../apps/cli/README.md) must already exist. Each chain run records its ADR-009 parameters, ports, versions and binary hashes. The T1 launcher verifies the fixture and chain. The harness verifies the T5 Rundler hash, recomputes the submitted operation hash and checks transaction identity, status, actualGasUsed and receipt gas against Anvil.

Use Windows Node from the checkout root in a disposable copy. Each command writes its own result file. The last argument offsets the three local ports for isolated concurrent runs. Zero works sequentially. The two excluded historical failures are retained in the archive. Regenerate the report with the same outcome conditions, or use the final command alone to verify the archived report and figures offline.

```powershell
node scripts/phase8_benchmark.mjs control A 1 0.5 0
node scripts/phase8_benchmark.mjs control A 2 0.5 0
node scripts/phase8_benchmark.mjs control A 3 0.5 0
node scripts/phase8_benchmark.mjs control A 4 0.5 0
node scripts/phase8_benchmark.mjs control A 5 0.5 0
node scripts/phase8_benchmark.mjs control B 1 0.5 0
node scripts/phase8_benchmark.mjs control B 2 0.5 0
node scripts/phase8_benchmark.mjs control B 3 0.5 0
node scripts/phase8_benchmark.mjs control B 4 0.5 0
node scripts/phase8_benchmark.mjs control B 5 0.5 0
node scripts/phase8_benchmark.mjs mixed A 1 0.55 0
node scripts/phase8_benchmark.mjs mixed A 1 0.6 0
node scripts/phase8_benchmark.mjs mixed A 1 0.75 0
node scripts/phase8_benchmark.mjs mixed A 3 0.5 0
node scripts/phase8_benchmark.mjs sweep A 1 0.5 0
node scripts/phase8_benchmark.mjs sweep A 10 0.5 0
node scripts/phase8_benchmark.mjs sweep A 11 0.5 0
node scripts/phase8_benchmark.mjs sweep A 12 0.5 0
node scripts/phase8_benchmark.mjs sweep A 13 0.5 0
node scripts/phase8_benchmark.mjs sweep A 14 0.5 0
node scripts/phase8_benchmark.mjs sweep A 2 0.5 0
node scripts/phase8_benchmark.mjs sweep A 3 0.5 0
node scripts/phase8_benchmark.mjs sweep A 4 0.5 0
node scripts/phase8_benchmark.mjs sweep A 5 0.5 0
node scripts/phase8_benchmark.mjs sweep A 6 0.5 0
node scripts/phase8_benchmark.mjs sweep A 7 0.5 0
node scripts/phase8_benchmark.mjs sweep A 8 0.5 0
node scripts/phase8_benchmark.mjs sweep A 9 0.5 0
node scripts/phase8_benchmark.mjs sweep B 10 0.5 0
node scripts/phase8_benchmark.mjs sweep B 8 0.5 0
node scripts/phase8_benchmark.mjs tier A 1 0.55 0
node scripts/phase8_benchmark.mjs tier A 1 0.6 0
node scripts/phase8_benchmark.mjs tier A 1 0.75 0
node scripts/phase8_benchmark.mjs tier B 1 0.55 0
node scripts/phase8_benchmark.mjs tier B 1 0.6 0
node scripts/phase8_benchmark.mjs tier B 1 0.75 0
node scripts/phase8_benchmark.mjs tuned A 1 0.5 0
node scripts/phase8_benchmark.sign.mjs
node scripts/phase8_benchmark.report.mjs
node scripts/phase8_benchmark.report.mjs --check
```
