# Phase 7 local Bundler

Rundler `0.11.0` (`ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd`) is the primary self-hosted Bundler. Alto `0.0.21` (`2fef849bce646e8139846d5ff0cc0c5b4612db7f`) is the cross-check and the fallback under Phase 7 Decision 2. T0 confirmed that Anvil 1.5.1 runs the Geth-style JavaScript tracer, so both lanes share the same local chain. Wallet design was shelved on 2026-12-06 at 11:49 and `apps/web/` stays empty.

## Start and check Rundler

- Use WSL Ubuntu as root from the repository root (`/mnt/d/Codex/quantumsafe-phase4`). The launcher uses Python 3 and the existing Anvil 1.5.1 binary at `/root/.foundry/bin/anvil` (commit `b0a9dd9c`). It starts Prague with `--gas-limit 60000000 --chain-id 31337` and binds to `127.0.0.1:8545`.
- Make sure `contracts/cache/phase2-entrypoint.json` is available from the locked contract fixture exporter. The launcher verifies the fixture file's SHA-256, installs the EntryPoint v0.7 and SenderCreator bytecode and the guard slot, and reads all three back from Anvil.
- Use the locked WSL Rundler binary at `/root/rundler/target/release/rundler` verified by the build receipt. From Windows, its CLI is available with `wsl -d Ubuntu -u root -e /root/rundler/target/release/rundler --help`. The launcher binds the JSON-RPC and metrics listeners to `127.0.0.1` on ports `3000` and `8080`.
- Use a fresh local ECDSA test wallet. The launcher funds `DEV_SIGNER_ADDRESS` on the new Anvil chain and supplies `SIGNER_PRIVATE_KEYS` only to the Rundler process environment. Keep the local `quantumsafe-mldsa` signing service available for the UserOperation flows. The startup check itself needs only Anvil and Rundler. This setup uses disposable chain state and test funds.

Run the following from the repository root **inside WSL**. The existing Cast binary generates a disposable key and address in memory.

```bash
python3 -B -c '
import json, os, subprocess, sys
wallet = json.loads(subprocess.check_output(["/root/.foundry/bin/cast", "wallet", "new", "--json"]))[0]
os.environ.update(SIGNER_PRIVATE_KEYS=wallet["private_key"], DEV_SIGNER_ADDRESS=wallet["address"])
os.execvp("python3", ["python3", "-B", "bundler/rundler/start_local.py", *sys.argv[1:]])
' --profile env.default.example
```

The launcher waits for `GET /health` to return HTTP 200 with JSON `"ok"` and checks that `eth_supportedEntryPoints` lists exactly `0x0000000071727De22E5E9d8BAf0edAc6f37da032`. Press Ctrl+C to stop both processes. Append `--check-only` to stop automatically after the check. To check a running stack independently, run `python3 -B bundler/rundler/health_check.py` in WSL.

| Profile | `MAX_VERIFICATION_GAS` | Use |
| --- | ---: | --- |
| `env.canonical-500k.example` | `500000` | Canonical public-pool ceiling control on the local chain. |
| `env.default.example` | `5000000` | Rundler default and Phase 6 comparison baseline. |
| `env.adr009.example` | `8000000` | ADR-009 private-pool headroom for higher verification costs. |

All three profiles lock `TARGET_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO=0.5` per Phase 6. Measure with that ratio before proposing any tuning. `TRACER_TIMEOUT=60s` extends the time limit for the JavaScript tracer and preserves all ERC-7562 validation rules. The startup check establishes RPC readiness and EntryPoint routing. T2 covers runtime admission, tracer evidence, and revalidation.

## Parameter sources

`R` denotes the Rundler tree in `n2-sources/rundler.tar.gz` and `A` the Alto tree in `n2-sources/alto.tar.gz`. Both archive hashes match the recorded T0 source pins in [preflight.json](../docs/archive/phase7/preflight.json). [ADR-009] and the [Phase 6 gas verdict] establish the policy and gas limits. The final plan records the exact local values where those two sources specify the policy only.

| Rundler field | Value and policy source | Locked CLI or chain spec source and type |
| --- | --- | --- |
| `id` | `31337` matches the local Anvil chain under the [ADR-009] local-chain policy. Exact ID from plan §2 T1 and T0. | `R/bin/rundler/src/cli/chain_spec.rs:79–88`, `R/crates/types/src/chain.rs:40` (`u64`). |
| `block_gas_limit` | `60000000`, [ADR-009] lines 15–20. | `R/bin/rundler/src/cli/chain_spec.rs:68–88`, `R/crates/types/src/chain.rs:63` (`u64`). |
| `transaction_gas_limit` | `16777216`, [ADR-009] lines 14–20 and [Phase 6 gas verdict] `caps.transactionCap`. | `R/bin/rundler/src/cli/chain_spec.rs:68–88`, `R/crates/types/src/chain.rs:65` (`u64`). |
| `eip7623_enabled` | `true` for the [ADR-009] target-fork gas model. Explicit setting in plan §1 Decision 3. | `R/bin/rundler/src/cli/chain_spec.rs:68–88`, `R/crates/types/src/chain.rs:104` (`bool`). |
| `bundle_max_send_interval_millis` | `250`, the locked `dev` preset used by [ADR-009] line 17, made explicit in plan §2 T1. | `R/bin/rundler/src/cli/chain_spec.rs:68–88`, `R/crates/types/src/chain.rs:134` (`u64`), `R/bin/rundler/chain_specs/dev.toml:6`. |
| `MAX_VERIFICATION_GAS` | `500000` / `5000000` / `8000000`, [ADR-009] lines 7, 14, 20 and [Phase 6 gas verdict] `caps.verificationDefault` / `caps.verificationADR009`. | `R/bin/rundler/src/cli/mod.rs:256–259` (`u64`). |
| `TARGET_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO` | `0.5`, [Phase 6 gas verdict] `summary.defaultBuilderRatio` and [ADR-009] line 30. | `R/bin/rundler/src/cli/mod.rs:274–278` (`f64`). |
| `MAX_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO` | `0.9`, [ADR-009] line 30 and [Phase 6 gas verdict] `caps.builderHardCap`. | `R/bin/rundler/src/cli/mod.rs:284–288` (`f64`). |
| `ENABLED_ENTRY_POINTS` | `v0.7`, [ADR-009] lines 11–20. | `R/bin/rundler/src/cli/mod.rs:483–488` (one `EntryPointVersion` in the comma-delimited list). |
| `RPC_HOST` | `127.0.0.1`, [ADR-009] lines 11–17. | `R/bin/rundler/src/cli/rpc.rs:43–46` (`String`). |
| `RPC_PORT` | `3000`, Rundler's CLI default for the local RPC in [ADR-009] and explicit in plan §1 Decision 3. | `R/bin/rundler/src/cli/rpc.rs:34–37` (`u16`). |
| `TRACER_TIMEOUT` | `60s`, plan §6 R3 implements the [ADR-009] tracer requirement in line 11. | `R/bin/rundler/src/cli/mod.rs:313–317` (duration `String`). |
| `SIGNER_PRIVATE_KEYS` | Runtime-only local signer injection, [ADR-009] line 20 and plan §1 Decision 3. | `R/bin/rundler/src/cli/signer.rs:44–48` (`Vec<SecretString>`). |
| `--chain_spec` | Loads the local [ADR-009] chain settings. | `R/bin/rundler/src/cli/mod.rs:230–235` (`Option<String>`). |
| `--node_http` | `http://127.0.0.1:8545`, [ADR-009] line 17. | `R/bin/rundler/src/cli/mod.rs:240–246` (`Option<SecretString>`). |
| `--metrics.host` | `127.0.0.1` follows the local [ADR-009] listener policy. | `R/bin/rundler/src/cli/mod.rs:739–745` (`String`). |

The [Alto template](alto/config.local.safe.json) uses only v0.7 in safe mode. Its private-key options are supplied at runtime through Alto's `ALTO` environment prefix (`A/src/cli/alto.ts:74–77`). Inject a local test executor key with `ALTO_V7_EXECUTOR_PRIVATE_KEYS` and a local test utility key with `ALTO_UTILITY_PRIVATE_KEY`. Keep the fallback within an isolated local network. Alto's template received source checks in T1 and its live run remains outside this startup check.

| Alto field | Value and policy source | Locked CLI source and type |
| --- | --- | --- |
| `rpc-url` | `http://127.0.0.1:8545`, [ADR-009] lines 17, 24. | `A/src/cli/config/options.ts:882–886` (`string`). |
| `entrypoints` | The v0.7 address, [ADR-009] line 24. | `A/src/cli/config/options.ts:21–25` (address-list `string`). |
| `safe-mode` | `true`, [ADR-009] line 24. | `A/src/cli/config/options.ts:46–50` (`boolean`). |
| `supports-eip7623` | `true` aligns with the [ADR-009] target-fork gas model, as specified in plan §1 Decision 3. | `A/src/cli/config/options.ts:813–818` (`boolean`). |
| `simulation-verification-gas-limit` | `"10000000"`, [ADR-009] line 24. | `A/src/cli/config/options.ts:402–407` (decimal `string`). |
| `simulation-call-gas-limit` | `"10000000"`, the locked CLI default paired with the [ADR-009] estimation budget per plan §1 Decision 3. | `A/src/cli/config/options.ts:395–400` (decimal `string`). |
| `max-gas-per-user-op` | `"16000000"`, [ADR-009] line 24. | `A/src/cli/config/options.ts:128–132` (decimal `string`). |
| `max-gas-per-bundle` | `"16000000"`, [ADR-009] line 24. | `A/src/cli/config/options.ts:134–138` (decimal `string`). |
| `deploy-simulations-contract` | `true`, the locked CLI default for the [ADR-009] Alto estimation path, explicit in plan §1 Decision 3. | `A/src/cli/config/options.ts:1064–1069` (`boolean`). |
| `v7-executor-private-keys` | Runtime-only local signer, [ADR-009] lines 20, 24. | `A/src/cli/config/options.ts:580–584` (comma-delimited `string`). |
| `utility-private-key` | Runtime-only local signer, [ADR-009] lines 20, 24. | `A/src/cli/config/options.ts:673–677` (`string`). |

[ADR-009]: ../docs/adr/ADR-009.md
[Phase 6 gas verdict]: ../docs/archive/phase6/gas-verdict.json
