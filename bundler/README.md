# Phase 7 local Bundler

> **Research prototype, not for real assets.** Keep all services on loopback and use disposable keys.

Rundler `0.11.0` (`ea3deb99b47cc87b6cbf41f9450fd6c4c1ba8ebd`) served the Phase 7 CLI. Anvil 1.5.1 supported the JavaScript tracer, so Lane A (validation) and Lane B (integration) used the same Prague configuration. Alto `0.0.21` (`2fef849bce646e8139846d5ff0cc0c5b4612db7f`) was source-checked only. **Alto cross-check: not-run** because the locked executable was unavailable.

Follow the [root build instructions](../README.md#reproduce-the-phase-7-local-bundler-and-cli-demo) first. For automated two-mode reproduction, run `node scripts/phase7_e2e.ts` on Windows with the ports free. It owns its stack and replaces the T5 JSON archives. For a manual run, use the two terminals below.

## Start and check Rundler

- In terminal 1, run `wsl -d Ubuntu -u root` from the Windows repository root and check the mounted working directory (`/mnt/d/Codex/QuantumSafe/phase4`). The launcher uses Python 3 and the existing Anvil 1.5.1 binary at `/root/.foundry/bin/anvil` (commit `b0a9dd9c`). It starts Prague with `--gas-limit 60000000 --chain-id 31337` and binds to `127.0.0.1:8545`.
- Make sure `contracts/cache/phase2-entrypoint.json` is available from the locked contract fixture exporter. The launcher verifies the fixture file's SHA-256, installs the EntryPoint v0.7 and SenderCreator bytecode and the guard slot, and reads all three back from Anvil.
- Use the locked WSL Rundler binary at `/root/rundler/target/release/rundler` and check `sha256sum /root/rundler/target/release/rundler` against `c9cfd5f3aa7b8adaa0ff3392c6702d5e1c4f492c6c3efb6bb33c52f9d28af255` from [Run 7](../docs/archive/phase7/n2-runtime-trace.json). From Windows, its CLI is available with `wsl -d Ubuntu -u root -e /root/rundler/target/release/rundler --help`. The launcher binds the JSON-RPC and metrics listeners to `127.0.0.1` on ports `3000` and `8080`.
- Use a fresh local ECDSA test wallet. The launcher funds `DEV_SIGNER_ADDRESS` on the new Anvil chain and supplies `SIGNER_PRIVATE_KEYS` only to the Rundler process environment. Keep the local `quantumsafe-mldsa` signing service available for the UserOperation flows. The startup check itself needs only Anvil and Rundler. This setup uses disposable chain state and test funds.

Run the following from the repository root **inside WSL**. The existing Cast binary generates a disposable key and address in memory.

```bash
python3 -B -c '
import json, os, subprocess, sys
wallet = json.loads(subprocess.check_output(["/root/.foundry/bin/cast", "wallet", "new", "--json"]))[0]
os.environ.update(SIGNER_PRIVATE_KEYS=wallet["private_key"], DEV_SIGNER_ADDRESS=wallet["address"])
os.execvp("python3", ["python3", "-B", "bundler/rundler/start_local.py", *sys.argv[1:]])
' --profile env.adr009.example
```

The launcher waits for `GET /health` to return HTTP 200 with JSON `"ok"` and checks that `eth_supportedEntryPoints` lists exactly `0x0000000071727De22E5E9d8BAf0edAc6f37da032`. Press Ctrl+C to stop both processes. Append `--check-only` to stop automatically after the check. To check a running stack independently, run `python3 -B bundler/rundler/health_check.py` in WSL.

| Profile | `MAX_VERIFICATION_GAS` | Use |
| --- | ---: | --- |
| `env.canonical-500k.example` | `500000` | Canonical public-pool ceiling control on the local chain. |
| `env.default.example` | `5000000` | Rundler default and Phase 6 comparison baseline. |
| `env.adr009.example` | `8000000` | ADR-009 private-pool headroom for higher verification costs. |

The three profiles lock the selection ratio at 0.5. Run 7 stayed within target on its fixtures. In the [T5 comparison](../docs/phase7-acceptance-report.md#evidence), eight dual-ML-DSA proposals exceeded 8,388,608 gas even though Rundler included them. Leave the ratio unchanged for Phase 8 benchmarking. The tracer timeout is 90s and both HTTP timeouts are 120s. The 150s harness wait allows for local simulation. Startup checks establish RPC readiness only.

## Run the CLI demo

Leave terminal 1 running with `env.adr009.example`. In terminal 2 (Windows PowerShell at the repository root), use the SDK's disposable signer helper. It supplies a random password over stdin, selects a loopback port and removes the temporary signer directory on shutdown. Keep this process running until the demo finishes.

```powershell
@'
import { startDaemon } from "./packages/sdk/signer/test-daemon.ts"
import { spawnSync } from "node:child_process"
delete process.env.QS_ECDSA_KEY
delete process.env.QS_NEW_ECDSA_KEY
const signer = await startDaemon({ ttl: 3600 })
try {
  const result = spawnSync(process.execPath, [
    "apps/cli/index.ts", "demo", "--mode", "B", "--profile", "phase7-b",
    "--rpc", "http://127.0.0.1:8545", "--bundler", "http://127.0.0.1:3000"
  ], {
    stdio: "inherit",
    env: { ...process.env, QS_SIGNER_ENDPOINT: signer.host, QS_SIGNER_TOKEN_FILE: signer.tokenFile }
  })
  process.exitCode = result.status ?? 1
} finally {
  await signer.stop()
}
'@ | node --input-type=module
```

This invokes the same CLI entry as `npm run demo:e2e`. For Mode A use `"A"` and a fresh profile name. The CLI saves public profiles and locally generated ECDSA keys under ignored `.quantumsafe-local/`. Treat those keys as sensitive. A disposable signer session cannot resume signing after shutdown. See the [CLI guide](../apps/cli/README.md) to use a persistent local test signer.

Check the JSON for positive sends, migrations, Guardian setup, rotation and a final `POST_QUANTUM` status. The negative results cover a bad signature, old epoch, downgrade and a signed 500,000 verification budget. The separate [T2 canonical control](../docs/phase7-acceptance-report.md#evidence) used an actual 500,000 pool ceiling. To repeat the CLI traffic audit run `npm run test:security:cli` with the primary stack live. Stop the launcher with Ctrl+C when finished.

## Parameter sources

`R` denotes the Rundler tree in `n2-sources/rundler.tar.gz` and `A` the Alto tree in `n2-sources/alto.tar.gz`. Both archive hashes match the recorded T0 source pins in [preflight.json](../docs/archive/phase7/preflight.json). [ADR-009] and the [Phase 6 gas verdict] establish the policy and gas limits. The final plan records the exact local values where those two sources specify the policy only.

| Rundler field | Value and policy source | Locked CLI or chain spec source and type |
| --- | --- | --- |
| `id` | `31337` matches the local Anvil chain under the [ADR-009] local-chain policy. Exact ID from plan §1 Decision 1 (line 81), §2 T5 (line 320), and T0 [preflight.json](../docs/archive/phase7/preflight.json). | `R/bin/rundler/src/cli/chain_spec.rs:79–88`, `R/crates/types/src/chain.rs:40` (`u64`). |
| `block_gas_limit` | `60000000`, [ADR-009] lines 16, 20. | `R/bin/rundler/src/cli/chain_spec.rs:68–88`, `R/crates/types/src/chain.rs:63` (`u64`). |
| `transaction_gas_limit` | `16777216`, [ADR-009] lines 15, 20 and [Phase 6 gas verdict] `caps.transactionCap`. | `R/bin/rundler/src/cli/chain_spec.rs:68–88`, `R/crates/types/src/chain.rs:65` (`u64`). |
| `eip7623_enabled` | `true` for the [ADR-009] target-fork gas model. Explicit setting in plan §1 Decision 3. | `R/bin/rundler/src/cli/chain_spec.rs:68–88`, `R/crates/types/src/chain.rs:104` (`bool`). |
| `bundle_max_send_interval_millis` | `250`, the locked `dev` preset used by [ADR-009] line 17, made explicit in plan §2 T1. | `R/bin/rundler/src/cli/chain_spec.rs:68–88`, `R/crates/types/src/chain.rs:134` (`u64`), `R/bin/rundler/chain_specs/dev.toml:6`. |
| `MAX_VERIFICATION_GAS` | `500000` / `5000000` / `8000000`, [ADR-009] lines 7, 14, 20 and [Phase 6 gas verdict] `caps.verificationDefault` / `caps.verificationADR009`. | `R/bin/rundler/src/cli/mod.rs:256–259` (`u64`). |
| `TARGET_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO` | `0.5`, [Phase 6 gas verdict] `summary.defaultBuilderRatio` and [ADR-009] line 30. | `R/bin/rundler/src/cli/mod.rs:274–278` (`f64`). |
| `MAX_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO` | `0.9`, [ADR-009] line 30 and [Phase 6 gas verdict] `caps.builderHardCap`. | `R/bin/rundler/src/cli/mod.rs:284–288` (`f64`). |
| `ENABLED_ENTRY_POINTS` | `v0.7`, [ADR-009] lines 11–20. | `R/bin/rundler/src/cli/mod.rs:483–488` (one `EntryPointVersion` in the comma-delimited list). |
| `RPC_HOST` | `127.0.0.1`, [ADR-009] lines 11–17. | `R/bin/rundler/src/cli/rpc.rs:43–46` (`String`). |
| `RPC_PORT` | `3000`, Rundler's CLI default for the local RPC in [ADR-009] and explicit in plan §1 Decision 3. | `R/bin/rundler/src/cli/rpc.rs:34–37` (`u16`). |
| `TRACER_TIMEOUT` | `90s`, plan §6 R3 revised from `60s` per explicit user approval (2026-12-07, Phase 7 T2 fix round 4, scheme A); implements the [ADR-009] tracer requirement in line 11. Env files updated in fix round 4 (archived T1 receipt remains unedited; its env-file SHA-256 hashes were already superseded in fix rounds 2–3). | `R/bin/rundler/src/cli/mod.rs:313–317` (duration `String`). |
| `PROVIDER_CLIENT_TIMEOUT_SECONDS` | `120`, measurement-harness HTTP wait bound added to the three T1 env profiles in Phase 7 T2 fix round 2 (supersedes the env-file SHA-256 hashes in the archived T1 receipt, which remains unedited). Exceeds `TRACER_TIMEOUT=90s` so the tracer timeout stays the binding limit, while sitting below the T2 script's `150s` HTTP timeout for `eth_sendUserOperation`; changes no chain rule, gas limit, or ERC-7562 check. | Locked Rundler `node --help`: `--provider_client_timeout_seconds <provider_client_timeout_seconds> [env: PROVIDER_CLIENT_TIMEOUT_SECONDS=]` (`u64`); source default `15`s in `R/crates/provider/src/alloy/mod.rs:64` (`AlloyNetworkConfig::default`), tower timeout layer at `R/crates/provider/src/alloy/mod.rs:107,147`. |
| `RPC_TIMEOUT_SECONDS` | `120`, measurement-harness JSON-RPC server wait bound added to the three T1 env profiles in Phase 7 T2 fix round 3 (the archived T1 receipt remains unedited; its env-file SHA-256 hashes were superseded in fix rounds 2–3 and updated again in fix round 4 for `TRACER_TIMEOUT=90s`). Exceeds Run 7's observed ML-DSA simulation timings (Rundler submit max `46.31s`, script `debug_traceCall` trace max `57.44s`; ~1.57× headroom under `TRACER_TIMEOUT=90s`) with margin, aligned with `PROVIDER_CLIENT_TIMEOUT_SECONDS=120` and below the T2 script's `150s` per-request HTTP timeout and profile-derived `150s` (`TRACER_TIMEOUT + 60s`) receipt polling wait, leaving `TRACER_TIMEOUT=90s` as the binding per-trace limit; changes no chain rule, gas limit, ratio `0.5`, or ERC-7562 check. | Locked Rundler `node --help`: `--rpc.timeout_seconds <rpc.timeout_seconds> [env: RPC_TIMEOUT_SECONDS=]`; startup-summary default `RpcArgs.timeout_seconds: "20"`; Run 7 observed Rundler submit max `46.31s`, harness `debug_traceCall` trace max `57.44s` (~1.57× headroom under the profile `TRACER_TIMEOUT=90s`). |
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
