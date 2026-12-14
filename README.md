# QuantumSafe

> **Research prototype, not for real assets.** Use disposable keys and local test funds only. No mainnet use or formal audit.

QuantumSafe is an ERC-4337 smart account for studying migration from ECDSA through Hybrid (ECDSA **and** ML-DSA-44) to Post-Quantum (ML-DSA-44). Phase 7 demonstrates both key storage modes through a CLI and a self-hosted Rundler. Wallet UI design is shelved. Recovery execution remains disabled.

[Phase 7 results](docs/phase7-acceptance-report.md) · [Migration](docs/migration.md) · [Recovery design](docs/recovery-design.md) · [Specification](docs/archive/phase1/QuantumSafe_Project_Spec_v2.0.md)

## Reproduce the Phase 7 local Bundler and CLI demo

Use a private, fresh checkout. The tested setup uses Windows Node 26 and npm 11, Rust with the MSVC x64 build environment, Foundry 1.5.1 with solc 0.8.30, and WSL2 Ubuntu with Python 3, Cast, Anvil and the [pinned Rundler binary](bundler/README.md#start-and-check-rundler). The Git bundle excludes local toolchains, dependencies and keys. Confirm that `forge --version` identifies Foundry.

1. Build from the root in an x64 Developer PowerShell. This creates the signer, contract artifacts and locked EntryPoint fixture.

   ```powershell
   npm ci
   $env:RUSTFLAGS = '-C target-feature=+crt-static'
   cargo build --locked --bin quantumsafe-mldsa
   .\contracts\script\install-dependencies.ps1
   Push-Location contracts
   forge build
   forge script script/ExportEntryPointFixture.s.sol:ExportEntryPointFixture
   Pop-Location
   ```

2. For an automated run of **both storage modes**, leave loopback ports 8545, 3000 and 8080 free and run the following from the Windows checkout root. The harness starts its own WSL stack with `env.adr009.example`, a temporary signer and isolated CLI working directory. It stops them on completion. **This regenerates the tracked [lifecycle](docs/archive/phase7/e2e-integration.json) and [gas](docs/archive/phase7/bundler-gas-comparison.json) archives.** Use a disposable checkout to preserve the originals.

   ```powershell
   node scripts/phase7_e2e.ts
   ```

3. To run the CLI interactively without rewriting those archives, follow the [manual demo](bundler/README.md#run-the-cli-demo) instead. It starts the same profile separately and uses `npm run demo:e2e`. See the [CLI guide](apps/cli/README.md) for account creation, import and individual operations.

Check for successful Legacy, Hybrid and PQ sends, three Guardian configurations and final PQ key version 2 after rotation. Expected rejections must leave the account unchanged. The archived run matched all 56 status comparisons. All 40 operations were included, but **eight Guardian or rotation proposals exceeded the 0.5 selection target**. Phase 8 will benchmark tuning. Local timings do not measure network TPS.

## Start the local web demo

Complete [build step 1](#reproduce-the-phase-7-local-bundler-and-cli-demo) with Node 26 and the listed toolchains. Leave loopback ports 8545, 3000, 8080 and 4173 free. Run `.\scripts\demo_up.ps1` in PowerShell or `./scripts/demo_up.sh` on POSIX. Windows uses WSL Ubuntu. For native POSIX, see the [bridge prerequisites](apps/bridge/README.md).

Open the printed URL (default `http://127.0.0.1:4173/?profile=demo`). The bridge serves the web UI and starts with no automatic account creation. Use a fresh profile each launch, for example `?profile=demo-2` on the next run. Create a mode B account, register its ML-DSA key, migrate to Hybrid, send test ETH, then configure a guardian and rotate the key. These operations use real local UserOperations on Anvil chain 31337 after deployment. The Phase 8 gas defaults are built in.

Hybrid guardian/rotate operations each take roughly two minutes locally (three ML-DSA UserOperations); allow time when demonstrating. A static mock preview of the UI (no chain, no signing) is at https://adrian-kk.github.io/quantumsafe-demo/ .

Use disposable funds only. Keep the loopback URL and per-launch token private. Signing keys stay outside the browser. The temporary signer generates and holds the ML-DSA private keys. The demo offers no backup or export. Press **Ctrl+C** to drain requests and stop the bridge, signer and stack. This destroys the ML-DSA keys and discards the local chain. Local profiles and ECDSA keystore files persist.

For a standalone bridge, start [the local stack and signer](bundler/README.md#run-the-cli-demo), set `QS_SIGNER_ENDPOINT` and `QS_SIGNER_TOKEN_FILE`, then run from the repository root. In a second terminal replace `TOKEN` with the printed token. An absent profile returns `PROFILE_NOT_FOUND`.

```sh
npx tsc -p apps/bridge
node apps/bridge/index.ts
# Second terminal (use curl.exe in Windows PowerShell)
curl -H "x-qs-token: TOKEN" "http://127.0.0.1:4173/status?profile=demo"
```
