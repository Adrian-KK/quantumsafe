# QuantumSafe

> **Research prototype, not for real assets.** Use disposable keys and local test funds only. No mainnet use or formal audit.

QuantumSafe is an ERC-4337 smart account for studying migration from ECDSA through Hybrid (ECDSA **and** ML-DSA-44) to Post-Quantum (ML-DSA-44). Phase 7 demonstrates both key storage modes through a CLI and a self-hosted Rundler. The local web demo supports recovery in all three modes.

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

## Phase 9R recovery

The account, SDK and [gas-only relayer](apps/relayer/README.md) support Legacy
(ECDSA slot 1), Hybrid (one slot per request) and PQ (ML-DSA-44 slot 2).
Recover both Hybrid keys sequentially with fresh approvals and a separate delay
after the first epoch and nonce advance. Configure three distinct ML-DSA-44
guardians while you still have the main keys. Empty or ECDSA guardian slots
block recovery in every mode. Two guardian signatures authorize a queue.
Effective strength is `min(main-key policy, Guardian threshold scheme)`.

The daemon holds the ML-DSA-44 keys for guardian votes and slot 2 proofs.
For slot 1 the bridge uses the CLI's local ECDSA keystore and verifies the
replacement address against the signed recovery digest. Queue checks
precede proof checks on approval, completion and guardian cancellation. Phase 9S
limits deployments to 24 hours through 29 days. Prefer the 48-hour default.
At 29 days both approvals must land at the start of a full 30-day window.
The maximum uint64 recovery nonce blocks new votes. See [field rules and static analysis](docs/recovery-design.md).

## Start the local web demo

Complete [build step 1](#reproduce-the-phase-7-local-bundler-and-cli-demo) with Node 26 and the listed toolchains. Leave loopback ports 8545, 3000, 8080 and 4173 free. Run `.\scripts\demo_up.ps1` in PowerShell or `./scripts/demo_up.sh` on POSIX. Windows uses WSL Ubuntu. For native POSIX, see the [bridge prerequisites](apps/bridge/README.md).

Open the printed URL (default `http://127.0.0.1:4173/?profile=demo`). The bridge serves the web UI and starts with no automatic account creation. Use a fresh profile each launch, for example `?profile=demo-2` on the next run. Create a mode B account, register its ML-DSA key, migrate to Hybrid, send test ETH, then configure a guardian and rotate the key. These operations use real local UserOperations on Anvil chain 31337 after deployment. The Phase 8 gas defaults are built in.

Hybrid guardian/rotate operations each take several minutes locally (three ML-DSA UserOperations). Allow at least six minutes per guardian on slower machines. A static mock preview of the UI (no chain, no signing) is at https://adrian-kk.github.io/quantumsafe-demo/ .

**Recover a Legacy, Hybrid or PQ account**

1. Choose a fresh account. Stay in Legacy or register the ML-DSA key and migrate to Hybrid. Configure three distinct ML-DSA-44 guardians in the same live session. For PQ, now remove ECDSA. Send once with the original key.
2. Open **账户恢复** and simulate loss. The bridge refuses main-key sends and management for this profile. This is a local flag, without cryptographic erasure.
3. In Hybrid, select ECDSA or ML-DSA. Legacy and PQ automatically target their only active key. Start recovery. Guardians 0 and 1 approve a replacement and start the **48-hour** timelock. The [bridge](apps/bridge/README.md) embeds the [gas-only relayer](apps/relayer/README.md) to simulate each recovery call before sending. Direct calls to the account remain possible.
4. Fast-forward local Anvil chain time or wait for the execution window. Finalize and send with the new key. Alternatively, two guardians can cancel or anyone can expire an overdue request.

One temporary daemon signs for all three demo guardians. Real guardians are independent operators who sign locally. Effective strength is `min(main-key policy, Guardian threshold scheme)`. Fast-forward affects the whole local chain only. The real default delay remains 48 hours.

From the built Windows checkout with demo ports free, run `node scripts/phase9_recovery_e2e.ts --shots`. The script starts its own WSL stack, tests four fresh accounts covering both Hybrid targets, then stops the stack. Python Playwright and installed Chrome are needed only for `--shots`. Evidence goes to `../signer-bridge-3mode-out/e2e-3mode.json` and `../signer-bridge-3mode-out/shots/`. Set `QS_E2E_OUT` to choose a different output directory.

Use disposable funds only. Keep the loopback URL and per-launch token private. Signing keys stay outside the browser. The temporary signer generates and holds the ML-DSA private keys. The demo offers no backup or export. Press **Ctrl+C** to drain requests and stop the bridge, signer and stack. This destroys the ML-DSA keys and discards the local chain. Local profiles and ECDSA keystore files persist.

For a standalone bridge, start [the local stack and signer](bundler/README.md#run-the-cli-demo), set `QS_SIGNER_ENDPOINT` and `QS_SIGNER_TOKEN_FILE`, then run from the repository root. In a second terminal replace `TOKEN` with the printed token. An absent profile returns `PROFILE_NOT_FOUND`.

```sh
npx tsc -p apps/bridge
node apps/bridge/index.ts
# Second terminal (use curl.exe in Windows PowerShell)
curl -H "x-qs-token: TOKEN" "http://127.0.0.1:4173/status?profile=demo"
```
