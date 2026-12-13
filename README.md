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
