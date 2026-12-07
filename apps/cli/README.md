# QuantumSafe local CLI

Use Windows Node 26 and npm 11 with the [local Anvil and Rundler stack](../../bundler/README.md). Start the primary Rundler with `env.adr009.example`. Account creation uses Foundry's existing `contracts/out` artifacts for `MLDSAKeyFactory`, `MLDSAValidator` and `AccountFactory`. Build the locked contracts with `forge build` in `contracts/` if those artifacts are missing.

Start the existing `quantumsafe-mldsa` daemon with a private directory, a local port and a session TTL. Supply its password on stdin and keep the daemon running. For example, the daemon command on Windows is `target\debug\quantumsafe-mldsa.exe serve .quantumsafe-local\signer 8787 3600`. Set `QS_SIGNER_ENDPOINT=127.0.0.1:8787` and `QS_SIGNER_TOKEN_FILE=.quantumsafe-local\signer\session.token` in the CLI shell.

```text
npm run cli -- --help
npm run cli -- account create --mode B --profile local --deploy
npm run cli -- status --profile local
npm run cli -- send --profile local --to 0x000000000000000000000000000000000000beef --value 1
npm run cli -- register --profile local
npm run cli -- migrate --profile local
npm run cli -- guardian --profile local --index 0
npm run cli -- guardian --profile local --index 1
npm run cli -- guardian --profile local --index 2
npm run cli -- migrate --profile local
npm run cli -- rotate --profile local
npm run demo:e2e -- --bundler http://127.0.0.1:3000 --rpc http://127.0.0.1:8545
```

Use `--json` for structured output, or `npm --silent run cli -- … --json` for a clean JSON stream from npm. The demo emits JSON by default. Quantity fields use decimal strings except for the profile chain ID, which uses an RPC quantity.

For a counterfactual profile, omit `--deploy` and rerun creation with the same name, storage mode and `--deploy` when ready. For import, use `account import --address ADDRESS --profile NAME --mldsa-handle HANDLE` after a candidate is registered. `--factory ADDRESS` selects a factory deployed separately. Legacy and Hybrid import require a matching local ECDSA source. Post-quantum import matches the local ML-DSA handle to the active key.

The disposable ECDSA sources are a piped key via `--ecdsa-stdin`, `QS_ECDSA_KEY`, an owner-only local text file via `--ecdsa-file`, or the CLI's local test keystore. Generated or imported test ECDSA keys are stored as hex under the ignored `.quantumsafe-local/keystore/` directory. The Rust daemon manages its own encrypted ML-DSA records. Keep the checkout and these directories private, and use only disposable dev-chain keys. Human and JSON CLI output and `.quantumsafe-local/profiles/` contain public data.

Run `npm run test:security:cli` against the running stack and the built Windows signer binary. The test starts its own disposable signer and HTTP proxies. It checks both directions of the CLI's Anvil and Bundler traffic, both CLI output streams, public profile files and input rejection. Set `QS_TEST_CANONICAL_BUNDLER` to a second local Rundler on the same chain with `MAX_VERIFICATION_GAS=500000` to verify admission against that policy. The demo accepts the endpoint via `--canonical-bundler`. With just the primary Bundler, the test submits a PQ UserOperation whose verification budget is 500,000.
