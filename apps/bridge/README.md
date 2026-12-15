# Local demo bridge

Use a private checkout and [build the project](../../README.md#reproduce-the-phase-7-local-bundler-and-cli-demo) first. Launch `.\scripts\demo_up.ps1` or `./scripts/demo_up.sh`. Open the printed URL (`?profile=demo`) and keep the token private. Ctrl+C drains pending transactions and stops the temporary stack. Use PowerShell on Windows. If a Windows terminal suppresses Ctrl+C, Node also handles Ctrl+Break.

The temporary signer generates and holds ML-DSA private keys. Stopping the demo destroys them. There is no backup or export flow. Choose a fresh profile after each restart (for example `?profile=demo-2`) because the chain and signer start fresh while the CLI profiles and ECDSA keystore files persist.

The launcher uses the Phase 7 Ubuntu launcher when Windows or `wsl.exe` is available. Native POSIX needs Node 26, a native signer binary, the same contract outputs and fixture, Python 3, `cast` on PATH, and the [pinned Anvil and Rundler](../../bundler/README.md#start-and-check-rundler). Set `ANVIL_BIN` and `RUNDLER_BIN` to absolute executable paths if they differ from the Python launcher's defaults. The demo uses the ADR009 profile on ports 8545, 3000 and 8080 and a temporary signer with a 3600-second TTL.

## Requests

Use the same origin as the page. All API calls require `x-qs-token`. POST requests require an `application/json` object of at most 16 KiB. Every route accepts an optional `profile` (default `demo`). Use 1–64 lowercase letters, digits, underscores or hyphens starting with a letter or digit, avoiding reserved Windows device names. Extra fields are rejected.

| Method and path | Body besides profile | Result |
| --- | --- | --- |
| POST /account/create | `{"mode":"B","deploy":true}` (defaults, A also supported) | Account prediction or funded deployment and public state |
| GET /status?profile=demo | No body | Current profile and chain state |
| POST /register | `{}` | Candidate registration and preparation receipts |
| POST /migrate | `{"expectedMode":"LEGACY"}` or `{"expectedMode":"HYBRID"}` (required) | LEGACY → HYBRID or HYBRID → POST_QUANTUM |
| POST /send | `{"to":"0x000000000000000000000000000000000000beef","valueWei":"1000000000000000"}` | Execution receipt |
| POST /guardian | `{"index":0,"algorithm":"ml-dsa-44"}` | Guardian update, index 0, 1 or 2 |
| POST /rotate | `{"algorithm":"ml-dsa-44"}` | Signing key rotation |
| GET /recovery/status?profile=demo | No body | Pinned registry, derived key ID, guardians, recoveryState, block time, delay, phase, approval count and loss flag |
| POST /recovery/simulate-lost | `{}` | Block this profile's normal signing in bridge memory |
| POST /recovery/start | `{}` in Legacy or PQ, `{"slot":1}` or `{"slot":2}` in Hybrid | Prepare a replacement and collect votes 0 and 1, returning the queue deadline and transaction hashes |
| POST /recovery/time-warp | `{"seconds":172801}` | Increase local chain time and mine a block, integer range 1–2592001 |
| POST /recovery/finalize | `{}` | Submit public material and replacement PoP, then verify and bind the new main key |
| POST /recovery/cancel | `{}` | Cancel using two current guardians and the matching pending request from this profile |
| POST /recovery/expire | `{}` | Clear after the signed deadline using the original request |

Migration requires the source mode. A missing or invalid value returns 400 `INVALID_REQUEST`. Inside the mutation queue, the bridge checks deployment and current mode before migrating. An undeployed account returns 409 `ACCOUNT_NOT_DEPLOYED`. A stale tab returns 409 `MODE_MISMATCH`. Refresh status before choosing the next action.

Guardian and rotate default to `ml-dsa-44` and also accept `ecdsa` where policy permits. The signer generates new ML-DSA keys for these operations. The browser cannot provide keys, file paths or handles.

```sh
# Use the token printed by the launcher in place of TOKEN.
curl -H 'x-qs-token: TOKEN' -H 'Content-Type: application/json' \
  --data '{"profile":"alice"}' http://127.0.0.1:4173/account/create
curl -H 'x-qs-token: TOKEN' 'http://127.0.0.1:4173/status?profile=alice'
```

Success is the CLI JSON object. Bigints are decimal strings. A status response includes fields like `{"profile":"alice","deployed":true,"mode":"LEGACY","nonce":"0"}` (excerpt). Send returns a receipt with transaction and UserOperation hashes, block, gas used, success, mode and both nonces. Management calls return `operation`, `before`, `after`, `preparation` (receipts with a part label) and `receipt`. Allow several minutes for proofs. Inspect status before retrying a disconnected request because a submitted operation continues.

Errors include a code and reason, for example HTTP 404 with `{"code":"PROFILE_NOT_FOUND","reason":"Create or import the local account profile first."}`. Validation uses 400, oversized bodies 413, wrong media type 415, missing or invalid token 401, forbidden host or origin 403, conflicts 409 and unavailable services 502/503. Public receipt details may accompany execution errors.

## Recovery in Legacy, Hybrid and PQ

Use one fresh profile and signer session. Create the account and stay in Legacy, or register and migrate to Hybrid. Configure three distinct ML-DSA-44 guardians before simulating loss. For PQ, migrate from Hybrid after configuring the guardians. Send once, simulate loss, then start recovery.

Legacy defaults to slot 1 (ECDSA) and PQ defaults to slot 2 (ML-DSA). Hybrid requires an explicit integer `slot` for each start, including retries. Incompatible or missing required slots return `INVALID_SLOT` before signing. Status includes `mode`, the locally matched pending `targetSlot` and `replacementHash` (null when absent), and either `replacementAddress` for slot 1 or `replacementPkHash` for slot 2.

The bridge generates slot 1 keys in the CLI's local ECDSA keystore. It commits to the Keccak-256 hash of the 20-byte address and checks that the 65-byte proof over the queued recovery digest recovers that address. Slot 1 needs no A/T setup. The daemon holds only ML-DSA keys and signs guardian approvals and cancellations in every mode as well as slot 2 replacement proofs. Real guardians are independent operators who sign locally. Effective strength is `min(main-key policy, Guardian threshold scheme)`.

Loss is a bridge-memory flag per profile. It returns `MAIN_KEY_LOST` for sends and management until verified finalization or bridge shutdown. The old key is not cryptographically erased. Cancellation and expiry leave the flag unchanged. The profile stores guardian handles and public hashes, plus the pending address or handle, signed request fields and confirmed approval count. Private keys stay out of the profile, browser and relayer. Older profiles still load. A missing or mismatched guardian set returns `GUARDIANS_NOT_RECORDED` on start or cancellation. Use the demo to configure each slot in the current session.

The SDK builds a 30-day window from the latest block. The second approval starts the immutable 48-hour default delay. Watch `idle` → `collecting` → `queued` → `ready`. In the local demo only, `evm_increaseTime` and `evm_mine` advance **all** accounts on Anvil 31337. The actual delay remains unchanged. Finalize between `executeAfter` and `queuedValidUntil` inclusive. After that the phase is `expired`. Before rebinding the profile, the bridge verifies the replacement, unchanged mode and other slot, empty queue, and one increment each to policy epoch and recovery nonce. Only slot 2 increments the PQ key version. The session displays `finalized` for this verified key even though the chain queue is idle. Send again to exercise the replacement.

Both launch modes embed M2's `createRelay`. This keeps a single HTTP boundary and mutation queue. A random gas-only address is funded and unlocked on Anvil for each submission, then locked again. Public A/T setup uses the key factory directly so it requires no old-key signature. Approvals, finalization, guardian cancellation and expiry use the relayer's simulation, idempotency and receipt checks. Anyone can [call the account directly](../relayer/README.md#direct-call-escape-path) with the same public inputs. Simulation grants no authority.

Run `node scripts/phase9_recovery_e2e.ts --shots` from the built checkout with Windows, WSL Ubuntu and free demo ports. Omit `--shots` to skip Python Playwright and Chrome. The script checks all four mode/slot combinations against pinned chain state, exercises cancellation and expiry, and writes `../signer-bridge-3mode-out/e2e-3mode.json` with screenshots under `shots/` when enabled.

## Trust boundary and configuration

The server binds only to 127.0.0.1. Host must be that address or localhost with the listening port. Origin, when supplied, must match the HTTP origin of the request. No CORS access is enabled. Static assets require no token. The index page carries the token in the `__QS_BRIDGE_TOKEN__` placeholder or a `qs-bridge-token` meta tag. Read the meta tag with `document.querySelector('meta[name="qs-bridge-token"]').content`. Only serve trusted UI code. Any local client able to read the page can act on local profiles. This protects against cross-site browser requests, not other local users. Never expose the server through a proxy or use real funds.

From the repository root, run `node apps/bridge/index.ts` against existing local services. The standalone server checks Anvil chain 31337 and EntryPoint v0.7 at startup. Mutations are serialized. Ordinary wallet actions check the bundler. Recovery uses Anvil independently. Status can run concurrently. The CLI keystore uses `.quantumsafe-local/`. Both launch modes discard `QS_ECDSA_KEY` and `QS_NEW_ECDSA_KEY`.

Both launch modes generate and print a fresh 32-byte bridge token on every launch. Setting `QS_BRIDGE_TOKEN` (even to an empty string) prevents startup. Unset it before launching.

| Environment variable | Use |
| --- | --- |
| `QS_BRIDGE_PORT` | HTTP port, default 4173 |
| `QS_SIGNER_BIN` | Demo signer executable, default `target/debug/quantumsafe-mldsa` with .exe on Windows |
| `QS_RPC_URL`, `QS_BUNDLER_URL` | Standalone HTTP endpoints on 127.0.0.1, default ports 8545 and 3000 respectively |
| `QS_SIGNER_ENDPOINT`, `QS_SIGNER_TOKEN_FILE` | Standalone signer at 127.0.0.1:port and private session token file. Set both for signing or omit both for status. The launcher wires its own signer. |

Run `npx tsc -p apps/bridge` and `node --test apps/bridge/bridge.test.ts` from the root. Unit tests use fake actions and need no running chain.
