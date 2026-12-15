# Phase 9R local recovery relayer

The relayer pays gas for Legacy, Hybrid and PQ recovery calls. The account reconstructs the digest, checks the current policy, verifies proofs and enforces the queue. Simulation is a convenience and **provides no authorization**. Anyone can bypass this service and call the account.

Only the disposable gas EOA belongs here. Keep guardian, main and replacement private keys and signer tokens out of the browser, relayer, shell arguments and request bodies. Each guardian operator signs independently with a local daemon. Using one operator or keystore for several guardian keys in a demo defeats that separation. Two distinct guardian identities can authorize replacement after the delay.

## Run from the repository root

Use Node 26 with the repository's locked dependencies. Start with an existing local Anvil instance and a deployed PQ account. Choose a funded, unlocked gas-only address from Anvil. In PowerShell, replace both placeholders before running.

```powershell
$env:QS_RELAYER_FROM = '0x<40 hex digits of unlocked gas EOA>'
$env:QS_RELAYER_ALLOWLIST = '0x<40 hex digits of account>'
node apps/relayer/index.ts
```

Startup prints a single JSON line with the URL and fresh token. Keep that terminal private and avoid logging stdout. Send the token in the `X-QS-Token` header on every request. For example, in a second PowerShell terminal run

```powershell
$headers = @{ 'X-QS-Token' = (Read-Host 'Launch token') }
$account = '0x<40 hex digits of account>'
Invoke-RestMethod "http://127.0.0.1:4174/recovery/status?account=$account" -Headers $headers
```

The server binds only to 127.0.0.1. It checks Host and any supplied Origin, caps JSON bodies at 16 KiB and allows 60 authenticated requests per 10 seconds across the process. The small HTTP guards follow the bridge conventions. The services have independent tokens, queues and lifecycles.

| Environment variable | Meaning |
| --- | --- |
| QS_RELAYER_RPC_URL | Local HTTP RPC, default `http://127.0.0.1:8545`. Only 127.0.0.1 is accepted. |
| QS_RELAYER_PORT | TCP port, default 4174. |
| QS_RELAYER_FROM | Unlocked local gas EOA, 0x-prefixed address. Recommended for Anvil. |
| QS_RELAYER_KEY | Alternative to FROM. Inject a disposable, funded, 0x-prefixed 32-byte secp256k1 gas key in the process environment. Never use an account or guardian key. Choose exactly one gas mode. The service clears this variable at startup and signs zero-value EIP-155 transactions locally. |
| QS_RELAYER_ALLOWLIST | Comma-separated 0x-prefixed account addresses. Empty allows any account for local testing only. Restrict this to trusted deployments to prevent gas abuse. |
| QS_RELAYER_GAS_LIMIT | Decimal gas units for both simulation and send. Default 5000000, maximum 60000000. This caps units per transaction, not gas price or total spending. |
| QS_RELAYER_TOKEN | Must be unset. An override prevents startup. |

## Wire format

POST with `Content-Type: application/json`. Only the listed fields are accepted. Use a 0x-prefixed 20-byte account, 0x-prefixed ML-DSA-44 guardian proof of exactly 2420 bytes, and 0x-prefixed material and PoP. Slot 1 uses a 20-byte address and 65-byte ECDSA PoP. Slot 2 uses a 1312-byte key and 2420-byte ML-DSA-44 PoP. The guardian index is a JSON integer from 0 through 2.

| Method and path | Fields | Account method |
| --- | --- | --- |
| POST /recovery/approve | account, request, guardianIndex, proof | approvePQRecovery |
| POST /recovery/finalize | account, request, newKeyMaterial, newKeyPoP | finalizePQRecovery |
| POST /recovery/cancel | account, cancelRequest, guardianIndex, proof | approveRecoveryCancellation |
| POST /recovery/expire | account, request | expireRecovery |
| GET /recovery/status?account=0x… | account query only | recoveryState |

Use the exact nested objects in the [shared examples](../../contracts/test/fixtures/phase9-recovery-digests.json). Nested fields follow the SDK signer convention. Hashes and IDs are 64 lowercase hex digits without a prefix. uint64 fields are 16 lowercase hex digits without a prefix. Other integers including uint48 timestamps are JSON numbers. Use the recovery nonce from the account's recovery state. The UserOp nonce is independent.

The [SDK](../../packages/sdk/recovery/index.ts) builds requests from a wallet snapshot and decoded recovery state. For approval, use the second vote's anticipated block time and the account's immutable delay in seconds. Leave at least 24 hours after execution becomes possible, within the 30-day maximum span. A delay above 29 days cannot queue. Use the latest snapshot for cancellation. Preserve the original request for expiry. Prepare A/T for slot 2 before finalizing. Legacy targets slot 1 and PQ targets slot 2. Pass 1 or 2 as the final `buildRecoveryRequest` argument for Hybrid. A second missing key requires a new request after the first recovery completes. Configure all three guardians with distinct ML-DSA-44 keys before losing access to the main policy.

The bundled structured signer supports PQ recovery only. For Legacy and Hybrid obtain signatures externally over the SDK digests. A slot 1 replacement signs the raw digest with canonical ECDSA. Never submit a private key to this service.

For PQ, sign separately via `PQCSignerClient.signRecovery(keyHandle, input)` on the operator's machine. The signer accepts `POST /v1/sign/recovery` with keyHandle plus the following input fields.

- Use `{ kind: "guardian-approve", context, request }` or `{ kind: "replacement-pop", context, request }` for the same Recover.v1 digest. Replacement PoP checks the selected key hash.
- Use `{ kind: "guardian-cancel", context, cancelRequest, queuedRequest }` for RecoverCancel.v1. Supply the original public recovery request to the signer so it can authenticate both excluded hashes against the queued digest. Both guardian actions reject current and replacement handles. The relay payload stays unchanged.
- Build context with `recoveryContext(snapshot)`. The chain ID is 64 hex digits, account and EntryPoint are 40 each, lowercase without prefixes. Check the network, account, nonce, replacement or queued digest, and window before submitting. Send only the public result to the relayer. The relayer reads the chain and account's EntryPoint itself.

### Results and retries

The service serializes mutations per account. It simulates with the same sender, destination, gas and calldata it will submit. Simulation failure returns HTTP 409 with `error.code = simulation_failed` and a decoded `contractError` when available. No transaction is sent. A mined transaction returns HTTP 200 with `{ txHash, status, recoveryState }`. Check for `success` or `reverted` even on HTTP 200. State is refreshed in both cases.

Status returns `{ recoveryState, phase }` using the latest block timestamp and a state read at that block number. The state contains a fixed-width hex recoveryNonce, 0x-prefixed queuedDigest, executeAfter and queuedValidUntil. The phase is idle for an empty queue, queued before executeAfter, ready through queuedValidUntil inclusive, then expired.

Use one writer per gas EOA and a consistent RPC view of pending transactions. The local key serializes nonce selection through broadcast. A lost response can leave dispatch uncertain, and a stale pending nonce can be reused by a different request. Pause other submissions on that EOA and reconcile pending transactions and receipts on the same node before retrying.

Concurrent calls with the same account, action, recovery or cancellation request and applicable guardian index share one in-flight submission and its outcome. Field order, proof bytes, key material and PoP bytes do not affect matching. Once the call returns `reverted` or `broadcast_unknown`, only an explicit retry triggers a fresh simulation. The relayer resubmits only if simulation succeeds. A `simulation_failed` retry clears a hashless `broadcast_unknown` record. A lost response can still mean a pending transaction, so reconcile first to avoid duplicate gas spend.

The in-memory index uses account, action, reconstructed digest and guardian index when applicable. Confirmed successes return the cached result. Use GET for fresh state. Receipt timeouts and failed refreshes retain the hash for lookup without rebroadcast. The index holds 1,024 submissions. It evicts the oldest settled entry first and returns HTTP 503 (`submission_capacity`) when all slots are pending or uncertain. Restarting loses the index. Chain state and receipts are authoritative, including after a reorg.

### Direct-call escape path

Any funded sender can use the [ABI v2 interface](../../contracts/src/recovery/IRecoveryManager.sol) and the same public inputs to call the account address directly, with zero value. The corresponding SDK encoders are `encodeApprovePQRecovery`, `encodeFinalizePQRecovery`, `encodeApproveRecoveryCancellation` and `encodeExpireRecovery`. For example, submit `{ from, to: account, data: encodeExpireRecovery(originalRequest) }` via an unlocked node's `eth_sendTransaction` after expiry. Read `recoveryState()` and the transaction receipt independently. No relayer token or relayer cooperation is required.

## Verification

```powershell
cargo build --locked -p quantumsafe-mldsa
cargo test --locked -p quantumsafe-mldsa
npm run typecheck
npm test
node --test apps/relayer/*.test.ts
```

Use this checkout's debug signer for SDK integration tests. The relayer suite runs against fake RPC without a live chain.
