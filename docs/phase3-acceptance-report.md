# QuantumSafe Phase 3 acceptance report

## Implemented

- The Rust core uses Pure ML-DSA-44 with an empty context, OS-backed key generation, and hedged signing. It asserts 1,312-byte public keys, 2,560-byte expanded secret keys, and 2,420-byte signatures. The dev-only RustCrypto implementation independently checks these encodings and signatures.
- The persistent keystore encrypts expanded secret keys with Argon2id and AES-256-GCM. Format v1 stores a version, handle, algorithm, and public-key hash as authenticated data, followed by the public key, salt, nonce, ciphertext, and tag. Atomic publication, an exclusive store lock, and explicit encrypted-backup confirmation protect the file lifecycle.
- The daemon listens on numeric IPv4 loopback. Authenticated JSON routes create and look up handles, sign structured UserOp and PoP requests, verify signatures, and export confirmed encrypted backups. The service computes the Phase 2 ABI digests with Ethereum Keccak-256 and returns the public fields used in each signing confirmation.
- The TypeScript SDK implements the process-boundary version of the §6.1 interface. It provides `createKey`, `signUserOp`, `signPoP`, and `verify`, with handle-based signing, public-key and signature size validation, and independently computed digests. The CLI demo uses a real daemon and a separate Rust verifier process.

## Files changed

| Files | Purpose |
|---|---|
| `.gitignore`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.nvmrc`, `package.json`, `package-lock.json`, `tsconfig.json` | Workspace and version locks, SDK commands, and local receipt exclusion |
| `connectivity-probe.json`, `docs/dependencies.md` | Upstream reachability, hashes, dependency versions, and licenses |
| `crypto/ml-dsa-rs/` | Rust core, local HTTP daemon, transitional verifier CLI, test suite, and pinned fixtures |
| `packages/sdk/types/`, `packages/sdk/signer/` | TypeScript request types, handle client, digest helpers, demo, and tests |
| `docs/archive/phase3/`, `docs/phase3-acceptance-report.md` | Machine-readable test records and this report |

The local `delivery-receipt.json` records the final Git commit and diff statistics after the commit is created.

## Commands run

| Purpose | Commands |
|---|---|
| Fetch release and vector sources | Fetch both upstream GitHub source archives and the six NIST JSON files, then verify SHA-256 against the recorded manifest. Verify the npm tarballs against lockfile SHA-512 and record SHA-256. |
| Check pinned toolchains | `rustc -V`, `cargo -V`, `node -v`, `npm -v`, `forge --version`, and `solc --version` |
| Build and lint Rust | `cargo build --locked`, `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` |
| Exercise the Rust steps | `cargo test --locked --lib`, `cargo test --locked --test service`, and `cargo test --locked` |
| Type-check the Linux target | `cargo check --locked --all-targets --target x86_64-unknown-linux-gnu` |
| Reconcile Phase 2 digests | Foundry 1.5.1 `cast abi-encode` and `cast keccak` with the fixed test inputs, and `forge test --root contracts --use <pinned-solc> with the two codec suites selected` |
| Verify the SDK | `npm ci --ignore-scripts --no-audit --no-fund --engine-strict`, `npm run typecheck`, `npm run lint`, `npm test`, `npm run test:security`, and `npm run demo` |
| Re-run Phase 2 | `forge test --root contracts --use <pinned-solc>` and `git diff --exit-code 08680ca -- contracts/` |
| Reproduce on a fresh Windows snapshot | Export the staged source tree to a separate directory inside the worktree and run the locked Rust build, formatting, Clippy and tests, plus a fresh npm install, type-check, lint and tests. |

Foundry 1.5.1 was unavailable in the session PATH and the usual user bin directory. The Windows release archive was downloaded to the worktree and verified against SHA-256 `293fedd9ad45eb9d774008815dbda820bddd3c85cab3baf55a0be3775e86d5ae`. It reported commit `b0a9dd9ceda36f63e2326ce530c10e6916f4b8a2`. The existing Phase 2 dependency installer populated the three ignored libraries. The compiler matched the existing Solidity 0.8.30 pin and checksum. The Windows build used the installed Windows SDK, Rust 1.98.0's bundled LLD, and a checksum-verified Microsoft VC 14.44 static runtime package inside the worktree because the session lacked the MSVC linker and dynamic CRT library.

For a fresh Windows or Linux setup with the platform build tools and pinned runtimes, run `npm ci`, `cargo build --locked`, then `npm run demo` from the repository root. To keep a service resident, a trusted parent launches `quantumsafe-mldsa serve <private-directory> <port-or-0> <ttl-seconds>` and writes the password followed by a newline to inherited standard input. Keep the pipe open for `rotate` and `shutdown`. Read the bound address from the readiness event and pass the private directory's `session.token` path to `PQCSignerClient`. To reproduce the evidence, set `QS_PHASE3_EVIDENCE` to an existing directory and rerun `cargo test --locked` and `npm run test:security`.

## Tests

| Check | Result |
|---|---|
| Rust unit and daemon tests | 12 passed, 0 failed. Covered sizes, hedged signatures, redaction, zeroization, password and ciphertext errors, atomic writes, permissions, concurrency, and cleanup. |
| NIST ACVP | Each library passed 160 cases with zero failures. This includes 25 keyGen, 90 sigGen and 45 sigVer cases. The case report records 455 out-of-scope skips, comprising 45 HashML-DSA and 410 other parameter-set cases. |
| Differential and Golden Fixtures | Both libraries derived identical public and expanded secret encodings from one fixed test seed. The differential ran 56 verification assertions over deterministic and hedged signatures, including the digest, key, signature, context, double-prefix, and hex-text negatives. Both fixture signatures were reverified from the committed fixture. |
| Digest alignment | Rust and TypeScript produced byte-identical 352-byte UserOp and 224-byte PoP encodings and digests for the Phase 2 cases. They also matched all five domain tags and both key-material hashes. The unchanged Solidity codec suites passed 15 tests. |
| TypeScript | Four tests passed with zero failures, covering digest alignment, validation, real process integration, and the security audit. Type-check and lint passed. The CLI demo verified both signatures independently and rejected both negative inputs. |
| HTTP and leak audit | 148 response bodies examined, including 40 rejected requests. The scan found zero matches in the response bodies, process output, and captured log file. Three audit daemons terminated and removed their token files. |
| Windows lifecycle | A partial-header connection timed out in approximately three seconds. A targeted Ctrl-Break exited with code 0 and removed the token file. Linux all-target Rust type-check passed. |
| Solidity regression | 41 passed, 0 failed, 0 skipped. The contracts diff against `08680ca` was empty. |
| Clean Windows replay | 12 Rust tests and four TypeScript tests passed in a fresh source snapshot with a fresh build and npm installation. Formatting, Clippy, type-check, and lint passed. |

## Evidence

- Pinned upstream repositories, NIST source URLs, exact commits, and fetched byte checksums. [Connectivity probe](../connectivity-probe.json) · [NIST archive manifest](../crypto/ml-dsa-rs/tests/fixtures/acvp/manifest.json)
- Per-case NIST expected-outcome checks distinguish external Pure, internal message, and internal external-μ vectors. The source's two empty-context Pure sigVer cases are negatives. Both empty-context positives come from byte-exact upstream sigGen known answers and are verified by each library. [ACVP report](archive/phase3/acvp-report.json)
- Same-seed key equivalence, both verification directions, and locked signatures with deterministic mutations. [Differential report](archive/phase3/differential-report.json) · [Phase 4 Golden Differential Fixtures](../crypto/ml-dsa-rs/tests/fixtures/phase4-golden.json)
- Independent Foundry ABI encoding and Keccak outputs from the accepted Solidity inputs. [Phase 2 digest fixture](../crypto/ml-dsa-rs/tests/fixtures/phase2-digests.json)
- Exact status codes and leak-scan counts across requests, trace and debug output, and encrypted keystore failures. The scan uses an expanded key generated exclusively for the audit, a seeded test canary, throwaway passwords, and startup, rotated, and expired session tokens. [Zero-leak audit](archive/phase3/zero-leak-audit.json)

## Known limitations

- Live Linux filesystem permissions and shutdown were independently verified on the Phase 3 implementation commit `ee3b097` in the 2026-12-04 Linux VM replay. The daemon created its private directory with mode `0700` and `session.token` with mode `0600`. SIGINT and SIGTERM each exited with code 0, deleted the token file, and left no daemon running. See `phase3-verification-note.md`.
- The UserOp confirmation reports the supplied EntryPoint, userOpHash, account, chain, operation, mode, key ID, epoch, and validity window. Transaction target and fee display requires the original UserOp fields in the future wallet client, since Phase 3 receives the fixed hash in the eleven-word request.
- Backup uses the original keystore password. The backup operation copies the authenticated encrypted v1 record and returns a filename in the private directory. Recovery import and password change are future workflows.
- The ACVP internal-interface hooks compile only in tests. The vectors exercise standard Pure ML-DSA-44 interoperability. The application uses Ethereum Keccak-256 and remains a research prototype.

## Security considerations

- On Windows the daemon creates a protected, inheritable current-user DACL and verifies the owner and ACL of an existing directory. Linux uses a `0700` directory and `0600` temporary files for persistent record and credential publication. Use a trusted parent directory for the state path.
- Session credentials contain 32 bytes of OS entropy. They expire, rotate via the inherited parent pipe, and are published through an atomic user-only token file. Windows console interruption uses Ctrl-C or Ctrl-Break. On POSIX the registered shutdown signals are SIGINT and SIGTERM. Graceful shutdown removes the credential file and drains bounded connections.
- HTTP checks the exact numeric Host and rejects browser metadata, forwarding headers, preflight, query credentials, and invalid JSON. Requests have a 64 KiB body cap, a three-second header timeout, and a fifteen-second connection deadline. The local limit of 96 requests per ten seconds applies after Bearer authentication. Status-only debug logging omits headers, request bodies, and paths.
- Each request signs a server-computed digest under a handle. Export requires the explicit confirmation phrase `export encrypted backup`. Handle holders who can read the backup and its password can recover the key, so the trusted parent should present the backup warning before submitting confirmation.
- A compromised host, privileged process, malicious local client with access to the current user's files, process memory capture, swap, and crash dumps remain in the residual threat model. The Windows process-termination APIs that force a kill can bypass cleanup. Starting the daemon under the exclusive store lock replaces any stale credential with a newly generated token.

## Next-stage readiness

Phase 3 delivers the off-chain digest and signing prerequisites for the on-chain verifier work. The Phase 2 handoff's “Phase 3 wiring” wording is corrected by the staged S1 split below. The handle-based SDK also records the §6.1 interface correction required by the Phase 1 process boundary.

- **Phase 3** keeps `operation != 0` fail-closed in `QuantumSafeAccount`. The Rust and TypeScript implementations reconcile signing and PoP digests with the accepted Phase 2 codecs.
- **Phase 4** integrates the locked SKALE verifier and `MLDSAValidator`, consumes the Golden Differential Fixtures, and wires `operation = 1` registration and Legacy candidate replacement. It verifies fixed-factory-derived A/T addresses, lengths, and runtime codehashes, then verifies the candidate's PoP at execution, writes the key and policy state, and increments the epoch.
- **Phase 5** wires Hybrid AND and PQ-only verification and reconciles the account validity window.
- **Phase 6** wires operations `2/3/4` for Migrate, Rotate, and GuardianConfig. It enforces the independent candidate PoP where applicable, the three distinct ML-DSA Guardian requirement for PQ-only, and the Guardian recovery design or fail-closed recovery placeholder with the PQ gate.
