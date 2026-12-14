#!/usr/bin/env python3
"""QuantumSafe Phase 7 T2 — Real Self-Hosted Bundler (Rundler) Runtime ERC-7562 Tracer Verification.

Step 0 Design Specification
===========================
1. Fixture reuse vs fresh signing:
   - Mode A and Mode B positive journeys REUSE the locked, public-fields-only
     pre-signed UserOperations in `contracts/test/fixtures/phase6-migration.json`
     (72 total vectors; 17-step Mode A journey and 17-step Mode B journey covering
     Legacy EXECUTE -> pre-deploy A/T & REGISTER -> MIGRATE(1->2) -> Hybrid EXECUTE
     -> 3x GUARDIAN_CONFIG -> MIGRATE(2->3) -> PQ EXECUTE -> PQ ML-DSA ROTATE and
     intermediate rotations). Contracts are deployed deterministically from Anvil
     account #0 address (`0xf39Fd6e5...`) via `anvil_impersonateAccount` (no private
     key needed anywhere) in exact nonce order matching `Phase6Operations.sol:63-69`:
       - nonce 0: `MLDSAKeyFactory`
       - nonce 1: `MLDSAValidator(mldsaKeyFactory)`
       - nonce 2: `AccountFactory` A (`entryPoint`, `StorageMode.A = 0`, `mldsaValidator`, 48 hours)
       - nonce 3: `AccountFactory` B (`entryPoint`, `StorageMode.B = 1`, `mldsaValidator`, 48 hours)
     Two separate `AccountFactory` instances are required because `enum StorageMode { A, B }`
     (`A = 0`, `B = 1`, `contracts/src/registry/AccountPolicy.sol:4`) is an immutable
     constructor parameter on `AccountFactory` and `createAccount(address owner, bytes32 salt)`
     takes only `(owner, salt)` with no mode parameter. Because `phase6-migration.json`
     gives Account A and Account B the SAME owner (`owner1` = Anvil #0) and SAME salt
     (`0x785a84b4...`), a single factory cannot reproduce both fixture accounts: the
     factory address (nonce 2 vs nonce 3) together with its immutable `StorageMode` is
     what distinguishes CREATE2 Account A (`0xDb829E58...`) from Account B (`0x24C81e76...`)
     at nonce 0.
   - Fresh signing is used ONLY for negative controls that require a valid
     cryptographic signature over mutated fields (specifically AA22 expired
     `validUntil = 1`, and dedicated Legacy AA23/AA24 controls) via a disposable
     in-memory ephemeral ECDSA keypair generated with `secrets.randbelow` and
     signed by our pure-stdlib `bundler/rundler/secp256k1_pure.py` helper (RFC 6979
     + EIP-2 low-s) over the verified `QuantumSafe.UserOp.v1` signingDigest.
     Zero private keys are ever stored in files, CLI arguments, logs, or receipts.
   - If Rundler precheck rejects any static fixture UserOp on `preVerificationGas`
     (e.g., EIP-7623 floor mismatch), the script records the exact RPC error and
     `eth_estimateUserOperationGas` diagnostic rather than faking a pass.

2. OP-041 isolation-control design (per docs/adr/ADR-013.md:53 & final plan §2 T2.4):
   - Control (a) — Unprepared / not-ready binding (`AA23 PQKeyNotReady`):
     Uses a dedicated disposable `QuantumSafeAccount` whose `S+1` mode is set to
     Hybrid (`2`) while `S+4` `ready` remains `0` (and A/T are undeployed).
     Submitting a Hybrid UserOp to Rundler must fail early in `validateUserOp`
     with `AA23` carrying `PQKeyNotReady()` BEFORE any `EXTCODESIZE` probe on an
     empty address (confirmed by raw `debug_traceCall` `contractInfo`).
   - Control (b) — Isolated OP-041 probe contract (`Op041ProbeAccount.sol`):
     Written and compiled with WSL `/root/.foundry/bin/forge build` strictly inside
     `--scratch-dir` (default `D:\\Codex\\qs-phase7-t2-scratch`; NEVER enters
     `contracts/src/`). Deployed via `anvil_impersonateAccount` + `eth_sendTransaction`
     (no private key required). Its `validateUserOp` executes `EXTCODESIZE` on an
     empty undeployed target address (specifically a derived undeployed
     `MLDSAKeyFactory` A-address verified `eth_getCode == "0x"`, without a trailing
     `ISZERO`) and returns `0` (valid) so EntryPoint simulation succeeds and ONLY
     the active real ERC-7562 JS validation tracer rejects the UserOp with OP-041.
     Records empty address, call frame, raw `TracerOutput`, exact Rundler RPC error,
     and post-rejection zero-side-effect state read-back.

3. N-3 key-to-address derivation method:
   - Pure-Python stdlib secp256k1 point multiplication + Ethereum Keccak-256
     (`bundler/rundler/secp256k1_pure.py`; zero third-party pip packages, zero
     private-key CLI arguments). Verified against Ethereum yellow-paper KATs
     (`k=1` -> `0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf`, `k=2` ->
     `0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF`), Anvil default #0 derivation
     (`...4f2ff80` -> `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`, noting the
     1-nibble typo `...4f3ff80` in the dispatch brief), mismatch rejection without
     leaking key material, and ephemeral low-s sign/ecrecover round-trip.

4. Profile and raw log-capture design (carrying T1 L1 N-4):
   - Accepts `--profile {env.default.example,env.adr009.example,env.canonical-500k.example,all}`
     (default `env.default.example`), drives T1's `bundler/rundler/start_local.py`
     as a WSL subprocess (forwarding `SIGNER_PRIVATE_KEYS` / `DEV_SIGNER_ADDRESS`
     strictly via `WSLENV` environment memory, never CLI argv), checks health via
     `bundler/rundler/health_check.py`, captures RAW Rundler stdout/stderr into
     `docs/archive/phase7/n2-rundler-logs.txt.gz` with redaction and section
     offsets, asserts loaded chain-spec values + `unsafe=false`, and merges
     per-profile results atomically into `docs/archive/phase7/n2-runtime-trace.json`.
"""

from __future__ import annotations

import argparse
import ast
from contextlib import ExitStack
from datetime import datetime, timezone
import gzip
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

# Locate sibling bundler/rundler module (works both in PC repo and VM review workdir).
SCRIPT_DIR = Path(__file__).resolve().parent
REPO_GUESS = SCRIPT_DIR.parent
BUNDLER_RUNDLER_DIR = REPO_GUESS / "bundler" / "rundler"
if str(BUNDLER_RUNDLER_DIR) not in sys.path:
    sys.path.insert(0, str(BUNDLER_RUNDLER_DIR))

from secp256k1_pure import (  # noqa: E402
    ecrecover,
    generate_ephemeral_keypair,
    keccak256,
    self_test as secp256k1_self_test,
    sign_digest_low_s,
    to_checksum_address,
    verify_key_address_pair,
)


# ---------------------------------------------------------------------------
# Locked Phase 7 constants (all PC/WSL paths; zero VM paths hardcoded)
# ---------------------------------------------------------------------------
DEFAULT_REPO = r"D:\Codex\quantumsafe-phase4"
DEFAULT_SCRATCH_DIR = r"D:\Codex\qs-phase7-t2-scratch"
DEFAULT_WSL_DISTRO = "Ubuntu"
DEFAULT_WSL_USER = "root"

HOST = "127.0.0.1"
ANVIL_PORT = 8545
RUNDLER_PORT = 3000
METRICS_PORT = 8080
ENTRY_POINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
ANVIL_DEFAULT_DEPLOYER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
HELPER_CALLER = "0x000000000000000000000000000000000000F001"
CHAIN_ID = 31337

# Fixture gas fees verified 72/72 against contracts/test/fixtures/phase6-migration.json
FIXTURE_MAX_PRIORITY_FEE_PER_GAS = 1_000_000_000  # 1 gwei
FIXTURE_MAX_FEE_PER_GAS = 2_000_000_000           # 2 gwei

# Locked binary & compiled tracer JS pins (Gate 1 + brief item 7 & 8)
WSL_RUNDLER_BIN = "/root/rundler/target/release/rundler"
WSL_ANVIL_BIN = "/root/.foundry/bin/anvil"
WSL_FORGE_BIN = "/root/.foundry/bin/forge"
WSL_CAST_BIN = "/root/.foundry/bin/cast"
WSL_TRACER_JS_PATH = "/root/rundler/crates/sim/tracer/dist/validationTracerV0_7.js"
EXPECTED_TRACER_JS_SHA256 = "e8dcd6be05397f64c34d805a003beba51dbb388b20b83a0f3385fba88516022e"
EXPECTED_TRACER_JS_BYTES = 4742
EXPECTED_RUNDLER_BIN_SHA256 = "c9cfd5f3aa7b8adaa0ff3392c6702d5e1c4f492c6c3efb6bb33c52f9d28af255"
EXPECTED_ENTRYPOINT_FIXTURE_SHA256 = "54a04ce7c74b25654603e1705b9d1e99928c8818f2eb89ba9ce2adc93c80ac3a"

# Phase 9R compiled runtime sizes and SHA-256 hashes before immutable substitution
LOCKED_RUNTIME_SHAS = {
    "QuantumSafeAccount": (19089, "92d4a5da73474429b04ab572ad7766f6412f0c9e21e6341a37028d77f78ee9bb"),
    "AccountFactory": (20996, "bf3143ecbead890fd56612fdcbf8e3cbaa91649113e6ee18852e23079d84af8a"),
    "MLDSAValidator": (14244, "4d17c5cbea7961b29199209c5196b4d1735f8cb26ea17393aebfc6bee0204fff"),
}
EXPECTED_A_CODE_LENGTH = 12289
EXPECTED_T_CODE_LENGTH = 3137
EMPTY_CODE_HASH = "0x" + keccak256(b"").hex()

# Contract enum / param-set constants (AccountPolicy.sol:4, IMLDSAVerifier.sol:17)
STORAGE_MODE_A = 0
STORAGE_MODE_B = 1
ML_DSA_44_PARAM_SET = 0

# Gas caps (ADR-009 & gas-verdict.json)
DEFAULT_BUILDER_RATIO = 0.5
SELECTION_TARGET_GAS = 8_388_608    # 0.5 * 16,777,216
BUILDER_HARD_CAP_GAS = 15_099_494   # floor(0.9 * 16,777,216)
TRANSACTION_GAS_CAP = 16_777_216    # EIP-7825

PROFILES = {
    "env.default.example": 5_000_000,
    "env.adr009.example": 8_000_000,
    "env.canonical-500k.example": 500_000,
}
EXPECTED_TRACER_TIMEOUT = "90s"
EXPECTED_PROVIDER_CLIENT_TIMEOUT_SECONDS = "120"
EXPECTED_RPC_TIMEOUT_SECONDS = "120"
HTTP_TIMEOUT_SECONDS = 150.0
RECEIPT_WAIT_HEADROOM_SECONDS = 60.0
OP020_ABSENT_OOG_VERDICT = "pass (absent => no OOG per tracer semantics)"
RAW_TRACER_ARCHIVE_POLICY = "all-steps (17/17 per mode, 34/34 per profile)"

# Provenance / diagnostic labels (Fix round 4: S2, S4, N3, N6, M1)
HARNESS_TRACER_REPLAY_SOURCE = (
    "harness replay of the locked Rundler tracer "
    "(Anvil debug_traceCall with locked Rundler validationTracerV0_7.js)"
)
COD010_PROXY_LABEL = "pre-submit vs inclusion-block harness proxy"
COD010_PROXY_NOTE = (
    "Harness proxy comparing eth_getCode hashes at latest pre-submit vs mined inclusion block; "
    "not Rundler's internal first-simulation vs revalidation comparison."
)
RUNDLER_ESTIMATE_NOTE = (
    "Not an independent gas estimate: observed eth_estimateUserOperationGas echoed the "
    "pre-signed limits on every op; recorded for diagnostic observation only."
)
REJECTED_ZERO_SIDE_EFFECTS_NOTE = (
    "State read-backs verified identical before and after RPC rejection; note that zero "
    "on-chain side effects is expected/automatic for ops rejected at the RPC layer before "
    "mempool/chain inclusion."
)
GATE2_BUILDER_RATIO_NOTE = (
    "At TARGET_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO=0.5 (target=8,388,608), Rundler's pre-buffer "
    "bundle proposal gas includes a double-ML-DSA-verification UserOp in a single-op bundle "
    "(~2.1% margin below target; depends on fixture signed callGasLimit=4,500,000). "
    "Recording only — no tuning."
)

# ERC-7562 banned opcodes (refs/erc-7562.md:163-183; non-opcodes SETCODEFROM/SLOTNUM removed per N1)
ERC7562_BANNED_OPCODES_OP011 = frozenset({
    "ORIGIN", "GASPRICE", "BLOCKHASH", "COINBASE", "TIMESTAMP", "NUMBER",
    "PREVRANDAO", "DIFFICULTY", "GASLIMIT", "BASEFEE", "BLOBHASH",
    "BLOBBASEFEE", "CREATE", "INVALID", "SELFDESTRUCT",
})
ERC7562_CREATION_OPCODES = frozenset({"CREATE", "CREATE2"})
ERC7562_TRANSIENT_OPCODES = frozenset({"TLOAD", "TSTORE"})
ERC7562_BALANCE_OPCODES = frozenset({"BALANCE", "SELFBALANCE"})
# ERC-7562 OP-062 allowed stateless precompiles (refs/erc-7562.md:204-207 & refs/validationTracerV0_7.ts:342-349):
# core precompiles 0x01..0x11 (1..17) plus RIP-7212 / EIP-7951 P256VERIFY at 0x100 (256).
ERC7562_PRECOMPILE_RANGE_MAX = 0xFFFF
ERC7562_ALLOWED_PRECOMPILES_OP062 = frozenset(range(1, 18)) | {0x100}

# Storage slot domains (docs/adr/ADR-013.md:11)
KEY_REGISTRY_DOMAIN = keccak256(b"QuantumSafe.KeyRegistry.v1")
GUARDIAN_STORAGE_DOMAIN = keccak256(b"QuantumSafe.GuardianStorage.v1")
OPERATION_SIGNING_DOMAINS = {
    0: keccak256(b"QuantumSafe.UserOp.v1"),
    1: keccak256(b"QuantumSafe.Register.v1"),
    2: keccak256(b"QuantumSafe.Migrate.v1"),
    3: keccak256(b"QuantumSafe.Rotate.v1"),
    4: keccak256(b"QuantumSafe.GuardianConfig.v1"),
}

# Account execute selector & error selectors
ACCOUNT_EXECUTE_SELECTOR = bytes.fromhex("8dd7712f")
SELECTOR_PQ_KEY_NOT_READY = "0x" + keccak256(b"PQKeyNotReady()")[:4].hex()
SELECTOR_POLICY_SNAPSHOT_MISMATCH = "0x" + keccak256(b"PolicySnapshotMismatch()")[:4].hex()
SELECTOR_SIMULATE_VALIDATION = keccak256(
    b"simulateValidation((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes))"
)[:4]
SELECTOR_HANDLE_OPS = keccak256(
    b"handleOps((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)[],address)"
)[:4]
SELECTOR_DEPOSIT_TO = keccak256(b"depositTo(address)")[:4]
SELECTOR_GET_NONCE = keccak256(b"getNonce(address,uint192)")[:4]
SELECTOR_BALANCE_OF = keccak256(b"balanceOf(address)")[:4]


# ---------------------------------------------------------------------------
# Reporting helper (zero silent passes)
# ---------------------------------------------------------------------------
class CheckLogger:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.failures = 0

    def record(self, name: str, status: str, detail: str, rule: str | None = None) -> None:
        tag = status.upper()
        if tag == "FAIL":
            self.failures += 1
        rule_part = f" [{rule}]" if rule else ""
        print(f"[{tag}]{rule_part} {name}: {detail}", flush=True)
        entry: dict[str, Any] = {"name": name, "status": tag, "detail": detail}
        if rule:
            entry["erc7562Rule"] = rule
        self.records.append(entry)


# ---------------------------------------------------------------------------
# Pure-Python ABI encoding / decoding helpers
# ---------------------------------------------------------------------------
def _u256(value: int) -> bytes:
    if value < 0 or value >= (1 << 256):
        raise ValueError(f"uint256 out of range: {value}")
    return value.to_bytes(32, "big")


def _addr32(address: str) -> bytes:
    raw = bytes.fromhex(address.removeprefix("0x"))
    if len(raw) != 20:
        raise ValueError(f"Expected 20-byte address, got {address}")
    return b"\x00" * 12 + raw


def _b32(hex_or_bytes: str | bytes) -> bytes:
    raw = bytes.fromhex(hex_or_bytes.removeprefix("0x")) if isinstance(hex_or_bytes, str) else hex_or_bytes
    if len(raw) != 32:
        raise ValueError(f"Expected 32 bytes, got {len(raw)}")
    return raw


def _pad32_right(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + b"\x00" * (32 - rem)


def _encode_bytes_tail(data: bytes) -> bytes:
    return _u256(len(data)) + _pad32_right(data)


def abi_encode_tuple(types: list[str], values: list[Any]) -> bytes:
    """Minimal stdlib ABI encoder supporting static types, bytes, and address/uint/bool/bytes32."""
    if len(types) != len(values):
        raise ValueError("ABI types/values length mismatch")
    head_size = 32 * len(types)
    heads: list[bytes] = []
    tails = bytearray()
    for typ, val in zip(types, values):
        if typ == "address":
            heads.append(_addr32(val))
        elif typ == "bytes32":
            heads.append(_b32(val))
        elif typ == "bool":
            heads.append(_u256(1 if val else 0))
        elif typ.startswith("uint"):
            if isinstance(val, bool):
                raise ValueError(f"ABI type {typ} expects an integer, got bool: {val!r}")
            if isinstance(val, int):
                int_val = val
            elif isinstance(val, str):
                if val.lower().startswith("0x") or not val.isdigit():
                    raise ValueError(
                        f"ABI type {typ} expects an int or decimal string, got {val!r}"
                    )
                int_val = int(val, 10)
            else:
                raise ValueError(
                    f"ABI type {typ} expects an int or decimal string, got {type(val).__name__}: {val!r}"
                )
            bits_str = typ[4:]
            bits = int(bits_str) if bits_str else 256
            if int_val < 0 or int_val >= (1 << bits):
                raise ValueError(f"ABI type {typ} value out of range [0, 2^{bits}): {int_val}")
            heads.append(_u256(int_val))
        elif typ == "bytes":
            raw = bytes.fromhex(val.removeprefix("0x")) if isinstance(val, str) else bytes(val)
            heads.append(_u256(head_size + len(tails)))
            tails.extend(_encode_bytes_tail(raw))
        else:
            raise ValueError(f"Unsupported ABI type: {typ}")
    return b"".join(heads) + bytes(tails)


def encode_packed_userop_tuple(uo: dict[str, Any]) -> bytes:
    """ABI-encode the 9-field ERC-4337 v0.7 PackedUserOperation tuple body."""
    init_code = bytes.fromhex(uo.get("initCode", "0x").removeprefix("0x"))
    call_data = bytes.fromhex(uo["callData"].removeprefix("0x"))
    paymaster_and_data = bytes.fromhex(uo.get("paymasterAndData", "0x").removeprefix("0x"))
    signature = bytes.fromhex(uo["signature"].removeprefix("0x"))
    v_gas = int(uo["verificationGasLimit"], 16) if isinstance(uo["verificationGasLimit"], str) else int(uo["verificationGasLimit"])
    c_gas = int(uo["callGasLimit"], 16) if isinstance(uo["callGasLimit"], str) else int(uo["callGasLimit"])
    pvg = int(uo["preVerificationGas"], 16) if isinstance(uo["preVerificationGas"], str) else int(uo["preVerificationGas"])
    prio = int(uo["maxPriorityFeePerGas"], 16) if isinstance(uo["maxPriorityFeePerGas"], str) else int(uo["maxPriorityFeePerGas"])
    maxf = int(uo["maxFeePerGas"], 16) if isinstance(uo["maxFeePerGas"], str) else int(uo["maxFeePerGas"])
    nonce = int(uo["nonce"], 16) if isinstance(uo["nonce"], str) else int(uo["nonce"])
    account_gas_limits = v_gas.to_bytes(16, "big") + c_gas.to_bytes(16, "big")
    gas_fees = prio.to_bytes(16, "big") + maxf.to_bytes(16, "big")
    return abi_encode_tuple(
        ["address", "uint256", "bytes", "bytes", "bytes32", "uint256", "bytes32", "bytes", "bytes"],
        [uo["sender"], nonce, init_code, call_data, account_gas_limits, pvg, gas_fees, paymaster_and_data, signature],
    )


def compute_userop_hash(uo: dict[str, Any], entry_point: str = ENTRY_POINT_V07, chain_id: int = CHAIN_ID) -> str:
    """Compute ERC-4337 v0.7 getUserOpHash matching EntryPoint v0.7."""
    init_code = bytes.fromhex(uo.get("initCode", "0x").removeprefix("0x"))
    call_data = bytes.fromhex(uo["callData"].removeprefix("0x"))
    paymaster_and_data = bytes.fromhex(uo.get("paymasterAndData", "0x").removeprefix("0x"))
    v_gas = int(uo["verificationGasLimit"], 16) if isinstance(uo["verificationGasLimit"], str) else int(uo["verificationGasLimit"])
    c_gas = int(uo["callGasLimit"], 16) if isinstance(uo["callGasLimit"], str) else int(uo["callGasLimit"])
    pvg = int(uo["preVerificationGas"], 16) if isinstance(uo["preVerificationGas"], str) else int(uo["preVerificationGas"])
    prio = int(uo["maxPriorityFeePerGas"], 16) if isinstance(uo["maxPriorityFeePerGas"], str) else int(uo["maxPriorityFeePerGas"])
    maxf = int(uo["maxFeePerGas"], 16) if isinstance(uo["maxFeePerGas"], str) else int(uo["maxFeePerGas"])
    nonce = int(uo["nonce"], 16) if isinstance(uo["nonce"], str) else int(uo["nonce"])
    account_gas_limits = v_gas.to_bytes(16, "big") + c_gas.to_bytes(16, "big")
    gas_fees = prio.to_bytes(16, "big") + maxf.to_bytes(16, "big")
    packed = (
        _addr32(uo["sender"])
        + _u256(nonce)
        + keccak256(init_code)
        + keccak256(call_data)
        + account_gas_limits
        + _u256(pvg)
        + gas_fees
        + keccak256(paymaster_and_data)
    )
    return "0x" + keccak256(keccak256(packed) + _addr32(entry_point) + _u256(chain_id)).hex()


def compute_signing_digest(
    chain_id: int,
    account: str,
    entry_point: str,
    user_op_hash: str,
    version: int,
    mode: int,
    key_id: str,
    policy_epoch: int,
    valid_after: int,
    valid_until: int,
    operation: int = 0,
) -> bytes:
    """Compute canonical operation-domain-separated authorization digest (verified 72/72 against fixture)."""
    domain = OPERATION_SIGNING_DOMAINS[operation]
    blob = (
        domain
        + _u256(chain_id)
        + _addr32(account)
        + _addr32(entry_point)
        + _b32(user_op_hash)
        + _u256(version)
        + _u256(mode)
        + _b32(key_id)
        + _u256(policy_epoch)
        + _u256(valid_after)
        + _u256(valid_until)
    )
    return keccak256(blob)


def encode_signature_envelope(
    version: int,
    mode: int,
    key_id: str,
    policy_epoch: int,
    valid_after: int,
    valid_until: int,
    ecdsa_sig: bytes,
    mldsa_sig: bytes,
) -> str:
    """ABI-encode SignatureEnvelope tuple matching SignatureEnvelopeCodec.sol."""
    inner = abi_encode_tuple(
        ["uint8", "uint8", "bytes32", "uint64", "uint48", "uint48", "bytes", "bytes"],
        [version, mode, key_id, policy_epoch, valid_after, valid_until, ecdsa_sig, mldsa_sig],
    )
    return "0x" + (_u256(32) + inner).hex()


def encode_execute_calldata(
    expected_mode: int,
    expected_key_id: str,
    expected_policy_epoch: int,
    target: str,
    value_wei: int,
    data: bytes = b"",
) -> str:
    """Encode QuantumSafeAccount op=0 EXECUTE calldata (selector 0x8dd7712f)."""
    inner_payload = abi_encode_tuple(["address", "uint256", "bytes"], [target, value_wei, data])
    outer = abi_encode_tuple(
        ["uint8", "uint8", "bytes32", "uint64", "bytes"],
        [0, expected_mode, expected_key_id, expected_policy_epoch, inner_payload],
    )
    return "0x" + (ACCOUNT_EXECUTE_SELECTOR + outer).hex()


def encode_simulate_validation_call(uo: dict[str, Any]) -> str:
    """Encode EntryPointSimulations.simulateValidation(PackedUserOperation)."""
    # Single dynamic tuple argument: head is offset 0x20, followed by tuple body.
    return "0x" + (SELECTOR_SIMULATE_VALIDATION + _u256(32) + encode_packed_userop_tuple(uo)).hex()


def encode_handle_ops_call(uos: list[dict[str, Any]], beneficiary: str) -> str:
    """Encode EntryPoint.handleOps(PackedUserOperation[], address)."""
    encoded_items = [encode_packed_userop_tuple(uo) for uo in uos]
    # Arg0: offset to dynamic array (0x40); Arg1: beneficiary address.
    arr_head_size = 32 * len(encoded_items)
    offsets: list[bytes] = []
    cur = arr_head_size
    for item in encoded_items:
        offsets.append(_u256(cur))
        cur += len(item)
    arr_body = _u256(len(encoded_items)) + b"".join(offsets) + b"".join(encoded_items)
    return "0x" + (SELECTOR_HANDLE_OPS + _u256(64) + _addr32(beneficiary) + arr_body).hex()


def to_rpc_userop_v07(uo: dict[str, Any]) -> dict[str, str]:
    """Convert internal UserOp dict to ERC-4337 v0.7 unpacked JSON-RPC UserOperation."""
    def _h(val: int | str) -> str:
        return hex(int(val, 16)) if isinstance(val, str) else hex(int(val))

    return {
        "sender": to_checksum_address(uo["sender"]),
        "nonce": _h(uo["nonce"]),
        "callData": uo["callData"],
        "callGasLimit": _h(uo["callGasLimit"]),
        "verificationGasLimit": _h(uo["verificationGasLimit"]),
        "preVerificationGas": _h(uo["preVerificationGas"]),
        "maxFeePerGas": _h(uo["maxFeePerGas"]),
        "maxPriorityFeePerGas": _h(uo["maxPriorityFeePerGas"]),
        "signature": uo["signature"],
    }


def fixture_case_to_userop(sender: str, case: dict[str, Any]) -> dict[str, Any]:
    return {
        "sender": to_checksum_address(sender),
        "nonce": int(case["nonce"]),
        "callData": case["callData"],
        "callGasLimit": int(case["callGas"]),
        "verificationGasLimit": int(case["verificationGas"]),
        "preVerificationGas": int(case["preVerificationGas"]),
        "maxFeePerGas": FIXTURE_MAX_FEE_PER_GAS,
        "maxPriorityFeePerGas": FIXTURE_MAX_PRIORITY_FEE_PER_GAS,
        "signature": case["signature"],
    }


def key_registry_base_slot(account: str) -> int:
    """Compute S = keccak256(abi.encode(account, keccak256('QuantumSafe.KeyRegistry.v1')))."""
    return int.from_bytes(keccak256(_addr32(account) + KEY_REGISTRY_DOMAIN), "big")


def guardian_base_slot(account: str) -> int:
    """Compute G = keccak256(abi.encode(account, keccak256('QuantumSafe.GuardianStorage.v1')))."""
    return int.from_bytes(keccak256(_addr32(account) + GUARDIAN_STORAGE_DOMAIN), "big")


# ---------------------------------------------------------------------------
# Path / WSL / JSON-RPC helpers
# ---------------------------------------------------------------------------
def win_to_wsl_path(path_str: str | Path) -> str:
    s = str(path_str)
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", s)
    if m:
        drive = m.group(1).lower()
        rest = m.group(2).replace("\\", "/")
        return f"/mnt/{drive}/{rest}"
    return s.replace("\\", "/")


def is_windows_host() -> bool:
    return platform.system().lower() == "windows"


def wsl_command(args: list[str], distro: str = DEFAULT_WSL_DISTRO, user: str = DEFAULT_WSL_USER) -> list[str]:
    if is_windows_host():
        return ["wsl", "-d", distro, "-u", user, "-e", *args]
    return args


def run_wsl_bytes(args: list[str], distro: str, user: str, timeout: int = 30) -> bytes:
    proc = subprocess.run(
        wsl_command(args, distro, user),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"WSL command failed (rc={proc.returncode}): {' '.join(args)} :: {err}")
    return proc.stdout


def load_verified_tracer_js(
    wsl_tracer_path: str,
    distro: str,
    user: str,
    local_override: Path | None = None,
) -> tuple[str, str, int]:
    """Read compiled validationTracerV0_7.js, verify SHA-256, strip trailing ';export{};'."""
    if local_override is not None:
        if local_override.suffix.lower() == ".ts":
            raise RuntimeError("Refusing to load TypeScript source (.ts); compiled validationTracerV0_7.js is required")
        raw = local_override.read_bytes()
    else:
        if wsl_tracer_path.endswith(".ts"):
            raise RuntimeError("Refusing to load TypeScript source (.ts); compiled validationTracerV0_7.js is required")
        raw = run_wsl_bytes(["cat", wsl_tracer_path], distro, user)

    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != EXPECTED_TRACER_JS_SHA256:
        raise RuntimeError(
            f"Compiled tracer JS SHA-256 mismatch: got {actual_sha}, expected {EXPECTED_TRACER_JS_SHA256} "
            f"(path={local_override or wsl_tracer_path})"
        )
    text = raw.decode("utf-8")
    # Match Rundler crates/sim/src/simulation/v0_7/tracer.rs:186:
    # include_str!("../../../tracer/dist/validationTracerV0_7.js").trim_end_matches(";export{};")
    trimmed = text
    while trimmed.endswith(";export{};"):
        trimmed = trimmed[: -len(";export{};")]
    return trimmed, actual_sha, len(raw)


def strip_tracer_js_suffix(js_text: str) -> str:
    trimmed = js_text
    while trimmed.endswith(";export{};"):
        trimmed = trimmed[: -len(";export{};")]
    return trimmed


def json_rpc_raw(
    port: int,
    method: str,
    params: list[Any],
    timeout: float = HTTP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Perform a JSON-RPC 2.0 POST to http://127.0.0.1:<port>/ and return parsed JSON."""
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = Request(
        f"http://{HOST}:{port}/",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
    except HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            raise RuntimeError(f"HTTP {err.code} on {method} (port {port}): {body[:400]}") from None
    except URLError as err:
        raise RuntimeError(f"RPC connection failed on {method} (port {port}): {err}") from None
    return json.loads(body)


def json_rpc(
    port: int,
    method: str,
    params: list[Any],
    timeout: float = HTTP_TIMEOUT_SECONDS,
) -> Any:
    reply = json_rpc_raw(port, method, params, timeout=timeout)
    if "error" in reply and reply["error"] is not None:
        raise RuntimeError(f"RPC {method} error: {json.dumps(reply['error'])}")
    return reply["result"]


def http_get_text(port: int, path: str, timeout: float = 5.0) -> tuple[int, str]:
    req = Request(f"http://{HOST}:{port}{path}", method="GET")
    with urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read().decode("utf-8")


def wait_tx_receipt(tx_hash: str, timeout: float = 30.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rcpt = json_rpc(ANVIL_PORT, "eth_getTransactionReceipt", [tx_hash])
        if rcpt is not None:
            return rcpt
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for transaction receipt {tx_hash}")


def send_impersonated_tx(
    sender: str,
    to: str | None,
    data: str,
    value_wei: int = 0,
    gas: int = 12_000_000,
) -> dict[str, Any]:
    tx: dict[str, Any] = {
        "from": to_checksum_address(sender),
        "data": data,
        "gas": hex(gas),
        "value": hex(value_wei),
    }
    if to is not None:
        tx["to"] = to_checksum_address(to)
    tx_hash = json_rpc(ANVIL_PORT, "eth_sendTransaction", [tx])
    rcpt = wait_tx_receipt(tx_hash)
    if int(rcpt["status"], 16) != 1:
        raise RuntimeError(f"Setup transaction reverted: tx={tx_hash} to={to} status={rcpt['status']}")
    return rcpt


def parse_duration_seconds(duration_str: str) -> float:
    """Parse a Rundler duration string such as '90s' or '1m30s' into positive seconds."""
    s = duration_str.strip()
    if not s:
        raise ValueError("Empty duration string")
    m = re.fullmatch(r"(?:(\d+)h)?(?:(\d+)m)?(?:(\d+(?:\.\d+)?)s)?", s)
    if not m or not any(m.groups()):
        raise ValueError(f"Unsupported duration format: {duration_str!r}")
    hours = int(m.group(1) or 0)
    minutes = int(m.group(2) or 0)
    secs = float(m.group(3) or 0.0)
    total = hours * 3600.0 + minutes * 60.0 + secs
    if total <= 0:
        raise ValueError(f"Duration must be > 0s, got {duration_str!r}")
    return total


def derive_userop_receipt_wait_seconds(tracer_timeout: str) -> float:
    """Derive wait_userop_receipt total timeout from loaded profile TRACER_TIMEOUT: tracer + 60s (S-A).

    Nesting rule: tracer (90s) < wait (150s) <= script per-request HTTP timeout (150s).
    wait_userop_receipt is a polling loop issuing separate eth_getUserOperationReceipt HTTP
    requests (0.25s sleep), so a 150s total wait does not collide with the 150s per-request timeout.
    """
    return parse_duration_seconds(tracer_timeout) + RECEIPT_WAIT_HEADROOM_SECONDS


def wait_userop_receipt(userop_hash: str, tracer_timeout: str) -> dict[str, Any]:
    """Poll eth_getUserOperationReceipt until included or profile-derived timeout expires (S-A)."""
    timeout = derive_userop_receipt_wait_seconds(tracer_timeout)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rcpt = json_rpc(RUNDLER_PORT, "eth_getUserOperationReceipt", [userop_hash])
        if rcpt is not None:
            return rcpt
        time.sleep(0.25)
    raise RuntimeError(
        f"Timed out waiting for UserOperation receipt {userop_hash} after {timeout:.1f}s "
        f"(derived from TRACER_TIMEOUT={tracer_timeout!r} + {RECEIPT_WAIT_HEADROOM_SECONDS:.0f}s)"
    )


# ---------------------------------------------------------------------------
# ABI introspection helpers for contracts/out/*.json
# ---------------------------------------------------------------------------
def load_contract_artifact(repo: Path, contract_name: str) -> dict[str, Any]:
    direct = repo / "contracts" / "out" / f"{contract_name}.sol" / f"{contract_name}.json"
    if direct.exists():
        return json.loads(direct.read_text(encoding="utf-8"))
    out_dir = repo / "contracts" / "out"
    if out_dir.exists():
        matches = sorted(out_dir.rglob(f"{contract_name}.json"))
        if matches:
            return json.loads(matches[0].read_text(encoding="utf-8"))
    raise FileNotFoundError(f"Compiled Foundry artifact not found for {contract_name} under {out_dir}")


def find_abi_function(abi: list[dict[str, Any]], names: list[str]) -> dict[str, Any] | None:
    by_name = {item.get("name"): item for item in abi if item.get("type") == "function"}
    for name in names:
        if name in by_name:
            return by_name[name]
    return None


def abi_fn_selector(fn_item: dict[str, Any]) -> bytes:
    sig = f"{fn_item['name']}({','.join(inp['type'] for inp in fn_item.get('inputs', []))})"
    return keccak256(sig.encode("utf-8"))[:4]


def encode_abi_call(fn_item: dict[str, Any], values: list[Any]) -> str:
    types = [inp["type"] for inp in fn_item.get("inputs", [])]
    return "0x" + (abi_fn_selector(fn_item) + abi_encode_tuple(types, values)).hex()


def find_constructor(abi: list[dict[str, Any]]) -> dict[str, Any] | None:
    for item in abi:
        if item.get("type") == "constructor":
            return item
    return None


def encode_mldsa_validator_ctor_args(val_abi: list[dict[str, Any]], key_factory_addr: str) -> bytes:
    """Encode MLDSAValidator(address mldsaKeyFactory_) constructor args explicitly by type."""
    ctor = find_constructor(val_abi)
    if ctor is None:
        raise ValueError("MLDSAValidator ABI missing constructor")
    types = [inp["type"] for inp in ctor.get("inputs", [])]
    if types != ["address"]:
        raise ValueError(f"Unexpected MLDSAValidator constructor types: {types} (expected ['address'])")
    return abi_encode_tuple(types, [key_factory_addr])


def encode_account_factory_ctor_args(
    af_abi: list[dict[str, Any]],
    entry_point: str,
    storage_mode: int,
    mldsa_validator: str,
) -> bytes:
    """Encode AccountFactory(address entryPoint_, uint8 storageMode_, address mldsaValidator_, uint48 delay) by type."""
    if isinstance(storage_mode, bool) or not isinstance(storage_mode, int) or storage_mode not in (STORAGE_MODE_A, STORAGE_MODE_B):
        raise ValueError(f"Invalid StorageMode value {storage_mode!r}; expected {STORAGE_MODE_A} (A) or {STORAGE_MODE_B} (B)")
    ctor = find_constructor(af_abi)
    if ctor is None:
        raise ValueError("AccountFactory ABI missing constructor")
    types = [inp["type"] for inp in ctor.get("inputs", [])]
    if types != ["address", "uint8", "address", "uint48"]:
        raise ValueError(
            f"Unexpected AccountFactory constructor types: {types} (expected ['address', 'uint8', 'address', 'uint48'])"
        )
    return abi_encode_tuple(types, [entry_point, storage_mode, mldsa_validator, 48 * 3600])


def encode_account_factory_call(fn_item: dict[str, Any], owner: str, salt: str) -> str:
    """Encode AccountFactory.createAccount(address,bytes32) or getAddress(address,bytes32) by type."""
    types = [inp["type"] for inp in fn_item.get("inputs", [])]
    if types != ["address", "bytes32"]:
        raise ValueError(
            f"Unexpected AccountFactory.{fn_item.get('name')} input types: {types} (expected ['address', 'bytes32'])"
        )
    return encode_abi_call(fn_item, [owner, salt])


def encode_mldsa_register_call(
    fn_item: dict[str, Any],
    pk_bytes: bytes,
    param_set: int = ML_DSA_44_PARAM_SET,
) -> str:
    """Encode MLDSAKeyFactory.registerA(uint8,bytes) or registerT(uint8,bytes) by type."""
    types = [inp["type"] for inp in fn_item.get("inputs", [])]
    if types == ["uint8", "bytes"]:
        return encode_abi_call(fn_item, [param_set, pk_bytes])
    raise ValueError(
        f"Unexpected MLDSAKeyFactory.{fn_item.get('name')} input types: {types} (expected ['uint8', 'bytes'])"
    )


def _rlp_encode_short_bytes(data: bytes) -> bytes:
    if len(data) == 1 and data[0] < 0x80:
        return data
    if len(data) <= 55:
        return bytes([0x80 + len(data)]) + data
    raise ValueError(f"RLP helper supports <=55 bytes, got {len(data)}")


def _compute_create_address(deployer: str, nonce: int) -> str:
    """Compute Ethereum CREATE address for deployer + small nonce."""
    sender_bytes = bytes.fromhex(deployer.removeprefix("0x"))
    if len(sender_bytes) != 20:
        raise ValueError(f"Invalid deployer address: {deployer}")
    if nonce < 0:
        raise ValueError(f"Negative nonce: {nonce}")
    nonce_rlp = b"\x80" if nonce == 0 else _rlp_encode_short_bytes(nonce.to_bytes((nonce.bit_length() + 7) // 8, "big"))
    payload = _rlp_encode_short_bytes(sender_bytes) + nonce_rlp
    if len(payload) > 55:
        raise ValueError("RLP list payload unexpectedly >55 bytes")
    rlp = bytes([0xC0 + len(payload)]) + payload
    return to_checksum_address("0x" + keccak256(rlp)[-20:].hex())


def _compute_create2_address(factory: str, salt: str, init_code: bytes) -> str:
    """Compute Ethereum CREATE2 address for (factory, salt, init_code)."""
    fac_bytes = bytes.fromhex(factory.removeprefix("0x"))
    salt_bytes = _b32(salt)
    if len(fac_bytes) != 20:
        raise ValueError(f"Invalid factory address: {factory}")
    digest = keccak256(b"\xff" + fac_bytes + salt_bytes + keccak256(init_code))
    return to_checksum_address("0x" + digest[-20:].hex())


# ---------------------------------------------------------------------------
# ERC-7562 programmatic assertion engine (mapped to refs/erc-7562.md)
# ---------------------------------------------------------------------------
def _normalize_slot_int(slot_key: str) -> int:
    s = slot_key.lower()
    if s.startswith("0x"):
        return int(s, 16)
    return int(s, 16)


def evaluate_tracer_output(
    tracer_output: dict[str, Any],
    sender: str,
    mode: int,
    mldsa_validator: str | None = None,
    expected_a_addr: str | None = None,
    expected_t_addr: str | None = None,
    code_hashes_before: dict[str, str] | None = None,
    code_hashes_after: dict[str, str] | None = None,
    check_deployed_at_lengths: bool = True,
    trace_method: str | None = None,
) -> list[dict[str, Any]]:
    """Run all programmatic ERC-7562 assertions on a raw validationTracerV0_7 output."""
    sender_lc = sender.lower()
    validator_lc = mldsa_validator.lower() if mldsa_validator else None
    a_lc = expected_a_addr.lower() if expected_a_addr else None
    t_lc = expected_t_addr.lower() if expected_t_addr else None

    assertions: list[dict[str, Any]] = []

    def add(
        check_id: str,
        rule: str,
        passed: bool,
        observed: Any,
        expected: Any,
        extra: dict[str, Any] | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "check": check_id,
            "erc7562Rule": rule,
            "pass": bool(passed),
            "observed": observed,
            "expected": expected,
        }
        if extra:
            entry.update(extra)
        assertions.append(entry)

    levels = tracer_output.get("callsFromEntryPoint") or []
    # 1. OP-020: callsFromEntryPoint exists and oog is not true (N-C).
    # Locked validationTracerV0_7.js (refs/validationTracerV0_7.ts:269-274) only sets `oog: true`
    # when out-of-gas occurs; an absent `oog` key is therefore positive evidence of no OOG.
    oog_keys_present = any("oog" in lvl for lvl in levels)
    any_oog = any(lvl.get("oog") is True for lvl in levels)
    is_handle_ops_cutoff = bool(trace_method and "handleOps" in trace_method)
    if any_oog:
        oog_verdict = "fail"
    elif not oog_keys_present:
        oog_verdict = OP020_ABSENT_OOG_VERDICT
    else:
        oog_verdict = "pass"
    level_count_verdict = (
        "not-applicable (handleOps cutoff emits single validation frame)"
        if is_handle_ops_cutoff
        else ("pass" if len(levels) >= 1 else "fail")
    )
    op020_pass = len(levels) >= 1 and not any_oog
    op020_verdict = (
        "fail"
        if not op020_pass
        else (OP020_ABSENT_OOG_VERDICT if not oog_keys_present else "pass")
    )
    add(
        "callsFromEntryPoint_exists_and_no_oog",
        "OP-020",
        op020_pass,
        {
            "levelCount": len(levels),
            "levelCountVerdict": level_count_verdict,
            "anyOog": any_oog,
            "oogKeyPresent": oog_keys_present,
            "oogVerdict": oog_verdict,
        },
        {
            "levelCount": ">=1",
            "anyOog": False,
        },
        extra={
            "verdict": op020_verdict,
            "note": (
                "validationTracerV0_7.js only writes 'oog: true' when an out-of-gas condition triggers "
                "(refs/validationTracerV0_7.ts:269-274), so absence of 'oog' is positive evidence of no OOG "
                "(pass (absent => no OOG per tracer semantics))."
            ),
        },
    )

    # Locate the sender validation level (topLevelTargetAddress == sender, else level 0)
    val_level: dict[str, Any] = {}
    for lvl in levels:
        if str(lvl.get("topLevelTargetAddress", "")).lower() == sender_lc:
            val_level = lvl
            break
    if not val_level and levels:
        val_level = levels[0]

    opcodes = {str(k).upper(): v for k, v in (val_level.get("opcodes") or {}).items()}
    access = {str(k).lower(): v for k, v in (val_level.get("access") or {}).items()}
    contract_info = {str(k).lower(): v for k, v in (val_level.get("contractInfo") or {}).items()}
    ext_code_access = {str(k).lower(): v for k, v in (val_level.get("extCodeAccessInfo") or {}).items()}

    # 2. OP-011: zero banned opcodes
    banned_hits = sorted(op for op in opcodes if op in ERC7562_BANNED_OPCODES_OP011)
    add("zero_banned_opcodes", "OP-011", len(banned_hits) == 0, banned_hits, [])

    # 3. OP-012: GAS opcode only immediately before *CALL (tracer records GAS iff unfollowed)
    gas_count = opcodes.get("GAS", 0)
    add("gas_only_before_call", "OP-012", gas_count == 0, gas_count, 0)

    # 4. OP-031/OP-032: no contract creation opcodes in deployed-account validation
    creation_hits = sorted(op for op in opcodes if op in ERC7562_CREATION_OPCODES)
    add("zero_creation_opcodes", "OP-031/OP-032", len(creation_hits) == 0, creation_hits, [])

    # 5. OP-070: zero transient storage opcodes
    transient_hits = sorted(op for op in opcodes if op in ERC7562_TRANSIENT_OPCODES)
    add("zero_transient_storage", "OP-070", len(transient_hits) == 0, transient_hits, [])

    # 6. OP-080: zero BALANCE / SELFBALANCE for unstaked sender
    balance_hits = sorted(op for op in opcodes if op in ERC7562_BALANCE_OPCODES)
    add("zero_balance_opcodes", "OP-080", len(balance_hits) == 0, balance_hits, [])

    # 7. STO-010: storage reads strictly within sender S+0..S+4 by mode, zero G-slots
    base_s = key_registry_base_slot(sender)
    base_g = guardian_base_slot(sender)
    if mode == 1:
        allowed_offsets = {0, 1}
    elif mode == 2:
        allowed_offsets = {0, 1, 2, 3, 4}
    elif mode == 3:
        allowed_offsets = {1, 2, 3, 4}
    else:
        allowed_offsets = {0, 1, 2, 3, 4}
    allowed_slots = {base_s + off for off in allowed_offsets}

    sender_access = access.get(sender_lc) or {"reads": {}, "writes": {}}
    sender_read_ints = [_normalize_slot_int(k) for k in (sender_access.get("reads") or {}).keys()]
    disallowed_sender_reads = []
    guardian_slot_reads = []
    s_offsets_read: list[int] = []
    for slot_int in sender_read_ints:
        if 0 <= slot_int - base_s <= 64:
            s_offsets_read.append(slot_int - base_s)
        if 0 <= slot_int - base_g <= 64:
            guardian_slot_reads.append(hex(slot_int))
        if slot_int not in allowed_slots:
            disallowed_sender_reads.append(hex(slot_int))

    if mode == 3:
        pq_skipped_s0_ok = 0 not in s_offsets_read
        pq_skipped_s0_obs: Any = pq_skipped_s0_ok
        pq_skipped_s0_exp: Any = True
        pq_skipped_s0_verdict = "pass" if pq_skipped_s0_ok else "fail"
    else:
        pq_skipped_s0_ok = True
        pq_skipped_s0_obs = "not-applicable"
        pq_skipped_s0_exp = "not-applicable"
        pq_skipped_s0_verdict = "not-applicable"
    add(
        "sender_storage_reads_in_expected_S_range",
        "STO-010",
        len(sender_read_ints) >= 1 and len(disallowed_sender_reads) == 0 and len(guardian_slot_reads) == 0 and pq_skipped_s0_ok,
        {
            "mode": mode,
            "sOffsetsRead": sorted(set(s_offsets_read)),
            "disallowedReads": disallowed_sender_reads,
            "guardianSlotReads": guardian_slot_reads,
            "pqSkippedS0": pq_skipped_s0_obs,
            "pqSkippedS0Verdict": pq_skipped_s0_verdict,
        },
        {
            "allowedSOffsets": sorted(allowed_offsets),
            "disallowedReads": [],
            "guardianSlotReads": [],
            "pqSkippedS0": pq_skipped_s0_exp,
        },
    )

    # 8. STO-010 / STO-021 / STO-031..033: zero write slots anywhere & zero external storage reads
    total_writes = {
        addr: list((info.get("writes") or {}).keys())
        for addr, info in access.items()
        if info.get("writes")
    }
    external_storage_addrs = sorted(
        addr for addr, info in access.items()
        if addr != sender_lc and ((info.get("reads") or {}) or (info.get("writes") or {}))
    )
    add(
        "zero_validation_writes_and_zero_external_storage_reads",
        "STO-010/STO-021/STO-031-033",
        len(total_writes) == 0 and len(external_storage_addrs) == 0,
        {"writeAddresses": total_writes, "externalStorageAddresses": external_storage_addrs},
        {"writeAddresses": {}, "externalStorageAddresses": []},
    )

    # 9. OP-041 / OP-042: zero undeployed addresses; Hybrid/PQ show MLDSAValidator + A(12289) + T(3137)
    empty_code_addrs = sorted(
        addr for addr, info in contract_info.items()
        if int(info.get("length", 0)) == 0
    )
    at_checks_ok = True
    at_observed: dict[str, Any] = {"emptyCodeAddresses": empty_code_addrs}
    if mode in (2, 3) and check_deployed_at_lengths:
        if validator_lc:
            v_info = contract_info.get(validator_lc)
            at_observed["mldsaValidator"] = v_info
            if not v_info or int(v_info.get("length", 0)) != LOCKED_RUNTIME_SHAS["MLDSAValidator"][0]:
                at_checks_ok = False
        if a_lc:
            a_info = contract_info.get(a_lc)
            at_observed["derivedA"] = {
                "address": a_lc,
                "contractInfo": a_info,
                "extCodeAccess": ext_code_access.get(a_lc),
            }
            if not a_info or int(a_info.get("length", 0)) != EXPECTED_A_CODE_LENGTH or not str(a_info.get("header", "")).lower().startswith("0x00"):
                at_checks_ok = False
        else:
            a_matches = [
                (addr, info) for addr, info in contract_info.items()
                if int(info.get("length", 0)) == EXPECTED_A_CODE_LENGTH
                and str(info.get("header", "")).lower().startswith("0x00")
            ]
            at_observed["derivedAByLength"] = a_matches
            if not a_matches:
                at_checks_ok = False
        if t_lc:
            t_info = contract_info.get(t_lc)
            at_observed["derivedT"] = {
                "address": t_lc,
                "contractInfo": t_info,
                "extCodeAccess": ext_code_access.get(t_lc),
            }
            if not t_info or int(t_info.get("length", 0)) != EXPECTED_T_CODE_LENGTH or not str(t_info.get("header", "")).lower().startswith("0x00"):
                at_checks_ok = False
        else:
            t_matches = [
                (addr, info) for addr, info in contract_info.items()
                if int(info.get("length", 0)) == EXPECTED_T_CODE_LENGTH
                and str(info.get("header", "")).lower().startswith("0x00")
            ]
            at_observed["derivedTByLength"] = t_matches
            if not t_matches:
                at_checks_ok = False
    add(
        "deployed_code_only_and_validator_AT_present",
        "OP-041/OP-042",
        len(empty_code_addrs) == 0 and at_checks_ok,
        at_observed,
        {
            "emptyCodeAddresses": [],
            "mldsaValidatorLength": LOCKED_RUNTIME_SHAS["MLDSAValidator"][0] if mode in (2, 3) else "n/a",
            "derivedALength": EXPECTED_A_CODE_LENGTH if mode in (2, 3) else "n/a",
            "derivedTLength": EXPECTED_T_CODE_LENGTH if mode in (2, 3) else "n/a",
        },
    )

    # 10. OP-061 / OP-062 + project PQ-no-ecrecover (N-B):
    # - OP-061: no value-carrying calls except to EntryPoint
    # - OP-062: any call targeting the EIP-1352 precompile address space (0x0000..0xFFFF) must
    #           be in the ERC-7562 stateless precompile allow-list (0x01..0x11, 0x100 P256VERIFY)
    # - Project rule: PQ mode (mode == 3) never invokes ecrecover (0x01)
    calls = tracer_output.get("calls") or []
    value_calls = []
    allowed_precompile_calls = []
    disallowed_precompile_calls = []
    ecrecover_calls = []
    for entry in calls:
        if "to" not in entry:
            continue
        to_addr = str(entry.get("to", "")).lower()
        val_raw = entry.get("value")
        val_int = 0
        if isinstance(val_raw, int):
            val_int = val_raw
        elif isinstance(val_raw, str) and val_raw not in ("", "0", "0x", "0x0"):
            val_int = int(val_raw, 16) if val_raw.startswith("0x") else int(val_raw)
        if val_int > 0 and to_addr != ENTRY_POINT_V07.lower():
            value_calls.append({"to": to_addr, "value": val_int})
        try:
            to_int = int(to_addr, 16)
        except ValueError:
            to_int = -1
        if 0 <= to_int <= ERC7562_PRECOMPILE_RANGE_MAX:
            if to_int in ERC7562_ALLOWED_PRECOMPILES_OP062:
                allowed_precompile_calls.append({"to": to_addr, "precompileInt": to_int})
            else:
                disallowed_precompile_calls.append({"to": to_addr, "precompileInt": to_int})
        if to_int == 1:
            ecrecover_calls.append(entry)
    op062_ok = len(disallowed_precompile_calls) == 0
    pq_no_ecrecover = (len(ecrecover_calls) == 0) if mode == 3 else True
    add(
        "no_unauthorized_value_calls_allowed_precompiles_and_pq_excludes_ecrecover",
        "OP-061/OP-062 + project PQ-no-ecrecover",
        len(value_calls) == 0 and op062_ok and pq_no_ecrecover,
        {
            "unauthorizedValueCalls": value_calls,
            "allowedPrecompileCalls": allowed_precompile_calls,
            "disallowedPrecompileCalls": disallowed_precompile_calls,
            "ecrecoverCallCount": len(ecrecover_calls),
            "pqEcrecoverVerdict": ("pass" if pq_no_ecrecover else "fail") if mode == 3 else "not-applicable",
        },
        {
            "unauthorizedValueCalls": [],
            "disallowedPrecompileCalls": [],
            "allowedPrecompileInts": sorted(ERC7562_ALLOWED_PRECOMPILES_OP062),
            "pqEcrecoverCallCount": 0 if mode == 3 else "not-applicable",
        },
    )

    # 11. COD-010 harness proxy: pre-submit (latest) vs inclusion-block code-hash sets identical & non-empty (S4)
    if code_hashes_before is not None and code_hashes_after is not None:
        empty_hashes = [a for a, h in code_hashes_after.items() if h.lower() == EMPTY_CODE_HASH.lower()]
        cod_ok = (
            len(code_hashes_before) > 0
            and code_hashes_before == code_hashes_after
            and len(empty_hashes) == 0
        )
        add(
            "codehash_identical_pre_submit_vs_inclusion_block",
            "COD-010",
            cod_ok,
            {
                "label": COD010_PROXY_LABEL,
                "addressCount": len(code_hashes_before),
                "identical": code_hashes_before == code_hashes_after,
                "emptyCodeHashes": empty_hashes,
            },
            {"addressCount": ">0", "identical": True, "emptyCodeHashes": []},
            extra={"label": COD010_PROXY_LABEL, "note": COD010_PROXY_NOTE},
        )

    return assertions


# ---------------------------------------------------------------------------
# Isolated OP-041 probe contract (compiled strictly inside --scratch-dir)
# ---------------------------------------------------------------------------
OP041_PROBE_SOLIDITY = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// @notice Isolated Phase 7 T2 negative-control account per ADR-013:53.
/// Lives strictly in the external scratch directory (never contracts/src/).
/// Probes an undeployed address with EXTCODESIZE (without ISZERO) and returns 0
/// so EntryPoint succeeds and ONLY an active ERC-7562 JS tracer rejects OP-041.
contract Op041ProbeAccount {
    address public immutable entryPoint;
    address public immutable emptyTarget;

    constructor(address _entryPoint, address _emptyTarget) {
        entryPoint = _entryPoint;
        emptyTarget = _emptyTarget;
    }

    function validateUserOp(
        PackedUserOperation calldata,
        bytes32,
        uint256 missingAccountFunds
    ) external returns (uint256) {
        require(msg.sender == entryPoint, "only EP");
        address target = emptyTarget;
        uint256 size;
        assembly {
            size := extcodesize(target)
        }
        if (missingAccountFunds > 0) {
            (bool ok, ) = payable(entryPoint).call{value: missingAccountFunds}("");
            require(ok, "pay failed");
        }
        return size == type(uint256).max ? 1 : 0;
    }

    function noop() external {}

    receive() external payable {}
}
"""


def compile_op041_probe_in_scratch(scratch_dir: Path, distro: str, user: str) -> dict[str, Any]:
    """Compile Op041ProbeAccount strictly inside scratch_dir using WSL forge build."""
    proj_dir = scratch_dir / "op041-probe"
    src_dir = proj_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (proj_dir / "foundry.toml").write_text(
        "[profile.default]\nsrc = 'src'\nout = 'out'\nlibs = []\nsolc_version = '0.8.30'\nevm_version = 'prague'\n",
        encoding="utf-8",
    )
    (src_dir / "Op041ProbeAccount.sol").write_text(OP041_PROBE_SOLIDITY, encoding="utf-8")

    wsl_proj = win_to_wsl_path(proj_dir)
    proc = subprocess.run(
        wsl_command([WSL_FORGE_BIN, "build", "--root", wsl_proj, "--offline"], distro, user),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        # Retry without --offline if solc cache lookup needs default flags (still local)
        proc = subprocess.run(
            wsl_command([WSL_FORGE_BIN, "build", "--root", wsl_proj], distro, user),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
            check=False,
        )
    if proc.returncode != 0:
        raise RuntimeError(f"forge build failed for Op041ProbeAccount: {proc.stderr or proc.stdout}")
    artifact_path = proj_dir / "out" / "Op041ProbeAccount.sol" / "Op041ProbeAccount.json"
    return json.loads(artifact_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Environment guard (S3) & profile timeout loader (S1)
# ---------------------------------------------------------------------------
def assert_no_binary_overrides(env: dict[str, str] | os._Environ[str] | None = None) -> None:
    """Refuse to run T2 harness when RUNDLER_BIN or ANVIL_BIN override is set (S3)."""
    check_env = os.environ if env is None else env
    for var in ("RUNDLER_BIN", "ANVIL_BIN"):
        if check_env.get(var):
            raise RuntimeError(
                f"Refusing to run Phase 7 T2 harness with {var} set in environment; "
                f"unset {var} so the SHA-256-verified locked binary path is guaranteed to execute."
            )


def load_profile_tracer_timeout(repo: Path, profile: str) -> str:
    """Read TRACER_TIMEOUT from the selected Rundler env profile; fail loudly if absent (N-H)."""
    searched: list[Path] = []
    for base in (repo, REPO_GUESS):
        pfile = base / "bundler" / "rundler" / profile
        if pfile in searched:
            continue
        searched.append(pfile)
        if pfile.exists():
            kv = dict(
                line.split("=", 1)
                for line in pfile.read_text(encoding="utf-8").splitlines()
                if "=" in line
            )
            val = kv.get("TRACER_TIMEOUT", "").strip()
            if not val:
                raise RuntimeError(
                    f"TRACER_TIMEOUT is missing or empty in profile file {pfile} "
                    f"(silent default forbidden per N-H)"
                )
            parse_duration_seconds(val)
            return val
    raise RuntimeError(
        f"Profile file '{profile}' not found in {[str(p) for p in searched]} "
        f"(cannot load TRACER_TIMEOUT; silent default forbidden per N-H)"
    )


# ---------------------------------------------------------------------------
# Rundler + Anvil lifecycle wrapper (reuses T1 bundler/rundler/start_local.py)
# ---------------------------------------------------------------------------
class LocalStackRunner:
    """Starts Anvil + Rundler by driving T1's bundler/rundler/start_local.py."""

    def __init__(self, repo: Path, profile: str, distro: str, user: str) -> None:
        self.repo = repo
        self.profile = profile
        self.distro = distro
        self.user = user
        self.proc: subprocess.Popen[str] | None = None
        self.log_lines: list[str] = []
        self._lock = threading.Lock()
        self._reader_thread: threading.Thread | None = None
        self._secret_keys_to_redact: list[str] = []
        self.signer_address: str = ""

    def register_secret_for_redaction(self, key_hex: str) -> None:
        raw = key_hex.removeprefix("0x")
        self._secret_keys_to_redact.append(key_hex)
        self._secret_keys_to_redact.append(raw)

    def _reader(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        for line in self.proc.stdout:
            with self._lock:
                self.log_lines.append(line)

    def start(self) -> None:
        assert_no_binary_overrides()
        eph_key, eph_addr = generate_ephemeral_keypair()
        self.signer_address = eph_addr
        self.register_secret_for_redaction(eph_key)

        env = os.environ.copy()
        env["SIGNER_PRIVATE_KEYS"] = eph_key
        env["DEV_SIGNER_ADDRESS"] = eph_addr
        env.setdefault("RUST_LOG", "info,rundler_sim=debug,rundler_pool=debug,rundler_builder=debug")
        if is_windows_host():
            existing_wslenv = env.get("WSLENV", "")
            needed = ["SIGNER_PRIVATE_KEYS", "DEV_SIGNER_ADDRESS", "RUST_LOG"]
            parts = [p for p in existing_wslenv.split(":") if p]
            for name in needed:
                if name not in parts:
                    parts.append(name)
            env["WSLENV"] = ":".join(parts)

        wsl_start_script = win_to_wsl_path(self.repo / "bundler" / "rundler" / "start_local.py")
        cmd = wsl_command(["python3", "-B", wsl_start_script, "--profile", self.profile], self.distro, self.user)
        self.proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._reader_thread = threading.Thread(target=self._reader, daemon=True)
        self._reader_thread.start()

        # Wait for health check via T1's health_check.py semantics (/health == "ok" & v0.7 EP only).
        deadline = time.monotonic() + 45.0
        last_err = ""
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"start_local.py exited prematurely (rc={self.proc.returncode}); "
                    f"tail:\n{''.join(self.get_redacted_logs()[-40:])}"
                )
            try:
                status, health_body = http_get_text(RUNDLER_PORT, "/health", timeout=2.0)
                if status == 200 and json.loads(health_body) == "ok":
                    eps = json_rpc(RUNDLER_PORT, "eth_supportedEntryPoints", [], timeout=3.0)
                    if eps == [ENTRY_POINT_V07]:
                        return
                    last_err = f"Unexpected entryPoints: {eps}"
            except Exception as err:  # noqa: BLE001
                last_err = str(err)
            time.sleep(0.3)
        raise RuntimeError(f"Timed out waiting for Rundler ({self.profile}): {last_err}")

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            # First signal start_local.py gracefully inside WSL, then terminate wrapper.
            if is_windows_host():
                subprocess.run(
                    wsl_command(["pkill", "-TERM", "-f", "bundler/rundler/start_local.py"], self.distro, self.user),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            try:
                self.proc.terminate()
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self._reader_thread is not None:
            self._reader_thread.join(timeout=3)
        # Ensure zero leftover processes on ports 3000/8080/8545.
        for port in (RUNDLER_PORT, METRICS_PORT, ANVIL_PORT):
            if _is_port_open(port):
                if is_windows_host():
                    subprocess.run(
                        wsl_command(["pkill", "-TERM", "-x", "rundler"], self.distro, self.user),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                    subprocess.run(
                        wsl_command(["pkill", "-TERM", "-x", "anvil"], self.distro, self.user),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                time.sleep(0.5)

    def get_redacted_logs(self) -> list[str]:
        with self._lock:
            raw_lines = list(self.log_lines)
        return [redact_text(line, self._secret_keys_to_redact) for line in raw_lines]

    def run_health_check_script(self) -> str:
        """Invoke T1's bundler/rundler/health_check.py directly to verify /health & EntryPoint."""
        wsl_hc = win_to_wsl_path(self.repo / "bundler" / "rundler" / "health_check.py")
        out = run_wsl_bytes(["python3", "-B", wsl_hc, "--port", str(RUNDLER_PORT)], self.distro, self.user, timeout=15)
        return out.decode("utf-8", errors="replace").strip()

    def assert_no_secrets_in_text(self, text: str, label: str) -> None:
        low = text.lower()
        for secret in self._secret_keys_to_redact:
            if secret and secret.lower() in low:
                raise RuntimeError(f"Redaction check failed: ephemeral key material found in {label}")


def _is_port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((HOST, port)) == 0


def redact_text(text: str, secrets_list: list[str]) -> str:
    out = text
    for secret in secrets_list:
        if secret:
            out = re.sub(re.escape(secret), "[REDACTED_TEST_KEY]", out, flags=re.IGNORECASE)
    return out


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
UNSAFE_MODE_RE = re.compile(r"^\s*unsafe_mode:\s*(true|false)\b", re.MULTILINE | re.IGNORECASE)
ENABLE_UNSAFE_FALLBACK_RE = re.compile(r"^\s*enable_unsafe_fallback:\s*(true|false)\b", re.MULTILINE | re.IGNORECASE)
RESOLVED_RUNDLER_BIN_RE = re.compile(r"^\s*Resolved RUNDLER_BIN:\s*(\S+)\s*$", re.MULTILINE)
RESOLVED_RUNDLER_SHA_RE = re.compile(r"^\s*Resolved RUNDLER_BIN_SHA256:\s*([0-9a-fA-F]{64})\s*$", re.MULTILINE)
BUNDLE_PROPOSAL_GAS_RE = re.compile(
    r"^\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r".*?Bundle proposal after gas limit had (\d+) ops and (\d+) gas limit\b"
)
SELECTED_BUNDLE_OPS_RE = re.compile(
    r"^\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r".*?Selected bundle\b.*?Ops:\s*\[([^\]]*)\]"
)
SELECTED_BUNDLE_OP_PAIR_RE = re.compile(
    r"\(\s*(0x[0-9a-fA-F]{40})\s*,\s*(0x[0-9a-fA-F]{64})\s*\)"
)


def strip_ansi(text: str) -> str:
    """Strip ANSI CSI colour/formatting escape codes from log text."""
    return ANSI_ESCAPE_RE.sub("", text)


def _parse_iso_utc(ts: str) -> datetime:
    norm = ts.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_resolved_rundler_binary_log(
    log_text: str,
    expected_path: str = WSL_RUNDLER_BIN,
    expected_sha256: str = EXPECTED_RUNDLER_BIN_SHA256,
) -> dict[str, Any]:
    """Verify start_local.py logged the exact locked WSL Rundler binary path and SHA-256 (N-G)."""
    clean = strip_ansi(log_text)
    path_matches = RESOLVED_RUNDLER_BIN_RE.findall(clean)
    sha_matches = [m.lower() for m in RESOLVED_RUNDLER_SHA_RE.findall(clean)]
    path_ok = len(path_matches) == 1 and path_matches[0] == expected_path
    sha_ok = len(sha_matches) == 1 and sha_matches[0] == expected_sha256.lower()
    return {
        "resolvedPathMatches": path_matches,
        "resolvedSha256Matches": sha_matches,
        "expectedPath": expected_path,
        "expectedSha256": expected_sha256.lower(),
        "resolvedPathVerified": path_ok,
        "resolvedSha256Verified": sha_ok,
        "resolvedBinaryVerified": path_ok and sha_ok,
    }


def parse_rundler_startup_log(log_text: str, expected_max_verif_gas: int) -> dict[str, Any]:
    """Verify raw Rundler startup dump strictly reflects unsafe=false, locked chain-spec, and WSL binary (M2, N4, N-G)."""
    clean = strip_ansi(log_text)
    unsafe_mode_matches = [m.lower() for m in UNSAFE_MODE_RE.findall(clean)]
    enable_unsafe_fallback_matches = [m.lower() for m in ENABLE_UNSAFE_FALLBACK_RE.findall(clean)]
    unsafe_cli_flag_present = "--unsafe" in clean.lower()
    any_unsafe_true = (
        any(v == "true" for v in unsafe_mode_matches)
        or any(v == "true" for v in enable_unsafe_fallback_matches)
    )
    unsafe_flag_present = unsafe_cli_flag_present or any_unsafe_true
    # Strict verdict (M2): both fields must appear EXACTLY once, both must be false, and --unsafe must be absent.
    unsafe_false_verified = (
        len(unsafe_mode_matches) == 1
        and unsafe_mode_matches[0] == "false"
        and len(enable_unsafe_fallback_matches) == 1
        and enable_unsafe_fallback_matches[0] == "false"
        and not unsafe_cli_flag_present
    )

    # Structured ChainSpec / CommonArgs field parsing (N4)
    chain_id_31337_seen = bool(re.search(r"^\s*id:\s*31337\s*,?\s*$", clean, re.MULTILINE))
    block_gas_limit_60m_seen = bool(re.search(r"^\s*block_gas_limit:\s*60000000\s*,?\s*$", clean, re.MULTILINE))
    tx_gas_limit_16777216_seen = bool(re.search(r"^\s*transaction_gas_limit:\s*16777216\s*,?\s*$", clean, re.MULTILINE))
    max_verif_gas_seen = bool(
        re.search(rf"^\s*max_verification_gas:\s*{int(expected_max_verif_gas)}\s*,?\s*$", clean, re.MULTILINE)
    )
    eip7623_seen = bool(re.search(r"^\s*eip7623_enabled:\s*true\s*,?\s*$", clean, re.MULTILINE))
    resolved_binary = parse_resolved_rundler_binary_log(clean)

    return {
        "logByteLength": len(log_text.encode("utf-8")),
        "logLineCount": len(log_text.splitlines()),
        "unsafeFlagAbsent": not unsafe_flag_present,
        "unsafeFalseVerified": unsafe_false_verified,
        "unsafeModeMatches": unsafe_mode_matches,
        "enableUnsafeFallbackMatches": enable_unsafe_fallback_matches,
        "unsafeCliFlagPresent": unsafe_cli_flag_present,
        "chainId31337Seen": chain_id_31337_seen,
        "blockGasLimit60MSeen": block_gas_limit_60m_seen,
        "txGasLimit16777216Seen": tx_gas_limit_16777216_seen,
        "expectedMaxVerificationGas": expected_max_verif_gas,
        "maxVerificationGasSeen": max_verif_gas_seen,
        "eip7623Seen": eip7623_seen,
        "resolvedRundlerBinary": resolved_binary,
        "startupExcerpt": "\n".join(clean.splitlines()[:45]),
    }


def parse_bundle_proposal_gas(log_text: str) -> dict[str, Any]:
    """Extract ordered bundle proposal records paired with the next Selected bundle op hash(es) (M1, N-E)."""
    clean = strip_ansi(log_text)
    proposals: list[dict[str, Any]] = []
    orphan_selected_bundles: list[dict[str, Any]] = []
    pending: dict[str, Any] | None = None

    for line in clean.splitlines():
        m_prop = BUNDLE_PROPOSAL_GAS_RE.match(line)
        if m_prop:
            if pending is not None:
                # Previous proposal had no following Selected bundle line before next proposal (orphan/extra).
                proposals.append(pending)
            pending = {
                "timestampUtc": m_prop.group(1),
                "opsCount": int(m_prop.group(2)),
                "proposalGasLimit": int(m_prop.group(3)),
                "opHashes": [],
                "senders": [],
                "selectedBundleTimestampUtc": None,
                "selectedBundleMatched": False,
            }
            continue

        m_sel = SELECTED_BUNDLE_OPS_RE.match(line)
        if m_sel:
            sel_ts = m_sel.group(1)
            pairs = SELECTED_BUNDLE_OP_PAIR_RE.findall(m_sel.group(2))
            senders = [s.lower() for s, _ in pairs]
            hashes = [h.lower() for _, h in pairs]
            if pending is not None:
                pending["senders"] = senders
                pending["opHashes"] = hashes
                pending["selectedBundleTimestampUtc"] = sel_ts
                pending["selectedBundleMatched"] = (
                    len(hashes) == pending["opsCount"] and len(hashes) > 0
                )
                proposals.append(pending)
                pending = None
            else:
                orphan_selected_bundles.append({
                    "timestampUtc": sel_ts,
                    "senders": senders,
                    "opHashes": hashes,
                })

    if pending is not None:
        proposals.append(pending)

    return {
        "proposals": proposals,
        "orphanSelectedBundles": orphan_selected_bundles,
    }


def match_proposal_gas_to_ops(
    ops: list[tuple[str, dict[str, Any]]],
    parsed_proposals: dict[str, Any],
) -> dict[str, Any]:
    """Pair included ops to Rundler bundle proposals strictly by op hash from Selected bundle (M1, N-E).

    Fail-closed invariants:
    - Each proposal must pair with the next `Selected bundle ... Ops: [(sender, hash)]` line.
    - Every op must match by exact `userOpHash` to a unique proposal (0 => missing/mismatch, >1 => duplicate).
    - Proposal order must match sequential submission order (shuffled => FAIL) and fall inside
      `[submitStartedAtUtc, receiptObservedAtUtc]` when timestamps are present.
    - Any extra/orphan proposal line or orphan Selected bundle line fails `allMatched` (and shifts/breaks order).
    """
    proposals: list[dict[str, Any]] = list(parsed_proposals.get("proposals") or [])
    orphan_selected: list[dict[str, Any]] = list(parsed_proposals.get("orphanSelectedBundles") or [])

    unpaired_proposal_indices: list[int] = []
    by_hash: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for prop_idx, prop in enumerate(proposals):
        if not prop.get("selectedBundleMatched") or len(prop.get("opHashes") or []) != 1:
            unpaired_proposal_indices.append(prop_idx)
            continue
        op_h = str(prop["opHashes"][0]).lower()
        by_hash.setdefault(op_h, []).append((prop_idx, prop))

    expected_hash_set = {
        str(op_rec.get("userOpHash", "")).lower()
        for _, op_rec in ops
        if op_rec.get("userOpHash")
    }
    unknown_proposal_hashes = sorted(h for h in by_hash if h not in expected_hash_set)

    matched_count = 0
    unmatched_labels: list[str] = []
    unmatched_reasons: dict[str, str] = {}
    matched_gases: list[int] = []
    within_target_count = 0
    over_target_count = 0

    for idx, (op_label, op_rec) in enumerate(ops):
        op_hash = str(op_rec.get("userOpHash") or "").lower()
        start_s = op_rec.get("submitStartedAtUtc")
        end_s = op_rec.get("receiptObservedAtUtc")
        matched = False
        reason = ""

        if not re.fullmatch(r"0x[0-9a-f]{64}", op_hash):
            reason = f"missing_or_invalid_userOpHash({op_hash!r})"
        else:
            candidates = by_hash.get(op_hash, [])
            if len(candidates) == 0:
                reason = f"no_proposal_for_op_hash({op_hash})"
            elif len(candidates) > 1:
                reason = f"duplicate_proposal_for_op_hash({op_hash}, count={len(candidates)})"
            else:
                prop_idx, prop = candidates[0]
                if prop_idx != idx:
                    reason = f"order_mismatch_or_shuffled(propIdx={prop_idx}, expectedIdx={idx})"
                else:
                    time_ok = True
                    if start_s and end_s:
                        try:
                            prop_dt = _parse_iso_utc(prop["timestampUtc"])
                            start_dt = _parse_iso_utc(start_s)
                            end_dt = _parse_iso_utc(end_s)
                            if not (start_dt <= prop_dt <= end_dt):
                                time_ok = False
                                reason = (
                                    f"proposal_timestamp_outside_op_window("
                                    f"{prop['timestampUtc']} not in [{start_s}, {end_s}])"
                                )
                        except ValueError:
                            time_ok = False
                            reason = "invalid_timestamp_format"
                    if time_ok:
                        matched = True
                        prop_gas = int(prop["proposalGasLimit"])
                        op_rec["rundlerProposalGasLimit"] = prop_gas
                        op_rec["rundlerProposalOps"] = int(prop["opsCount"])
                        op_rec["rundlerProposalTimestampUtc"] = prop["timestampUtc"]
                        op_rec["rundlerSelectedBundleTimestampUtc"] = prop["selectedBundleTimestampUtc"]
                        op_rec["rundlerProposalMatchedOpHash"] = op_hash
                        op_rec["proposalMatched"] = True
                        within = prop_gas <= SELECTION_TARGET_GAS
                        op_rec["withinDefault05BuilderTarget"] = within
                        matched_count += 1
                        matched_gases.append(prop_gas)
                        if within:
                            within_target_count += 1
                        else:
                            over_target_count += 1

        if not matched:
            op_rec["rundlerProposalGasLimit"] = None
            op_rec["proposalMatched"] = False
            op_rec["withinDefault05BuilderTarget"] = False
            unmatched_labels.append(op_label)
            unmatched_reasons[op_label] = reason or "unmatched"

    count_exact = len(proposals) == len(ops)
    no_orphans_or_extras = (
        count_exact
        and len(unpaired_proposal_indices) == 0
        and len(orphan_selected) == 0
        and len(unknown_proposal_hashes) == 0
    )
    max_prop = max(matched_gases) if matched_gases else None
    margin_gas = (SELECTION_TARGET_GAS - max_prop) if max_prop is not None else None
    margin_pct = round((margin_gas / SELECTION_TARGET_GAS) * 100.0, 2) if margin_gas is not None else None
    all_matched = (
        matched_count == len(ops)
        and len(unmatched_labels) == 0
        and no_orphans_or_extras
    )
    return {
        "pairingMethod": "exact_op_hash_via_selected_bundle",
        "proposalLineCount": len(proposals),
        "expectedIncludedOpCount": len(ops),
        "matchedOpCount": matched_count,
        "unmatchedOpCount": len(unmatched_labels),
        "unmatchedOpLabels": unmatched_labels,
        "unmatchedOpReasons": unmatched_reasons,
        "unpairedProposalCount": len(unpaired_proposal_indices),
        "orphanSelectedBundleCount": len(orphan_selected),
        "unknownProposalHashes": unknown_proposal_hashes,
        "exactCountMatch": count_exact,
        "maxProposalGasLimit": max_prop,
        "selectionTargetGas": SELECTION_TARGET_GAS,
        "targetBuilderRatio": DEFAULT_BUILDER_RATIO,
        "withinTargetCount": within_target_count,
        "overTargetCount": over_target_count,
        "allMatched": all_matched,
        "allMatchedWithinDefault05Target": bool(all_matched and max_prop is not None and max_prop <= SELECTION_TARGET_GAS),
        "marginBelowTargetGas": margin_gas,
        "marginBelowTargetPct": margin_pct,
        "gate2BuilderRatioNote": GATE2_BUILDER_RATIO_NOTE,
    }


def reconcile_profile_proposal_gas(
    profile: str,
    profile_result: dict[str, Any],
    raw_log_text: str,
    logger: CheckLogger,
) -> dict[str, Any]:
    """Reconcile Rundler proposal gas limits onto every included op in a completed profile by op hash (M1, N-E)."""
    parsed_proposals = parse_bundle_proposal_gas(raw_log_text)
    ordered_ops: list[tuple[str, dict[str, Any]]] = []
    if profile == "env.canonical-500k.example":
        leg = (profile_result.get("canonical500kControl") or {}).get("legacyExecute")
        if isinstance(leg, dict):
            ordered_ops.append(("canonical500k.legacyExecute", leg))
    else:
        for mode_key, mode_lbl in (("modeA", "ModeA"), ("modeB", "ModeB")):
            for step in (profile_result.get(mode_key) or {}).get("steps") or []:
                if isinstance(step, dict) and step.get("admitted", True):
                    ordered_ops.append((f"{mode_lbl}.{step.get('caseName', 'unknown')}", step))

    summary = match_proposal_gas_to_ops(ordered_ops, parsed_proposals)
    for op_label, op_rec in ordered_ops:
        if not op_rec.get("proposalMatched"):
            reason = (summary.get("unmatchedOpReasons") or {}).get(op_label, "unmatched")
            logger.record(
                f"proposal_gas_match_{profile}_{op_label}",
                "FAIL",
                f"Exact op-hash proposal pairing failed ({reason}) for userOpHash={op_rec.get('userOpHash')} "
                f"(rundlerProposalGasLimit=null, proposalMatched=false)",
            )
    if (
        not summary["exactCountMatch"]
        or summary["unpairedProposalCount"] > 0
        or summary["orphanSelectedBundleCount"] > 0
        or len(summary["unknownProposalHashes"]) > 0
    ):
        logger.record(
            f"proposal_gas_extra_or_orphan_{profile}",
            "FAIL",
            f"proposalLines={summary['proposalLineCount']} expectedOps={summary['expectedIncludedOpCount']} "
            f"unpairedProposals={summary['unpairedProposalCount']} "
            f"orphanSelectedBundles={summary['orphanSelectedBundleCount']} "
            f"unknownHashes={summary['unknownProposalHashes']}",
        )
    logger.record(
        f"rundler_proposal_gas_{profile}",
        "PASS" if summary["allMatched"] else "FAIL",
        f"pairing=exact_op_hash proposalLines={summary['proposalLineCount']} "
        f"matchedOps={summary['matchedOpCount']}/{summary['expectedIncludedOpCount']} "
        f"maxProposalGas={summary['maxProposalGasLimit']} target={SELECTION_TARGET_GAS} "
        f"within0.5Target={summary['withinTargetCount']}/{summary['matchedOpCount']} "
        f"marginGas={summary['marginBelowTargetGas']} ({summary['marginBelowTargetPct']}%)",
    )
    return summary


# ---------------------------------------------------------------------------
# Chain state inspection & EntryPointSimulations discovery
# ---------------------------------------------------------------------------
def locate_entrypoint_simulations_bytecode(distro: str, user: str) -> tuple[str | None, str | None]:
    """Locate compiled EntryPointSimulations deployedBytecode in WSL /root/rundler."""
    candidates = [
        "/root/rundler/crates/contracts/out/EntryPointSimulations.sol/EntryPointSimulations.json",
        "/root/rundler/crates/contracts/contracts/v0_7/out/EntryPointSimulations.sol/EntryPointSimulations.json",
    ]
    for path in candidates:
        try:
            raw = run_wsl_bytes(["cat", path], distro, user, timeout=15)
            obj = json.loads(raw.decode("utf-8"))
            code = obj.get("deployedBytecode", {}).get("object")
            if code and code != "0x":
                return code, path
        except Exception:  # noqa: BLE001
            continue
    try:
        found = run_wsl_bytes(
            ["find", "/root/rundler", "-maxdepth", "6", "-name", "EntryPointSimulations.json"],
            distro,
            user,
            timeout=15,
        ).decode("utf-8").strip().splitlines()
        for path in found:
            raw = run_wsl_bytes(["cat", path], distro, user, timeout=15)
            obj = json.loads(raw.decode("utf-8"))
            code = obj.get("deployedBytecode", {}).get("object")
            if code and code != "0x":
                return code, path
    except Exception:  # noqa: BLE001
        pass
    return None, None


def read_account_snapshot(account: str) -> dict[str, Any]:
    """Read S+0..S+4, G+0..G+5, EntryPoint nonce, EntryPoint deposit, and ETH balance."""
    base_s = key_registry_base_slot(account)
    base_g = guardian_base_slot(account)
    s_slots = {
        f"S+{i}": json_rpc(ANVIL_PORT, "eth_getStorageAt", [account, hex(base_s + i), "latest"])
        for i in range(5)
    }
    g_slots = {
        f"G+{i}": json_rpc(ANVIL_PORT, "eth_getStorageAt", [account, hex(base_g + i), "latest"])
        for i in range(6)
    }
    nonce_data = "0x" + (SELECTOR_GET_NONCE + _addr32(account) + _u256(0)).hex()
    nonce_hex = json_rpc(ANVIL_PORT, "eth_call", [{"to": ENTRY_POINT_V07, "data": nonce_data}, "latest"])
    dep_data = "0x" + (SELECTOR_BALANCE_OF + _addr32(account)).hex()
    dep_hex = json_rpc(ANVIL_PORT, "eth_call", [{"to": ENTRY_POINT_V07, "data": dep_data}, "latest"])
    eth_bal = json_rpc(ANVIL_PORT, "eth_getBalance", [account, "latest"])
    return {
        "account": to_checksum_address(account),
        "nonce": int(nonce_hex, 16),
        "entryPointDepositWei": int(dep_hex, 16),
        "ethBalanceWei": int(eth_bal, 16),
        "sSlots": s_slots,
        "gSlots": g_slots,
    }


def collect_code_hashes(addresses: set[str], block_tag: str = "latest") -> dict[str, str]:
    result: dict[str, str] = {}
    for addr in sorted(a.lower() for a in addresses):
        code_hex = json_rpc(ANVIL_PORT, "eth_getCode", [addr, block_tag])
        raw = bytes.fromhex(code_hex.removeprefix("0x"))
        result[addr] = "0x" + keccak256(raw).hex()
    return result


def run_js_debug_trace_call(
    uo: dict[str, Any],
    tracer_js: str,
    ep_sim_bytecode: str | None,
    beneficiary: str,
    block_tag: str = "latest",
    tracer_timeout: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Run Anvil debug_traceCall with the exact compiled Rundler validationTracerV0_7.js."""
    if not tracer_timeout or not tracer_timeout.strip():
        raise ValueError("tracer_timeout must be explicitly supplied from the loaded profile (N-H)")
    effective_timeout = tracer_timeout.strip()
    parse_duration_seconds(effective_timeout)
    if ep_sim_bytecode:
        tx = {
            "from": "0x0000000000000000000000000000000000000000",
            "to": ENTRY_POINT_V07,
            "data": encode_simulate_validation_call(uo),
            "gas": hex(16_000_000),
        }
        opts: dict[str, Any] = {
            "tracer": tracer_js,
            "timeout": effective_timeout,
            "stateOverrides": {
                ENTRY_POINT_V07: {"code": ep_sim_bytecode},
            },
        }
        out = json_rpc(ANVIL_PORT, "debug_traceCall", [tx, block_tag, opts], timeout=HTTP_TIMEOUT_SECONDS)
        if isinstance(out, dict) and out.get("callsFromEntryPoint"):
            return out, "simulateValidation(stateOverrides=EntryPointSimulations)"

    # Fallback: trace EntryPoint.handleOps([uo], beneficiary) with same compiled JS tracer
    # (validationTracerV0_7.js sets stopCollecting=true on BeforeExecution() topic).
    tx_fb = {
        "from": to_checksum_address(beneficiary),
        "to": ENTRY_POINT_V07,
        "data": encode_handle_ops_call([uo], beneficiary),
        "gas": hex(16_000_000),
    }
    opts_fb = {"tracer": tracer_js, "timeout": effective_timeout}
    out_fb = json_rpc(ANVIL_PORT, "debug_traceCall", [tx_fb, block_tag, opts_fb], timeout=HTTP_TIMEOUT_SECONDS)
    return out_fb, "handleOps(BeforeExecution_cutoff)"


# ---------------------------------------------------------------------------
# Locked contract deployment & A/T pre-deployment
# ---------------------------------------------------------------------------
def deploy_locked_contracts(repo: Path, fixture: dict[str, Any], logger: CheckLogger) -> dict[str, Any]:
    """Deploy MLDSAKeyFactory, MLDSAValidator, AccountFactory A/B, and Mode A/B accounts."""
    # Verify locked Phase 9R runtime bytecode hashes first.
    artifacts: dict[str, dict[str, Any]] = {}
    for name in ("MLDSAKeyFactory", "MLDSAValidator", "AccountFactory", "QuantumSafeAccount"):
        art = load_contract_artifact(repo, name)
        artifacts[name] = art
        if name in LOCKED_RUNTIME_SHAS:
            exp_len, exp_sha = LOCKED_RUNTIME_SHAS[name]
            dep_bytes = bytes.fromhex(art["deployedBytecode"]["object"].removeprefix("0x"))
            got_sha = hashlib.sha256(dep_bytes).hexdigest()
            ok = (len(dep_bytes) == exp_len and got_sha == exp_sha)
            logger.record(
                f"locked_bytecode_{name}",
                "PASS" if ok else "FAIL",
                f"bytes={len(dep_bytes)} (expected {exp_len}), sha256={got_sha[:16]}...",
            )
            if not ok:
                raise RuntimeError(f"Locked contract bytecode hash mismatch for {name}")

    # Fund and impersonate deterministic deployer (Anvil #0 address, NO private key needed).
    for addr in (ANVIL_DEFAULT_DEPLOYER, HELPER_CALLER):
        json_rpc(ANVIL_PORT, "anvil_impersonateAccount", [addr])
        json_rpc(ANVIL_PORT, "anvil_setBalance", [addr, hex(1000 * 10**18)])

    # Nonce 0: MLDSAKeyFactory
    kf_code = artifacts["MLDSAKeyFactory"]["bytecode"]["object"]
    kf_rcpt = send_impersonated_tx(ANVIL_DEFAULT_DEPLOYER, None, kf_code)
    kf_addr = to_checksum_address(kf_rcpt["contractAddress"])

    # Nonce 1: MLDSAValidator(address mldsaKeyFactory_)
    val_art = artifacts["MLDSAValidator"]
    val_args = encode_mldsa_validator_ctor_args(val_art["abi"], kf_addr)
    val_rcpt = send_impersonated_tx(
        ANVIL_DEFAULT_DEPLOYER, None, val_art["bytecode"]["object"] + val_args.hex()
    )
    val_addr = to_checksum_address(val_rcpt["contractAddress"])

    # Nonce 2: AccountFactory A (EntryPoint, StorageMode.A = 0, MLDSAValidator)
    af_art = artifacts["AccountFactory"]
    af_abi = af_art["abi"]
    af_a_args = encode_account_factory_ctor_args(af_abi, ENTRY_POINT_V07, STORAGE_MODE_A, val_addr)
    af_a_rcpt = send_impersonated_tx(
        ANVIL_DEFAULT_DEPLOYER, None, af_art["bytecode"]["object"] + af_a_args.hex()
    )
    af_a_addr = to_checksum_address(af_a_rcpt["contractAddress"])

    # Nonce 3: AccountFactory B (EntryPoint, StorageMode.B = 1, MLDSAValidator)
    af_b_args = encode_account_factory_ctor_args(af_abi, ENTRY_POINT_V07, STORAGE_MODE_B, val_addr)
    af_b_rcpt = send_impersonated_tx(
        ANVIL_DEFAULT_DEPLOYER, None, af_art["bytecode"]["object"] + af_b_args.hex()
    )
    af_b_addr = to_checksum_address(af_b_rcpt["contractAddress"])

    logger.record(
        "deploy_core_contracts",
        "PASS",
        f"MLDSAKeyFactory={kf_addr}, MLDSAValidator={val_addr}, "
        f"AccountFactoryA(StorageMode.A={STORAGE_MODE_A})={af_a_addr}, "
        f"AccountFactoryB(StorageMode.B={STORAGE_MODE_B})={af_b_addr}",
    )

    # Pre-deploy A and T data contracts for all ML-DSA keys in phase6-migration.json.
    kf_abi = artifacts["MLDSAKeyFactory"]["abi"]
    fn_reg_a = find_abi_function(kf_abi, ["registerA"])
    fn_reg_t = find_abi_function(kf_abi, ["registerT"])
    if fn_reg_a is None or fn_reg_t is None:
        raise RuntimeError("MLDSAKeyFactory ABI missing registerA/registerT")

    val_abi = artifacts["MLDSAValidator"]["abi"]
    fn_inspect = find_abi_function(val_abi, ["inspectPrecomputed"])

    at_map: dict[str, dict[str, Any]] = {}
    for key_name, key_info in fixture["keys"].items():
        if int(key_info.get("algorithm", 0)) != 0x0101:
            continue
        pk_bytes = bytes.fromhex(key_info["material"].removeprefix("0x"))
        pk_hash = key_info["pkHash"].lower()

        reg_a_call = encode_mldsa_register_call(fn_reg_a, pk_bytes, ML_DSA_44_PARAM_SET)
        send_impersonated_tx(HELPER_CALLER, kf_addr, reg_a_call, gas=10_000_000)

        reg_t_call = encode_mldsa_register_call(fn_reg_t, pk_bytes, ML_DSA_44_PARAM_SET)
        send_impersonated_tx(HELPER_CALLER, kf_addr, reg_t_call, gas=10_000_000)

        a_addr = None
        t_addr = None
        if fn_inspect is not None:
            insp_in = fn_inspect.get("inputs", [])
            if len(insp_in) == 1 and insp_in[0]["type"] == "bytes":
                insp_call = encode_abi_call(fn_inspect, [pk_bytes])
            elif len(insp_in) == 1 and insp_in[0]["type"] == "bytes32":
                insp_call = encode_abi_call(fn_inspect, [pk_hash])
            else:
                insp_call = None
            if insp_call:
                ret_hex = json_rpc(ANVIL_PORT, "eth_call", [{"to": val_addr, "data": insp_call}, "latest"])
                ret_b = bytes.fromhex(ret_hex.removeprefix("0x"))
                # Find the two 20-byte addresses whose deployed code lengths are 12289 (A) and 3137 (T)
                for w_idx in range(len(ret_b) // 32):
                    word = ret_b[32 * w_idx : 32 * (w_idx + 1)]
                    if word[:12] == b"\x00" * 12 and any(word[12:]):
                        cand = to_checksum_address("0x" + word[12:].hex())
                        clen = len(bytes.fromhex(json_rpc(ANVIL_PORT, "eth_getCode", [cand, "latest"]).removeprefix("0x")))
                        if clen == EXPECTED_A_CODE_LENGTH:
                            a_addr = cand
                        elif clen == EXPECTED_T_CODE_LENGTH:
                            t_addr = cand
        at_map[pk_hash] = {"keyName": key_name, "pkHash": pk_hash, "aAddress": a_addr, "tAddress": t_addr}

    logger.record("predeploy_AT_data_contracts", "PASS", f"Prepared A/T for {len(at_map)} ML-DSA keys")

    # Deploy deterministic Mode A and Mode B accounts via AccountFactoryA / AccountFactoryB.
    # createAccount(address owner, bytes32 salt) and getAddress(address owner, bytes32 salt)
    # take exactly 2 inputs; factoryA (StorageMode.A=0) creates Account A and factoryB
    # (StorageMode.B=1) creates Account B.
    fn_create = find_abi_function(af_abi, ["createAccount"])
    fn_get_addr = find_abi_function(af_abi, ["getAddress"])
    if fn_create is None or fn_get_addr is None:
        raise RuntimeError("AccountFactory ABI missing createAccount or getAddress")
    owner1 = to_checksum_address(fixture["keys"]["owner1"]["material"])

    deployed_accounts: dict[str, str] = {}
    for label, factory_addr, storage_mode in (
        ("A", af_a_addr, STORAGE_MODE_A),
        ("B", af_b_addr, STORAGE_MODE_B),
    ):
        expected_addr = to_checksum_address(fixture["accounts"][label]["address"])
        salt = fixture["accounts"][label]["salt"]
        get_addr_call = encode_account_factory_call(fn_get_addr, owner1, salt)
        ret = json_rpc(ANVIL_PORT, "eth_call", [{"from": HELPER_CALLER, "to": factory_addr, "data": get_addr_call}, "latest"])
        ret_b = bytes.fromhex(ret.removeprefix("0x"))
        if len(ret_b) < 32:
            raise RuntimeError(f"AccountFactory{label}.getAddress returned invalid payload: {ret}")
        predicted_addr = to_checksum_address("0x" + ret_b[12:32].hex())
        if predicted_addr.lower() != expected_addr.lower():
            raise RuntimeError(
                f"AccountFactory{label} (addr={factory_addr}, StorageMode={storage_mode}) predicted "
                f"{predicted_addr}, expected fixture Account {label} {expected_addr}"
            )
        create_call = encode_account_factory_call(fn_create, owner1, salt)
        send_impersonated_tx(HELPER_CALLER, factory_addr, create_call)
        code = json_rpc(ANVIL_PORT, "eth_getCode", [expected_addr, "latest"])
        if code == "0x":
            raise RuntimeError(f"Account {label} at {expected_addr} has empty bytecode after createAccount")
        deployed_accounts[label] = expected_addr
        # Prefund account ETH balance + EntryPoint deposit
        json_rpc(ANVIL_PORT, "anvil_setBalance", [expected_addr, hex(50 * 10**18)])
        dep_call = "0x" + (SELECTOR_DEPOSIT_TO + _addr32(expected_addr)).hex()
        send_impersonated_tx(HELPER_CALLER, ENTRY_POINT_V07, dep_call, value_wei=20 * 10**18, gas=200_000)

    logger.record(
        "deploy_deterministic_accounts",
        "PASS",
        f"Mode A={deployed_accounts['A']} (factoryA={af_a_addr}, StorageMode.A={STORAGE_MODE_A}), "
        f"Mode B={deployed_accounts['B']} (factoryB={af_b_addr}, StorageMode.B={STORAGE_MODE_B})",
    )
    return {
        "mldsaKeyFactory": kf_addr,
        "mldsaValidator": val_addr,
        "accountFactoryA": af_a_addr,
        "accountFactoryB": af_b_addr,
        "accounts": deployed_accounts,
        "atMap": at_map,
        "artifacts": artifacts,
        "createAccountFn": fn_create,
        "getAddressFn": fn_get_addr,
        "keyFactoryAbi": kf_abi,
        "validatorAbi": val_abi,
    }


def _active_pkhash_for_case(account: str, mode: int) -> str | None:
    if mode not in (2, 3):
        return None
    base_s = key_registry_base_slot(account)
    return json_rpc(ANVIL_PORT, "eth_getStorageAt", [account, hex(base_s + 3), "latest"]).lower()


# ---------------------------------------------------------------------------
# Journey & Negative Control Runners
# ---------------------------------------------------------------------------
def run_positive_journey(
    label: str,
    fixture: dict[str, Any],
    deployment: dict[str, Any],
    tracer_js: str,
    ep_sim_bytecode: str | None,
    beneficiary: str,
    logger: CheckLogger,
    out: dict[str, Any] | None = None,
    tracer_timeout: str | None = None,
) -> dict[str, Any]:
    """Replay full Mode A or Mode B journey through real Rundler + JS tracer."""
    sender = deployment["accounts"][label]
    acc_data = fixture["accounts"][label]
    journey_names: list[str] = list(acc_data["journey"])
    val_addr = deployment["mldsaValidator"]
    at_map = deployment["atMap"]

    step_results: list[dict[str, Any]] = []
    captured_raw_traces: dict[str, Any] = {}
    result_container = out if out is not None else {}
    result_container.update({
        "accountMode": label,
        "accountAddress": sender,
        "rawTracerArchivePolicy": RAW_TRACER_ARCHIVE_POLICY,
        "steps": step_results,
        "rawTracerReturns": captured_raw_traces,
    })
    if not tracer_timeout or not tracer_timeout.strip():
        raise ValueError("run_positive_journey requires tracer_timeout from the loaded profile (S-A, N-H)")

    for case_name in journey_names:
        case = acc_data["cases"][case_name]
        uo = fixture_case_to_userop(sender, case)
        rpc_uo = to_rpc_userop_v07(uo)
        mode = int(case["mode"])
        op = int(case["operation"])

        active_pk_hash = _active_pkhash_for_case(sender, mode)
        at_info = at_map.get(active_pk_hash or "", {})
        a_addr = at_info.get("aAddress")
        t_addr = at_info.get("tAddress")

        # 1. Optional gas estimation observation (non-blocking; echoes signed limits per N3)
        est_reply = json_rpc_raw(
            RUNDLER_PORT,
            "eth_estimateUserOperationGas",
            [rpc_uo, ENTRY_POINT_V07],
            timeout=HTTP_TIMEOUT_SECONDS,
        )

        # 2. Pre-admission JS debug_traceCall harness replay with compiled validationTracerV0_7.js
        t_trace_start = time.monotonic()
        tracer_output, trace_method = run_js_debug_trace_call(
            uo, tracer_js, ep_sim_bytecode, beneficiary, tracer_timeout=tracer_timeout
        )
        trace_elapsed_s = time.monotonic() - t_trace_start
        trace_ms = round(trace_elapsed_s * 1000)

        # 3. Collect COD-010 pre-submit vs inclusion-block harness proxy code-hash set (S4)
        accessed_addrs: set[str] = {sender.lower()}
        for lvl in tracer_output.get("callsFromEntryPoint") or []:
            accessed_addrs.update(k.lower() for k in (lvl.get("contractInfo") or {}).keys())
            accessed_addrs.update(k.lower() for k in (lvl.get("extCodeAccessInfo") or {}).keys())
        if mode in (2, 3):
            accessed_addrs.add(val_addr.lower())
            if a_addr:
                accessed_addrs.add(a_addr.lower())
            if t_addr:
                accessed_addrs.add(t_addr.lower())
        code_hashes_before = collect_code_hashes(accessed_addrs, "latest")

        # 4. Submit through real Rundler (first JS tracer sim -> mempool -> second revalidation -> bundle)
        submit_started_at_utc = datetime.now(timezone.utc).isoformat()
        t_submit_start = time.monotonic()
        send_reply = json_rpc_raw(
            RUNDLER_PORT,
            "eth_sendUserOperation",
            [rpc_uo, ENTRY_POINT_V07],
            timeout=HTTP_TIMEOUT_SECONDS,
        )
        submit_elapsed_s = time.monotonic() - t_submit_start
        submit_ms = round(submit_elapsed_s * 1000)
        if "error" in send_reply and send_reply["error"] is not None:
            logger.record(
                f"Mode{label}.{case_name}.admission",
                "FAIL",
                f"Rundler rejected positive UserOp: {json.dumps(send_reply['error'])} "
                f"(traceSec={trace_elapsed_s:.2f}s/{trace_ms}ms submitSec={submit_elapsed_s:.2f}s/{submit_ms}ms "
                f"estimate={json.dumps(est_reply)})",
            )
            step_results.append({
                "accountMode": label,
                "caseName": case_name,
                "operation": op,
                "signatureMode": mode,
                "nonce": int(case["nonce"]),
                "admitted": False,
                "submitStartedAtUtc": submit_started_at_utc,
                "traceMs": trace_ms,
                "submitMs": submit_ms,
                "traceSeconds": round(trace_elapsed_s, 3),
                "submitSeconds": round(submit_elapsed_s, 3),
                "rpcError": send_reply["error"],
                "estimateReply": est_reply,
            })
            raise RuntimeError(f"Positive UserOp Mode{label}.{case_name} rejected by Rundler: {send_reply['error']}")

        uo_hash = send_reply["result"]
        # S-A: derive receipt wait timeout from profile TRACER_TIMEOUT (TRACER_TIMEOUT + 60s = 150s at 90s profile).
        uo_receipt = wait_userop_receipt(uo_hash, tracer_timeout=tracer_timeout)
        receipt_observed_at_utc = datetime.now(timezone.utc).isoformat()
        tx_hash = uo_receipt["receipt"]["transactionHash"]
        tx_status = int(uo_receipt["receipt"]["status"], 16)
        uo_success = bool(uo_receipt["success"])
        block_hex = uo_receipt["receipt"]["blockNumber"]
        tx_obj = json_rpc(ANVIL_PORT, "eth_getTransactionByHash", [tx_hash])
        outer_tx_gas_limit = int(tx_obj["gas"], 16) if tx_obj and "gas" in tx_obj else None
        tx_gas_used = int(uo_receipt["receipt"]["gasUsed"], 16)
        actual_gas_used = int(uo_receipt["actualGasUsed"], 16)

        # 5. Collect COD-010 inclusion-block code-hash set (harness proxy, S4)
        code_hashes_after = collect_code_hashes(accessed_addrs, block_hex)

        # 6. Programmatic ERC-7562 assertions
        assertions = evaluate_tracer_output(
            tracer_output=tracer_output,
            sender=sender,
            mode=mode,
            mldsa_validator=val_addr,
            expected_a_addr=a_addr,
            expected_t_addr=t_addr,
            code_hashes_before=code_hashes_before,
            code_hashes_after=code_hashes_after,
            trace_method=trace_method,
        )
        all_assertions_ok = all(a["pass"] for a in assertions)
        included_ok = (tx_status == 1 and uo_success)

        logger.record(
            f"Mode{label}.{case_name}",
            "PASS" if (included_ok and all_assertions_ok) else "FAIL",
            f"mode={mode} op={op} nonce={case['nonce']} txStatus={tx_status} uoSuccess={uo_success} "
            f"actualGas={actual_gas_used} outerGasLimit={outer_tx_gas_limit} "
            f"proposalGas=reconciled_at_profile_end "
            f"traceSec={trace_elapsed_s:.2f}s/{trace_ms}ms submitSec={submit_elapsed_s:.2f}s/{submit_ms}ms "
            f"assertions={sum(1 for a in assertions if a['pass'])}/{len(assertions)}",
        )
        for a in assertions:
            if not a["pass"]:
                logger.record(
                    f"Mode{label}.{case_name}.{a['check']}",
                    "FAIL",
                    f"observed={a['observed']} expected={a['expected']}",
                    rule=a["erc7562Rule"],
                )

        record_entry = {
            "accountMode": label,
            "caseName": case_name,
            "operation": op,
            "signatureMode": mode,
            "nonce": int(case["nonce"]),
            "userOpHash": uo_hash,
            "txHash": tx_hash,
            "blockNumber": int(block_hex, 16),
            "txStatus": tx_status,
            "userOpSuccess": uo_success,
            "submitStartedAtUtc": submit_started_at_utc,
            "receiptObservedAtUtc": receipt_observed_at_utc,
            "traceMs": trace_ms,
            "submitMs": submit_ms,
            "traceSeconds": round(trace_elapsed_s, 3),
            "submitSeconds": round(submit_elapsed_s, 3),
            "signedLimits": {
                "verificationGasLimit": int(case["verificationGas"]),
                "callGasLimit": int(case["callGas"]),
                "preVerificationGas": int(case["preVerificationGas"]),
            },
            "rundlerEstimate": est_reply.get("result") if "result" in est_reply else est_reply.get("error"),
            "rundlerEstimateNote": RUNDLER_ESTIMATE_NOTE,
            "actualGasUsed": actual_gas_used,
            "txReceiptGasUsed": tx_gas_used,
            "outerTxGasLimit": outer_tx_gas_limit,
            "rundlerProposalGasLimit": None,
            "proposalMatched": False,
            "withinDefault05BuilderTarget": None,
            "traceEntryMethod": trace_method,
            "cod010": {
                "label": COD010_PROXY_LABEL,
                "note": COD010_PROXY_NOTE,
                "before": code_hashes_before,
                "after": code_hashes_after,
                "consistent": code_hashes_before == code_hashes_after,
            },
            "assertions": assertions,
            "allAssertionsPassed": all_assertions_ok,
        }
        step_results.append(record_entry)

        # Archive full raw TracerOutput for ALL journey steps (17/17 per mode, 34/34 per profile per N-A)
        captured_raw_traces[f"{label}.{case_name}"] = {
            "source": HARNESS_TRACER_REPLAY_SOURCE,
            "traceEntryMethod": trace_method,
            "userOpHash": uo_hash,
            "txHash": tx_hash,
            "rawTracerOutput": tracer_output,
        }

    return result_container


def deploy_fresh_legacy_account(
    deployment: dict[str, Any],
    salt_tag: bytes,
) -> tuple[str, str, str]:
    """Deploy a fresh Mode A QuantumSafeAccount via AccountFactoryA owned by an ephemeral ECDSA key."""
    eph_key, eph_owner = generate_ephemeral_keypair()
    salt = "0x" + keccak256(salt_tag).hex()
    fn_create = deployment["createAccountFn"]
    fn_get_addr = deployment["getAddressFn"]
    af_a_addr = deployment["accountFactoryA"]
    get_addr_call = encode_account_factory_call(fn_get_addr, eph_owner, salt)
    ret = json_rpc(ANVIL_PORT, "eth_call", [{"from": HELPER_CALLER, "to": af_a_addr, "data": get_addr_call}, "latest"])
    ret_b = bytes.fromhex(ret.removeprefix("0x"))
    if len(ret_b) < 32:
        raise RuntimeError(f"AccountFactoryA.getAddress returned invalid payload: {ret}")
    acct_addr = to_checksum_address("0x" + ret_b[12:32].hex())
    create_call = encode_account_factory_call(fn_create, eph_owner, salt)
    send_impersonated_tx(HELPER_CALLER, af_a_addr, create_call)
    code = json_rpc(ANVIL_PORT, "eth_getCode", [acct_addr, "latest"])
    if code == "0x":
        raise RuntimeError(f"Fresh Mode A account at {acct_addr} has empty bytecode after createAccount")
    json_rpc(ANVIL_PORT, "anvil_setBalance", [acct_addr, hex(10 * 10**18)])
    dep_call = "0x" + (SELECTOR_DEPOSIT_TO + _addr32(acct_addr)).hex()
    send_impersonated_tx(HELPER_CALLER, ENTRY_POINT_V07, dep_call, value_wei=5 * 10**18, gas=200_000)
    return acct_addr, eph_owner, eph_key


def build_signed_legacy_userop(
    account: str,
    priv_key: str,
    nonce: int,
    policy_epoch: int,
    valid_after: int = 0,
    valid_until: int = 0,
    envelope_mode: int = 1,
    calldata_mode: int = 1,
    calldata_epoch: int | None = None,
    verification_gas: int = 400_000,
    tamper_sig: bool = False,
) -> dict[str, Any]:
    cd_epoch = policy_epoch if calldata_epoch is None else calldata_epoch
    zero_key_id = "0x" + "00" * 32
    call_data = encode_execute_calldata(
        expected_mode=calldata_mode,
        expected_key_id=zero_key_id,
        expected_policy_epoch=cd_epoch,
        target="0x000000000000000000000000000000000000bEEF",
        value_wei=1,
    )
    uo = {
        "sender": account,
        "nonce": nonce,
        "callData": call_data,
        "callGasLimit": 250_000,
        "verificationGasLimit": verification_gas,
        "preVerificationGas": 100_000,
        "maxFeePerGas": FIXTURE_MAX_FEE_PER_GAS,
        "maxPriorityFeePerGas": FIXTURE_MAX_PRIORITY_FEE_PER_GAS,
        "signature": "0x",
    }
    uo_hash = compute_userop_hash(uo, ENTRY_POINT_V07, CHAIN_ID)
    digest = compute_signing_digest(
        CHAIN_ID, account, ENTRY_POINT_V07, uo_hash,
        version=1, mode=envelope_mode, key_id=zero_key_id,
        policy_epoch=policy_epoch, valid_after=valid_after, valid_until=valid_until,
    )
    sig_bytes = bytearray(sign_digest_low_s(priv_key, digest))
    if tamper_sig:
        sig_bytes[10] ^= 0xFF
    uo["signature"] = encode_signature_envelope(
        version=1, mode=envelope_mode, key_id=zero_key_id,
        policy_epoch=policy_epoch, valid_after=valid_after, valid_until=valid_until,
        ecdsa_sig=bytes(sig_bytes), mldsa_sig=b"",
    )
    return uo


def run_op041_controls(
    deployment: dict[str, Any],
    scratch_dir: Path,
    tracer_js: str,
    ep_sim_bytecode: str | None,
    beneficiary: str,
    distro: str,
    user: str,
    stack: LocalStackRunner,
    logger: CheckLogger,
    tracer_timeout: str | None = None,
) -> dict[str, Any]:
    """Run OP-041 (a) PQKeyNotReady early rejection + (b) isolated Op041ProbeAccount control."""
    # --- (a) Unprepared / not-ready account (AA23 PQKeyNotReady) ---
    acct_not_ready, _, eph_key_nr = deploy_fresh_legacy_account(deployment, b"phase7-t2-op041-notready")
    stack.register_secret_for_redaction(eph_key_nr)
    # Place this dedicated negative-control account into Hybrid mode (mode=2, epoch=1) with ready=0 (S+4=0)
    # and NO A/T deployed, per ADR-013:53, to verify validateUserOp rejects PQKeyNotReady BEFORE probing empty A/T.
    base_s = key_registry_base_slot(acct_not_ready)
    s1_orig = json_rpc(ANVIL_PORT, "eth_getStorageAt", [acct_not_ready, hex(base_s + 1), "latest"])
    s2_orig = json_rpc(ANVIL_PORT, "eth_getStorageAt", [acct_not_ready, hex(base_s + 2), "latest"])
    # Preserve epoch upper bits, switch lowest byte (mode) from 1 -> 2.
    s1_int = int(s1_orig, 16)
    s1_hybrid = (s1_int & ~0xFF) | 0x02
    nr_epoch = (s1_int >> 8) & ((1 << 64) - 1)
    if nr_epoch == 0:
        nr_epoch = 1
    json_rpc(ANVIL_PORT, "anvil_setStorageAt", [acct_not_ready, hex(base_s + 1), f"0x{s1_hybrid:064x}"])

    snap_before_a = read_account_snapshot(acct_not_ready)
    zero_or_s2_kid = s2_orig if len(s2_orig) == 66 else ("0x" + "00" * 32)
    uo_nr = build_signed_legacy_userop(
        acct_not_ready, eph_key_nr, nonce=0, policy_epoch=nr_epoch,
        envelope_mode=2, calldata_mode=2, calldata_epoch=nr_epoch, verification_gas=1_000_000,
    )
    # Replace empty mldsa sig with dummy 2420 bytes and matching keyId so validation reaches ready check.
    dummy_mldsa = b"\x11" * 2420
    uo_nr["callData"] = encode_execute_calldata(
        expected_mode=2, expected_key_id=zero_or_s2_kid, expected_policy_epoch=nr_epoch,
        target="0x000000000000000000000000000000000000bEEF", value_wei=1,
    )
    uo_hash_nr = compute_userop_hash(uo_nr, ENTRY_POINT_V07, CHAIN_ID)
    digest_nr = compute_signing_digest(
        CHAIN_ID, acct_not_ready, ENTRY_POINT_V07, uo_hash_nr,
        version=1, mode=2, key_id=zero_or_s2_kid, policy_epoch=nr_epoch, valid_after=0, valid_until=0,
    )
    ecdsa_nr = sign_digest_low_s(eph_key_nr, digest_nr)
    uo_nr["signature"] = encode_signature_envelope(
        version=1, mode=2, key_id=zero_or_s2_kid, policy_epoch=nr_epoch,
        valid_after=0, valid_until=0, ecdsa_sig=ecdsa_nr, mldsa_sig=dummy_mldsa,
    )
    trace_a, trace_a_method = run_js_debug_trace_call(
        uo_nr, tracer_js, ep_sim_bytecode, beneficiary, tracer_timeout=tracer_timeout
    )
    levels_a = trace_a.get("callsFromEntryPoint") or []
    ci_a = {k.lower(): v for k, v in (levels_a[0].get("contractInfo") or {}).items()} if levels_a else {}
    empty_probed_a = [addr for addr, info in ci_a.items() if int(info.get("length", 0)) == 0]
    reply_a = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(uo_nr), ENTRY_POINT_V07])
    snap_after_a = read_account_snapshot(acct_not_ready)
    err_a = reply_a.get("error")
    err_a_str = json.dumps(err_a or {})
    rejected_a = (
        err_a is not None
        and ("AA23" in err_a_str or SELECTOR_PQ_KEY_NOT_READY.lower() in err_a_str.lower() or "PQKeyNotReady" in err_a_str)
        and len(empty_probed_a) == 0
        and snap_before_a == snap_after_a
    )
    logger.record(
        "op041_control_a_pq_key_not_ready",
        "PASS" if rejected_a else "FAIL",
        f"rpcError={err_a_str[:220]} emptyCodeProbed={empty_probed_a} zeroSideEffects={snap_before_a == snap_after_a}",
        rule="OP-041",
    )

    # --- (b) Isolated OP-041 control contract compiled strictly in scratch_dir ---
    probe_art = compile_op041_probe_in_scratch(scratch_dir, distro, user)
    # Choose an undeployed target address verified to have empty code ("0x").
    empty_target = to_checksum_address("0x" + keccak256(b"QuantumSafe.Phase7.T2.EmptyOP041Target")[-20:].hex())
    assert json_rpc(ANVIL_PORT, "eth_getCode", [empty_target, "latest"]) == "0x"

    ctor_args = abi_encode_tuple(["address", "address"], [ENTRY_POINT_V07, empty_target])
    probe_rcpt = send_impersonated_tx(
        HELPER_CALLER, None, probe_art["bytecode"]["object"] + ctor_args.hex()
    )
    probe_addr = to_checksum_address(probe_rcpt["contractAddress"])
    json_rpc(ANVIL_PORT, "anvil_setBalance", [probe_addr, hex(5 * 10**18)])
    dep_call = "0x" + (SELECTOR_DEPOSIT_TO + _addr32(probe_addr)).hex()
    send_impersonated_tx(HELPER_CALLER, ENTRY_POINT_V07, dep_call, value_wei=2 * 10**18, gas=200_000)

    noop_sel = "0x" + keccak256(b"noop()")[:4].hex()
    probe_uo = {
        "sender": probe_addr,
        "nonce": 0,
        "callData": noop_sel,
        "callGasLimit": 100_000,
        "verificationGasLimit": 200_000,
        "preVerificationGas": 100_000,
        "maxFeePerGas": FIXTURE_MAX_FEE_PER_GAS,
        "maxPriorityFeePerGas": FIXTURE_MAX_PRIORITY_FEE_PER_GAS,
        "signature": "0x",
    }
    snap_before_b = read_account_snapshot(probe_addr)
    trace_b, trace_b_method = run_js_debug_trace_call(
        probe_uo, tracer_js, ep_sim_bytecode, beneficiary, tracer_timeout=tracer_timeout
    )
    reply_b = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(probe_uo), ENTRY_POINT_V07])
    snap_after_b = read_account_snapshot(probe_addr)

    err_b = reply_b.get("error")
    err_b_str = json.dumps(err_b or {})
    # Confirm trace_b recorded contractInfo[empty_target].length == 0 with EXTCODESIZE
    levels_b = trace_b.get("callsFromEntryPoint") or []
    ci_b = {k.lower(): v for k, v in (levels_b[0].get("contractInfo") or {}).items()} if levels_b else {}
    empty_seen_in_trace = (
        empty_target.lower() in ci_b
        and int(ci_b[empty_target.lower()].get("length", -1)) == 0
        and str(ci_b[empty_target.lower()].get("opcode", "")).upper() == "EXTCODESIZE"
    )
    # Rundler rejects OP-041 with -32502 / "no code" / "OP-041" / "empty"
    op041_rejected = (
        err_b is not None
        and (
            err_b.get("code") == -32502
            or "no code" in err_b_str.lower()
            or "op-041" in err_b_str.lower()
            or empty_target.lower() in err_b_str.lower()
        )
        and empty_seen_in_trace
        and snap_before_b == snap_after_b
    )
    logger.record(
        "op041_control_b_isolated_extcodesize_rejected_by_real_tracer",
        "PASS" if op041_rejected else "FAIL",
        f"emptyTarget={empty_target} traceCapturedZeroLen={empty_seen_in_trace} "
        f"rpcError={err_b_str[:220]} zeroSideEffects={snap_before_b == snap_after_b}",
        rule="OP-041",
    )

    return {
        "controlA_PQKeyNotReady": {
            "account": acct_not_ready,
            "expectedError": f"AA23 / PQKeyNotReady ({SELECTOR_PQ_KEY_NOT_READY})",
            "traceSource": HARNESS_TRACER_REPLAY_SOURCE,
            "traceEntryMethod": trace_a_method,
            "emptyCodeProbedAddresses": empty_probed_a,
            "rawTracerOutput": trace_a,
            "rpcError": err_a,
            "zeroSideEffects": snap_before_a == snap_after_a,
            "zeroSideEffectsNote": REJECTED_ZERO_SIDE_EFFECTS_NOTE,
            "stateBefore": snap_before_a,
            "stateAfter": snap_after_a,
            "passed": rejected_a,
        },
        "controlB_IsolatedOp041": {
            "contractSourceLocation": str(scratch_dir / "op041-probe" / "src" / "Op041ProbeAccount.sol"),
            "probeAccount": probe_addr,
            "emptyTargetAddress": empty_target,
            "callFrame": levels_b[0].get("topLevelMethodSig") if levels_b else None,
            "traceSource": HARNESS_TRACER_REPLAY_SOURCE,
            "traceEntryMethod": trace_b_method,
            "traceContractInfoEmptyEntry": ci_b.get(empty_target.lower()),
            "rawTracerOutput": trace_b,
            "rpcError": err_b,
            "zeroSideEffects": snap_before_b == snap_after_b,
            "zeroSideEffectsNote": REJECTED_ZERO_SIDE_EFFECTS_NOTE,
            "stateBefore": snap_before_b,
            "stateAfter": snap_after_b,
            "passed": op041_rejected,
        },
    }


def run_security_negatives(
    deployment: dict[str, Any],
    stack: LocalStackRunner,
    logger: CheckLogger,
) -> dict[str, Any]:
    """Run AA24 (wrong sig), AA22 (expired validUntil), AA23 (old epoch & PQ downgrade)."""
    acct_leg, _, eph_key_leg = deploy_fresh_legacy_account(deployment, b"phase7-t2-sec-negatives")
    stack.register_secret_for_redaction(eph_key_leg)
    acct_pq = deployment["accounts"]["A"]  # Already in PQ mode (mode=3, epoch>=10) after Mode A journey.

    results: dict[str, Any] = {}

    # 1. Wrong signature (AA24)
    snap0 = read_account_snapshot(acct_leg)
    uo_aa24 = build_signed_legacy_userop(acct_leg, eph_key_leg, nonce=0, policy_epoch=1, tamper_sig=True)
    rep_aa24 = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(uo_aa24), ENTRY_POINT_V07])
    snap1 = read_account_snapshot(acct_leg)
    err_24 = rep_aa24.get("error")
    ok_24 = (
        err_24 is not None
        and ("AA24" in json.dumps(err_24) or err_24.get("code") == -32507)
        and snap0 == snap1
    )
    logger.record(
        "security_negative_AA24_wrong_signature",
        "PASS" if ok_24 else "FAIL",
        f"rpcError={json.dumps(err_24)[:220]} zeroSideEffects={snap0 == snap1}",
        rule="ERC-4337/AA24",
    )
    results["AA24_wrongSignature"] = {
        "account": acct_leg,
        "rpcError": err_24,
        "zeroSideEffects": snap0 == snap1,
        "zeroSideEffectsNote": REJECTED_ZERO_SIDE_EFFECTS_NOTE,
        "stateBefore": snap0,
        "stateAfter": snap1,
        "passed": ok_24,
    }

    # 2. Expired validUntil (AA22) — valid ECDSA signature over validUntil=1 (in the past)
    snap0 = read_account_snapshot(acct_leg)
    uo_aa22 = build_signed_legacy_userop(
        acct_leg, eph_key_leg, nonce=0, policy_epoch=1, valid_after=0, valid_until=1
    )
    rep_aa22 = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(uo_aa22), ENTRY_POINT_V07])
    snap1 = read_account_snapshot(acct_leg)
    err_22 = rep_aa22.get("error")
    err_22_s = json.dumps(err_22 or {})
    ok_22 = (
        err_22 is not None
        and ("AA22" in err_22_s or "expired" in err_22_s.lower() or "validuntil" in err_22_s.lower())
        and snap0 == snap1
    )
    logger.record(
        "security_negative_AA22_expired_validUntil",
        "PASS" if ok_22 else "FAIL",
        f"rpcError={err_22_s[:220]} zeroSideEffects={snap0 == snap1}",
        rule="ERC-4337/AA22",
    )
    results["AA22_expiredValidUntil"] = {
        "account": acct_leg,
        "validUntil": 1,
        "rpcError": err_22,
        "zeroSideEffects": snap0 == snap1,
        "zeroSideEffectsNote": REJECTED_ZERO_SIDE_EFFECTS_NOTE,
        "stateBefore": snap0,
        "stateAfter": snap1,
        "passed": ok_22,
    }

    # 3a. Old policyEpoch (AA23 PolicySnapshotMismatch) on Legacy account (epoch=0 != 1)
    snap0 = read_account_snapshot(acct_leg)
    uo_old_epoch = build_signed_legacy_userop(acct_leg, eph_key_leg, nonce=0, policy_epoch=0, calldata_epoch=0)
    rep_old_epoch = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(uo_old_epoch), ENTRY_POINT_V07])
    snap1 = read_account_snapshot(acct_leg)
    err_ep = rep_old_epoch.get("error")
    err_ep_s = json.dumps(err_ep or {})
    ok_ep = (
        err_ep is not None
        and ("AA23" in err_ep_s or SELECTOR_POLICY_SNAPSHOT_MISMATCH.lower() in err_ep_s.lower() or "PolicySnapshotMismatch" in err_ep_s)
        and snap0 == snap1
    )
    logger.record(
        "security_negative_AA23_old_policyEpoch",
        "PASS" if ok_ep else "FAIL",
        f"rpcError={err_ep_s[:220]} zeroSideEffects={snap0 == snap1}",
        rule="ERC-4337/AA23",
    )
    results["AA23_oldPolicyEpoch"] = {
        "account": acct_leg,
        "submittedPolicyEpoch": 0,
        "onChainPolicyEpoch": 1,
        "expectedSelector": SELECTOR_POLICY_SNAPSHOT_MISMATCH,
        "rpcError": err_ep,
        "zeroSideEffects": snap0 == snap1,
        "zeroSideEffectsNote": REJECTED_ZERO_SIDE_EFFECTS_NOTE,
        "stateBefore": snap0,
        "stateAfter": snap1,
        "passed": ok_ep,
    }

    # 3b. PQ downgrade (AA23 PolicySnapshotMismatch): Legacy envelope submitted to Mode A PQ account
    snap_pq0 = read_account_snapshot(acct_pq)
    pq_nonce = snap_pq0["nonce"]
    s1_pq = int(snap_pq0["sSlots"]["S+1"], 16)
    pq_epoch = (s1_pq >> 8) & ((1 << 64) - 1)
    uo_downgrade = build_signed_legacy_userop(
        acct_pq, eph_key_leg, nonce=pq_nonce, policy_epoch=pq_epoch,
        envelope_mode=1, calldata_mode=1, calldata_epoch=pq_epoch,
    )
    rep_dg = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(uo_downgrade), ENTRY_POINT_V07])
    snap_pq1 = read_account_snapshot(acct_pq)
    err_dg = rep_dg.get("error")
    err_dg_s = json.dumps(err_dg or {})
    ok_dg = (
        err_dg is not None
        and ("AA23" in err_dg_s or SELECTOR_POLICY_SNAPSHOT_MISMATCH.lower() in err_dg_s.lower() or "PolicySnapshotMismatch" in err_dg_s)
        and snap_pq0 == snap_pq1
    )
    logger.record(
        "security_negative_AA23_pq_downgrade",
        "PASS" if ok_dg else "FAIL",
        f"account={acct_pq} pqEpoch={pq_epoch} rpcError={err_dg_s[:220]} zeroSideEffects={snap_pq0 == snap_pq1}",
        rule="ERC-4337/AA23",
    )
    results["AA23_pqDowngrade"] = {
        "account": acct_pq,
        "onChainMode": 3,
        "submittedEnvelopeMode": 1,
        "onChainPolicyEpoch": pq_epoch,
        "expectedSelector": SELECTOR_POLICY_SNAPSHOT_MISMATCH,
        "rpcError": err_dg,
        "zeroSideEffects": snap_pq0 == snap_pq1,
        "zeroSideEffectsNote": REJECTED_ZERO_SIDE_EFFECTS_NOTE,
        "stateBefore": snap_pq0,
        "stateAfter": snap_pq1,
        "passed": ok_dg,
    }
    return results


def run_canonical_500k_control(
    fixture: dict[str, Any],
    deployment: dict[str, Any],
    tracer_js: str,
    ep_sim_bytecode: str | None,
    beneficiary: str,
    stack: LocalStackRunner,
    logger: CheckLogger,
    tracer_timeout: str | None = None,
) -> dict[str, Any]:
    """Under env.canonical-500k.example (MAX_VERIFICATION_GAS=500000): Legacy passes; Hybrid & PQ rejected."""
    if not tracer_timeout or not tracer_timeout.strip():
        raise ValueError("run_canonical_500k_control requires tracer_timeout from the loaded profile (S-A, N-H)")
    sender = deployment["accounts"]["A"]
    cases = fixture["accounts"]["A"]["cases"]

    # 1. Legacy EXECUTE passes through 500k Rundler (try fixture vGas=500,000; if strict <500k, test fresh 400,000)
    leg_uo = fixture_case_to_userop(sender, cases["legacyExecute"])
    leg_trace, leg_trace_method = run_js_debug_trace_call(
        leg_uo, tracer_js, ep_sim_bytecode, beneficiary, tracer_timeout=tracer_timeout
    )
    leg_submit_started_utc = datetime.now(timezone.utc).isoformat()
    leg_send = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(leg_uo), ENTRY_POINT_V07])
    legacy_boundary_note = None
    if "error" in leg_send and leg_send["error"] is not None:
        # Handle strict `< 500000` boundary (LIM-060) honestly by testing a fresh Legacy op at vGas=400,000
        legacy_boundary_note = {"fixture500kError": leg_send["error"]}
        fresh_acc, _, fresh_key = deploy_fresh_legacy_account(deployment, b"phase7-t2-500k-legacy")
        stack.register_secret_for_redaction(fresh_key)
        leg_uo = build_signed_legacy_userop(fresh_acc, fresh_key, nonce=0, policy_epoch=1, verification_gas=400_000)
        leg_trace, leg_trace_method = run_js_debug_trace_call(
            leg_uo, tracer_js, ep_sim_bytecode, beneficiary, tracer_timeout=tracer_timeout
        )
        leg_submit_started_utc = datetime.now(timezone.utc).isoformat()
        leg_send = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(leg_uo), ENTRY_POINT_V07])
        if "error" in leg_send and leg_send["error"] is not None:
            logger.record("canonical_500k_legacy_pass", "FAIL", f"Unexpected rejection: {leg_send['error']}", rule="LIM-060")
            raise RuntimeError(f"Canonical 500k rejected Legacy EXECUTE (400k): {leg_send['error']}")
        # Also advance Account A's nonce 0 on Anvil so fixture nonces stay aligned for Hybrid/PQ checks
        send_impersonated_tx(
            HELPER_CALLER, ENTRY_POINT_V07,
            encode_handle_ops_call([fixture_case_to_userop(sender, cases["legacyExecute"])], HELPER_CALLER),
            gas=2_000_000,
        )
    leg_rcpt = wait_userop_receipt(leg_send["result"], tracer_timeout=tracer_timeout)
    leg_receipt_observed_utc = datetime.now(timezone.utc).isoformat()
    leg_tx_hash = leg_rcpt["receipt"]["transactionHash"]
    leg_tx_obj = json_rpc(ANVIL_PORT, "eth_getTransactionByHash", [leg_tx_hash])
    leg_outer_tx_gas_limit = int(leg_tx_obj["gas"], 16) if leg_tx_obj and "gas" in leg_tx_obj else None
    leg_ok = int(leg_rcpt["receipt"]["status"], 16) == 1 and bool(leg_rcpt["success"])
    logger.record(
        "canonical_500k_legacy_pass",
        "PASS" if leg_ok else "FAIL",
        f"userOpHash={leg_send['result']} vGas={leg_uo['verificationGasLimit']} "
        f"txStatus={leg_rcpt['receipt']['status']} uoSuccess={leg_rcpt['success']} outerGasLimit={leg_outer_tx_gas_limit}",
        rule="LIM-060",
    )

    # Advance Account A directly on Anvil (via EntryPoint.handleOps) to Hybrid state (register, legacyGuardian, legacyToHybrid)
    for setup_name in ("register", "legacyGuardian", "legacyToHybrid"):
        setup_uo = fixture_case_to_userop(sender, cases[setup_name])
        send_impersonated_tx(
            HELPER_CALLER, ENTRY_POINT_V07, encode_handle_ops_call([setup_uo], HELPER_CALLER), gas=12_000_000
        )

    # 2. Hybrid EXECUTE rejected at admission by 500k Rundler
    snap_h0 = read_account_snapshot(sender)
    hyb_uo = fixture_case_to_userop(sender, cases["hybridExecute"])
    hyb_send = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(hyb_uo), ENTRY_POINT_V07])
    snap_h1 = read_account_snapshot(sender)
    hyb_err = hyb_send.get("error")
    hyb_rejected = hyb_err is not None and snap_h0 == snap_h1
    logger.record(
        "canonical_500k_hybrid_rejected",
        "PASS" if hyb_rejected else "FAIL",
        f"rpcError={json.dumps(hyb_err)[:220]} zeroSideEffects={snap_h0 == snap_h1}",
        rule="LIM-060",
    )

    # Advance Account A directly on Anvil through remaining Hybrid ops to PQ state
    for setup_name in (
        "hybridExecute", "hybridECDSARotate", "hybridNewOwner",
        "hybridGuardian0", "hybridGuardian1", "hybridGuardian2",
        "hybridMLDSARotate", "hybridNewKey", "hybridToPQ",
    ):
        setup_uo = fixture_case_to_userop(sender, cases[setup_name])
        send_impersonated_tx(
            HELPER_CALLER, ENTRY_POINT_V07, encode_handle_ops_call([setup_uo], HELPER_CALLER), gas=12_000_000
        )

    # 3. PQ EXECUTE rejected at admission by 500k Rundler
    snap_p0 = read_account_snapshot(sender)
    pq_uo = fixture_case_to_userop(sender, cases["pqExecute"])
    pq_send = json_rpc_raw(RUNDLER_PORT, "eth_sendUserOperation", [to_rpc_userop_v07(pq_uo), ENTRY_POINT_V07])
    snap_p1 = read_account_snapshot(sender)
    pq_err = pq_send.get("error")
    pq_rejected = pq_err is not None and snap_p0 == snap_p1
    logger.record(
        "canonical_500k_pq_rejected",
        "PASS" if pq_rejected else "FAIL",
        f"rpcError={json.dumps(pq_err)[:220]} zeroSideEffects={snap_p0 == snap_p1}",
        rule="LIM-060",
    )

    return {
        "profile": "env.canonical-500k.example",
        "maxVerificationGas": 500_000,
        "legacyExecute": {
            "passed": leg_ok,
            "verificationGasLimit": int(leg_uo["verificationGasLimit"]),
            "boundaryNote": legacy_boundary_note,
            "userOpHash": leg_send["result"],
            "txHash": leg_tx_hash,
            "submitStartedAtUtc": leg_submit_started_utc,
            "receiptObservedAtUtc": leg_receipt_observed_utc,
            "outerTxGasLimit": leg_outer_tx_gas_limit,
            "rundlerProposalGasLimit": None,
            "proposalMatched": False,
            "withinDefault05BuilderTarget": None,
            "traceSource": HARNESS_TRACER_REPLAY_SOURCE,
            "traceEntryMethod": leg_trace_method,
            "rawTracerOutput": leg_trace,
        },
        "hybridExecute": {
            "rejected": hyb_rejected,
            "verificationGasLimit": int(cases["hybridExecute"]["verificationGas"]),
            "rpcError": hyb_err,
            "zeroSideEffects": snap_h0 == snap_h1,
            "zeroSideEffectsNote": REJECTED_ZERO_SIDE_EFFECTS_NOTE,
            "stateBefore": snap_h0,
            "stateAfter": snap_h1,
        },
        "pqExecute": {
            "rejected": pq_rejected,
            "verificationGasLimit": int(cases["pqExecute"]["verificationGas"]),
            "rpcError": pq_err,
            "zeroSideEffects": snap_p0 == snap_p1,
            "zeroSideEffectsNote": REJECTED_ZERO_SIDE_EFFECTS_NOTE,
            "stateBefore": snap_p0,
            "stateAfter": snap_p1,
        },
    }


def evaluate_alto_crosscheck_prereqs() -> dict[str, Any]:
    """Honest check of Alto cross-check prerequisites without installing anything."""
    alto_bin = os.environ.get("ALTO_BIN") or shutil.which("alto")
    pnpm_bin = shutil.which("pnpm")
    corepack_bin = shutil.which("corepack")
    if alto_bin:
        return {
            "status": "binary-detected-not-auto-invoked",
            "altoBin": alto_bin,
            "reason": "Optional Alto cross-check requires explicit runtime executor keys; primary N2 evidence is Rundler.",
        }
    return {
        "status": "not-run",
        "reason": "Locked Alto 0.0.21 (2fef849bce646e8139846d5ff0cc0c5b4612db7f) executable is not built on host and new installs are forbidden.",
        "missingPrerequisites": [
            f"alto binary on PATH / ALTO_BIN: absent",
            f"pnpm 8.15.4 on PATH: {'present' if pnpm_bin else 'absent'}",
            f"corepack on PATH: {'present' if corepack_bin else 'absent'}",
            "n2-sources/alto.tar.gz lacks all 10 contracts/lib submodules and generated src/contracts (per T0 preflight.json probe2.alto & T1 receipt verificationScope.altoRuntime).",
        ],
    }


# ---------------------------------------------------------------------------
# Evidence archiving (atomic JSON + gzipped raw Rundler logs with offsets)
# ---------------------------------------------------------------------------
def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    encoded = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    json.loads(encoded)
    tmp.write_text(encoded, encoding="utf-8")
    os.replace(tmp, path)


def update_gzipped_rundler_logs(
    gz_path: Path,
    profile_logs: dict[str, str],
) -> dict[str, dict[str, int]]:
    """Merge per-profile raw Rundler logs into n2-rundler-logs.txt.gz and return byte offsets."""
    existing_sections: dict[str, str] = {}
    marker_re = re.compile(r"^===== PROFILE: ([^\s]+) =====\n", re.MULTILINE)
    if gz_path.exists():
        try:
            old_text = gzip.decompress(gz_path.read_bytes()).decode("utf-8", errors="replace")
            matches = list(marker_re.finditer(old_text))
            for idx, m in enumerate(matches):
                pname = m.group(1)
                start = m.end()
                end = matches[idx + 1].start() if idx + 1 < len(matches) else len(old_text)
                existing_sections[pname] = old_text[start:end]
        except Exception:  # noqa: BLE001
            pass

    existing_sections.update(profile_logs)

    full_buf = bytearray()
    offsets: dict[str, dict[str, int]] = {}
    for pname in sorted(existing_sections.keys()):
        header = f"===== PROFILE: {pname} =====\n".encode("utf-8")
        body = existing_sections[pname].encode("utf-8")
        if not body.endswith(b"\n"):
            body += b"\n"
        start_off = len(full_buf)
        full_buf.extend(header)
        full_buf.extend(body)
        offsets[pname] = {
            "uncompressedByteStart": start_off,
            "uncompressedByteEnd": len(full_buf),
            "uncompressedBytes": len(header) + len(body),
        }

    gz_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = gz_path.with_suffix(gz_path.suffix + ".tmp")
    with gzip.open(tmp, "wb", compresslevel=6) as fh:
        fh.write(bytes(full_buf))
    os.replace(tmp, gz_path)
    return offsets


# ---------------------------------------------------------------------------
# --check-only mode (VM self-test & PC pre-run smoke check)
# ---------------------------------------------------------------------------
def _locate_account_factory_artifact_for_check(
    repo: Path,
    contracts_out: Path | None,
) -> Path | None:
    """Locate locked Phase 9R AccountFactory.json for --check-only regression testing (no hardcoded VM paths)."""
    rel = Path("AccountFactory.sol") / "AccountFactory.json"
    if contracts_out is not None:
        explicit = contracts_out / rel
        return explicit if explicit.exists() else None
    for cand in (repo / "contracts" / "out" / rel, REPO_GUESS / "contracts" / "out" / rel):
        if cand.exists():
            return cand
    exp_len, exp_sha = LOCKED_RUNTIME_SHAS["AccountFactory"]
    try:
        sibling_matches = sorted(REPO_GUESS.parent.glob("*/contracts/out/AccountFactory.sol/AccountFactory.json"))
        for cand in sibling_matches:
            if not cand.exists():
                continue
            try:
                art = json.loads(cand.read_text(encoding="utf-8"))
                dep = bytes.fromhex(art.get("deployedBytecode", {}).get("object", "").removeprefix("0x"))
                if len(dep) == exp_len and hashlib.sha256(dep).hexdigest() == exp_sha:
                    return cand
            except Exception:  # noqa: BLE001
                continue
    except OSError:
        pass
    return None


def _locate_rundler_log_fixture_for_check(
    repo: Path,
    rundler_log_fixture: Path | None,
) -> Path | None:
    """Locate gzipped Rundler log fixture (preferring Run 6) for --check-only unit tests (no hardcoded VM paths)."""
    if rundler_log_fixture is not None:
        return rundler_log_fixture if rundler_log_fixture.exists() else None
    try:
        for pattern in ("*/n2-rundler-logs-t2-run6.txt.gz", "*/n2-rundler-logs-t2.txt.gz"):
            for cand in sorted(REPO_GUESS.parent.glob(pattern)):
                if cand.exists():
                    return cand
    except OSError:
        pass
    archive_cand = repo / "docs" / "archive" / "phase7" / "n2-rundler-logs.txt.gz"
    if archive_cand.exists():
        return archive_cand
    return None


def _locate_trace_json_fixture_for_check(
    repo: Path,
    log_fixture_path: Path | None,
) -> Path | None:
    """Locate matching trace JSON fixture (preferring Run 6) for --check-only op-hash pairing tests."""
    if log_fixture_path is not None:
        if "run6" in log_fixture_path.name:
            cand = log_fixture_path.parent / "n2-runtime-trace-t2-run6.json"
            if cand.exists():
                return cand
        cand2 = log_fixture_path.parent / "n2-runtime-trace-t2.json"
        if cand2.exists():
            return cand2
    archive_cand = repo / "docs" / "archive" / "phase7" / "n2-runtime-trace.json"
    if archive_cand.exists():
        return archive_cand
    return None


# Verbatim archived lines 97-108 of Run-5 n2-rundler-logs.txt.gz (fallback when fixture archive is absent)
RUN5_STARTUP_EXCERPT_LINES_97_108 = "\n".join([
    "            SecretBox<str>([REDACTED]),",
    "        ),",
    "        unsafe_mode: false,",
    "        max_verification_gas: 8000000,",
    "        max_uo_cost: None,",
    "        target_bundle_transaction_gas_limit_ratio: 0.5,",
    "        max_bundle_transaction_gas_limit_ratio: 0.9,",
    "        min_stake_value: 1000000000000000000,",
    "        min_unstake_delay: 86400,",
    '        tracer_timeout: "60s",',
    "        enable_unsafe_fallback: false,",
    "        user_operation_event_block_distance: None,",
])


def run_check_only(
    repo: Path,
    refs_dir: Path | None,
    contracts_out: Path | None,
    wsl_tracer_path: str,
    distro: str,
    user: str,
    logger: CheckLogger,
    rundler_log_fixture: Path | None = None,
) -> int:
    """Validate pure-Python crypto, bundler configs, fixture hashes, ABI guards, and tracer assertion logic."""
    # 1. Pure-Python secp256k1 & Keccak-256 self-test (N-3)
    kats = secp256k1_self_test()
    logger.record("secp256k1_pure_self_test", "PASS", json.dumps(kats))

    # 2. Bundler configs (3 profiles + chain-spec + alto)
    bundler_dir = repo / "bundler"
    if not bundler_dir.exists() and (REPO_GUESS / "bundler").exists():
        bundler_dir = REPO_GUESS / "bundler"
    cs_path = bundler_dir / "rundler" / "chain-spec.local.toml"
    cs = tomllib.loads(cs_path.read_text(encoding="utf-8"))
    cs_ok = (
        cs.get("id") == 31337
        and cs.get("block_gas_limit") == 60_000_000
        and cs.get("transaction_gas_limit") == 16_777_216
        and cs.get("eip7623_enabled") is True
    )
    logger.record("bundler_chain_spec_toml", "PASS" if cs_ok else "FAIL", json.dumps(cs))

    start_local_path = bundler_dir / "rundler" / "start_local.py"
    start_local_mod = None
    if start_local_path.exists():
        rundler_dir_str = str(bundler_dir / "rundler")
        if rundler_dir_str not in sys.path:
            sys.path.insert(0, rundler_dir_str)
        spec = importlib.util.spec_from_file_location("phase7_start_local_check", start_local_path)
        if spec is not None and spec.loader is not None:
            start_local_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(start_local_mod)

    load_profile_results: dict[str, Any] = {}
    for pname, exp_mvg in PROFILES.items():
        pfile = bundler_dir / "rundler" / pname
        kv = dict(line.split("=", 1) for line in pfile.read_text(encoding="utf-8").splitlines() if "=" in line)
        p_ok = (
            int(kv.get("MAX_VERIFICATION_GAS", "0")) == exp_mvg
            and kv.get("TARGET_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO") == "0.5"
            and kv.get("MAX_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO") == "0.9"
            and kv.get("ENABLED_ENTRY_POINTS") == "v0.7"
            and kv.get("RPC_HOST") == "127.0.0.1"
            and kv.get("RPC_PORT") == "3000"
            and kv.get("TRACER_TIMEOUT") == EXPECTED_TRACER_TIMEOUT
            and kv.get("PROVIDER_CLIENT_TIMEOUT_SECONDS") == EXPECTED_PROVIDER_CLIENT_TIMEOUT_SECONDS
            and kv.get("RPC_TIMEOUT_SECONDS") == EXPECTED_RPC_TIMEOUT_SECONDS
        )
        logger.record(f"bundler_profile_{pname}", "PASS" if p_ok else "FAIL", json.dumps(kv))
        if start_local_mod is not None:
            try:
                loaded = start_local_mod.load_profile(pname)
                lp_ok = (
                    loaded == kv
                    and loaded.get("PROVIDER_CLIENT_TIMEOUT_SECONDS") == EXPECTED_PROVIDER_CLIENT_TIMEOUT_SECONDS
                    and loaded.get("RPC_TIMEOUT_SECONDS") == EXPECTED_RPC_TIMEOUT_SECONDS
                    and loaded.get("TRACER_TIMEOUT") == EXPECTED_TRACER_TIMEOUT
                )
                load_profile_results[pname] = {
                    "accepted": lp_ok,
                    "tracerTimeout": loaded.get("TRACER_TIMEOUT"),
                    "providerClientTimeoutSeconds": loaded.get("PROVIDER_CLIENT_TIMEOUT_SECONDS"),
                    "rpcTimeoutSeconds": loaded.get("RPC_TIMEOUT_SECONDS"),
                }
            except Exception as err:  # noqa: BLE001
                load_profile_results[pname] = {"accepted": False, "error": str(err)}

    lp_all_ok = (
        start_local_mod is not None
        and len(load_profile_results) == len(PROFILES)
        and all(v.get("accepted") is True for v in load_profile_results.values())
    )
    logger.record(
        "bundler_start_local_load_profile",
        "PASS" if lp_all_ok else "FAIL",
        json.dumps(load_profile_results),
    )

    # 2b. Timeout scheme A constants & profile timeout loader (S1, N-H)
    nonexistent_raised = False
    try:
        load_profile_tracer_timeout(repo, "nonexistent.profile")
    except RuntimeError:
        nonexistent_raised = True
    timeout_scheme_ok = (
        EXPECTED_TRACER_TIMEOUT == "90s"
        and EXPECTED_PROVIDER_CLIENT_TIMEOUT_SECONDS == "120"
        and EXPECTED_RPC_TIMEOUT_SECONDS == "120"
        and HTTP_TIMEOUT_SECONDS == 150.0
        and all(load_profile_tracer_timeout(repo, p) == "90s" for p in PROFILES)
        and nonexistent_raised
    )
    logger.record(
        "timeout_scheme_a_constants_and_loader",
        "PASS" if timeout_scheme_ok else "FAIL",
        f"tracerTimeout={EXPECTED_TRACER_TIMEOUT} rpc={EXPECTED_RPC_TIMEOUT_SECONDS} "
        f"provider={EXPECTED_PROVIDER_CLIENT_TIMEOUT_SECONDS} http={HTTP_TIMEOUT_SECONDS} "
        f"nonexistentProfileRaised={nonexistent_raised}",
    )

    # 2b2. N-H missing TRACER_TIMEOUT must fail loudly (no silent default)
    missing_key_raised = False
    empty_val_raised = False
    start_local_strict_ok = False
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_repo = Path(tmp_dir)
        tmp_rundler = tmp_repo / "bundler" / "rundler"
        tmp_rundler.mkdir(parents=True, exist_ok=True)
        (tmp_rundler / "env.missing-timeout.example").write_text(
            "MAX_VERIFICATION_GAS=5000000\nRPC_PORT=3000\n",
            encoding="utf-8",
        )
        (tmp_rundler / "env.empty-timeout.example").write_text(
            "MAX_VERIFICATION_GAS=5000000\nTRACER_TIMEOUT=\n",
            encoding="utf-8",
        )
        try:
            load_profile_tracer_timeout(tmp_repo, "env.missing-timeout.example")
        except RuntimeError as err:
            missing_key_raised = "TRACER_TIMEOUT" in str(err)
        try:
            load_profile_tracer_timeout(tmp_repo, "env.empty-timeout.example")
        except RuntimeError as err:
            empty_val_raised = "TRACER_TIMEOUT" in str(err)
        if start_local_mod is not None:
            orig_here = start_local_mod.HERE
            try:
                start_local_mod.HERE = tmp_rundler
                (tmp_rundler / "env.default.example").write_text(
                    "MAX_VERIFICATION_GAS=5000000\nRPC_PORT=3000\n",
                    encoding="utf-8",
                )
                try:
                    start_local_mod.load_profile("env.default.example")
                except RuntimeError:
                    start_local_strict_ok = True
            finally:
                start_local_mod.HERE = orig_here
    nh_ok = missing_key_raised and empty_val_raised and nonexistent_raised and start_local_strict_ok
    logger.record(
        "n_h_missing_tracer_timeout_fails_loudly",
        "PASS" if nh_ok else "FAIL",
        f"missingKeyRaised={missing_key_raised} emptyValRaised={empty_val_raised} "
        f"nonexistentRaised={nonexistent_raised} startLocalStrict={start_local_strict_ok}",
    )

    # 2b3. S-A profile-derived wait_userop_receipt timeout (AST + signature check) & N-A all-34-steps archival
    wait_90 = derive_userop_receipt_wait_seconds("90s")
    wait_75 = derive_userop_receipt_wait_seconds("75s")
    nesting_ok = parse_duration_seconds("90s") < wait_90 <= HTTP_TIMEOUT_SECONDS
    wait_sig = inspect.signature(wait_userop_receipt)
    wait_params = list(wait_sig.parameters.keys())
    has_profile_param = (
        wait_params == ["userop_hash", "tracer_timeout"]
        and wait_sig.parameters["tracer_timeout"].default is inspect.Parameter.empty
    )
    # Inspect AST of all call sites in run_positive_journey and run_canonical_500k_control
    wait_calls_checked = 0
    wait_calls_all_profile_derived = True
    for fn_obj in (run_positive_journey, run_canonical_500k_control):
        tree = ast.parse(inspect.getsource(fn_obj))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "wait_userop_receipt":
                wait_calls_checked += 1
                kw_names = {kw.arg for kw in node.keywords}
                if "timeout" in kw_names or "tracer_timeout" not in kw_names:
                    wait_calls_all_profile_derived = False
                for kw in node.keywords:
                    if kw.arg == "tracer_timeout" and isinstance(kw.value, ast.Constant):
                        wait_calls_all_profile_derived = False
    # Inspect AST of run_positive_journey: captured_raw_traces subscript assign must be directly in the journey loop body
    pj_tree = ast.parse(inspect.getsource(run_positive_journey))
    na_all_steps_archived = False
    for node in ast.walk(pj_tree):
        if isinstance(node, ast.For) and isinstance(node.target, ast.Name) and node.target.id == "case_name":
            for stmt in node.body:
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Subscript)
                    and isinstance(stmt.targets[0].value, ast.Name)
                    and stmt.targets[0].value.id == "captured_raw_traces"
                ):
                    na_all_steps_archived = True
    sa_ok = (
        wait_90 == 150.0
        and wait_75 == 135.0
        and nesting_ok
        and has_profile_param
        and wait_calls_checked == 2
        and wait_calls_all_profile_derived
    )
    logger.record(
        "s_a_wait_userop_receipt_profile_derived",
        "PASS" if sa_ok else "FAIL",
        f"waitAt90s={wait_90} waitAt75s={wait_75} nesting90LtWaitLe150={nesting_ok} "
        f"waitCallsChecked={wait_calls_checked} allProfileDerived={wait_calls_all_profile_derived} "
        f"sigParams={wait_params}",
    )
    logger.record(
        "n_a_all_34_steps_raw_trace_archival",
        "PASS" if na_all_steps_archived else "FAIL",
        f"policy={RAW_TRACER_ARCHIVE_POLICY!r} unconditionalInJourneyLoop={na_all_steps_archived}",
    )

    # 2c. S3 binary override refusal check (both live env cleanliness and synthetic refusal)
    live_env_clean = True
    live_env_err = ""
    try:
        assert_no_binary_overrides()
    except RuntimeError as err:
        live_env_clean = False
        live_env_err = str(err)
    refuse_rundler = False
    try:
        assert_no_binary_overrides({"RUNDLER_BIN": "/tmp/fake-rundler"})
    except RuntimeError as err:
        refuse_rundler = "RUNDLER_BIN" in str(err)
    refuse_anvil = False
    try:
        assert_no_binary_overrides({"ANVIL_BIN": "/tmp/fake-anvil"})
    except RuntimeError as err:
        refuse_anvil = "ANVIL_BIN" in str(err)
    allow_clean = False
    try:
        assert_no_binary_overrides({})
        allow_clean = True
    except RuntimeError:
        allow_clean = False
    s3_ok = live_env_clean and refuse_rundler and refuse_anvil and allow_clean
    logger.record(
        "s3_binary_override_refusal",
        "PASS" if s3_ok else "FAIL",
        f"liveEnvClean={live_env_clean} refuseRundlerBin={refuse_rundler} refuseAnvilBin={refuse_anvil} "
        f"allowCleanEnv={allow_clean}" + (f" err={live_env_err}" if live_env_err else ""),
    )

    # 2d. N5 start_local.resolve_binaries single source of truth check
    n5_ok = False
    if start_local_mod is not None and hasattr(start_local_mod, "resolve_binaries"):
        saved_ab = os.environ.pop("ANVIL_BIN", None)
        saved_rb = os.environ.pop("RUNDLER_BIN", None)
        try:
            def_a, def_r = start_local_mod.resolve_binaries()
            os.environ["ANVIL_BIN"] = "/opt/test/anvil"
            os.environ["RUNDLER_BIN"] = "/opt/test/rundler"
            ovr_a, ovr_r = start_local_mod.resolve_binaries()
            os.environ.pop("ANVIL_BIN", None)
            os.environ.pop("RUNDLER_BIN", None)
            rst_a, rst_r = start_local_mod.resolve_binaries()
            n5_ok = (
                def_a == start_local_mod.DEFAULT_ANVIL
                and def_r == start_local_mod.DEFAULT_RUNDLER
                and str(ovr_a) == "/opt/test/anvil"
                and str(ovr_r) == "/opt/test/rundler"
                and rst_a == start_local_mod.DEFAULT_ANVIL
                and rst_r == start_local_mod.DEFAULT_RUNDLER
            )
        finally:
            if saved_ab is not None:
                os.environ["ANVIL_BIN"] = saved_ab
            if saved_rb is not None:
                os.environ["RUNDLER_BIN"] = saved_rb
    logger.record("n5_start_local_resolve_binaries", "PASS" if n5_ok else "FAIL", f"singleSourceOfTruth={n5_ok}")

    alto_cfg = json.loads((bundler_dir / "alto" / "config.local.safe.json").read_text(encoding="utf-8"))
    alto_ok = alto_cfg.get("safe-mode") is True and alto_cfg.get("entrypoints") == ENTRY_POINT_V07
    logger.record("bundler_alto_safe_config", "PASS" if alto_ok else "FAIL", f"safe-mode={alto_cfg.get('safe-mode')}")

    # 3. Fixture loading & cryptographic cross-check (phase6-migration.json)
    fixture_candidates = [
        repo / "contracts" / "test" / "fixtures" / "phase6-migration.json",
    ]
    if refs_dir is not None:
        fixture_candidates.append(refs_dir / "phase6-migration.json")
    fixture_candidates.append(REPO_GUESS / "refs" / "phase6-migration.json")
    fixture_path = next((p for p in fixture_candidates if p.exists()), None)
    fixture: dict[str, Any] | None = None
    if fixture_path is None:
        logger.record("fixture_phase6_migration", "FAIL", "phase6-migration.json not found")
    else:
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        matched_uoh = 0
        matched_digest = 0
        total_cases = 0
        for label in ("A", "B"):
            sender = fixture["accounts"][label]["address"]
            for cname, case in fixture["accounts"][label]["cases"].items():
                total_cases += 1
                uo = fixture_case_to_userop(sender, case)
                if compute_userop_hash(uo, fixture["entryPoint"], fixture["chainId"]).lower() == case["userOpHash"].lower():
                    matched_uoh += 1
                sig_b = bytes.fromhex(case["signature"].removeprefix("0x"))
                ver = int.from_bytes(sig_b[32:64], "big")
                mode = int.from_bytes(sig_b[64:96], "big")
                kid = "0x" + sig_b[96:128].hex()
                epoch = int.from_bytes(sig_b[128:160], "big")
                va = int.from_bytes(sig_b[160:192], "big")
                vu = int.from_bytes(sig_b[192:224], "big")
                d = "0x" + compute_signing_digest(
                    fixture["chainId"], sender, fixture["entryPoint"], case["userOpHash"],
                    ver, mode, kid, epoch, va, vu, operation=int(case["operation"]),
                ).hex()
                if d.lower() == case["signingDigest"].lower():
                    matched_digest += 1
        # Verify our calldata & signature envelope encoders match A.legacyExecute byte-for-byte
        c0 = fixture["accounts"]["A"]["cases"]["legacyExecute"]
        cd_rebuilt = encode_execute_calldata(1, "0x" + "00" * 32, 1, fixture["recipient"], 1)
        cd_match = cd_rebuilt.lower() == c0["callData"].lower()
        sig0 = bytes.fromhex(c0["signature"].removeprefix("0x"))
        ecdsa_len = int.from_bytes(sig0[32 + 0x100 : 32 + 0x120], "big")
        ecdsa_raw = sig0[32 + 0x120 : 32 + 0x120 + ecdsa_len]
        env_rebuilt = encode_signature_envelope(1, 1, "0x" + "00" * 32, 1, 0, 0, ecdsa_raw, b"")
        env_match = env_rebuilt.lower() == c0["signature"].lower()
        rec_addr = ecrecover(bytes.fromhex(c0["signingDigest"][2:]), ecdsa_raw)
        rec_match = rec_addr.lower() == fixture["keys"]["owner1"]["material"].lower()
        fix_ok = (matched_uoh == total_cases == 72 and matched_digest == total_cases and cd_match and env_match and rec_match)
        logger.record(
            "fixture_phase6_migration_verification",
            "PASS" if fix_ok else "FAIL",
            f"path={fixture_path.name} userOpHash={matched_uoh}/{total_cases} signingDigest={matched_digest}/{total_cases} "
            f"callDataMatch={cd_match} envelopeMatch={env_match} ecrecoverOwner1={rec_match}",
        )

    # 4. Tracer JS stripping & fail-closed .ts refusal unit check
    assert strip_tracer_js_suffix("({result(){return {};}});export{};") == "({result(){return {};}})"
    ts_refused = False
    try:
        load_verified_tracer_js("validationTracerV0_7.ts", distro, user)
    except RuntimeError:
        ts_refused = True
    logger.record("tracer_js_trim_and_ts_refusal", "PASS" if ts_refused else "FAIL", f"tsRefused={ts_refused}")

    # 5. ERC-7562 assertion engine unit test (synthetic valid + synthetic violations)
    syn_sender = "0xDb829E588B973399Effc8B44473593D5D97B9E2D"
    syn_val = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512"
    syn_a = "0x000000000000000000000000000000000000AA01"
    syn_t = "0x000000000000000000000000000000000000BB01"
    base_s = key_registry_base_slot(syn_sender)
    base_g = guardian_base_slot(syn_sender)
    syn_hashes = {
        syn_sender.lower(): "0x" + "11" * 32,
        syn_val.lower(): "0x" + "22" * 32,
        syn_a.lower(): "0x" + "33" * 32,
        syn_t.lower(): "0x" + "44" * 32,
    }
    valid_pq_trace = {
        "callsFromEntryPoint": [{
            "topLevelMethodSig": "0x19822f7c",
            "topLevelTargetAddress": syn_sender.lower(),
            "opcodes": {"SLOAD": 4, "STATICCALL": 1, "EXTCODESIZE": 2, "EXTCODECOPY": 3},
            "access": {
                syn_sender.lower(): {
                    "reads": {hex(base_s + i): "0x01" for i in (1, 2, 3, 4)},
                    "writes": {},
                }
            },
            "contractInfo": {
                syn_val.lower(): {"opcode": "STATICCALL", "length": 14244, "header": "0x608060"},
                syn_a.lower(): {"opcode": "EXTCODESIZE", "length": 12289, "header": "0x00aabb"},
                syn_t.lower(): {"opcode": "EXTCODESIZE", "length": 3137, "header": "0x00ccdd"},
            },
            "extCodeAccessInfo": {syn_a.lower(): "EXTCODECOPY", syn_t.lower(): "EXTCODECOPY"},
        }],
        "calls": [],
    }
    res_valid = evaluate_tracer_output(valid_pq_trace, syn_sender, 3, syn_val, syn_a, syn_t, syn_hashes, syn_hashes)
    valid_all_pass = all(r["pass"] for r in res_valid)

    # Synthetic violating trace: TIMESTAMP, unfollowed GAS, oog=True, G-slot read, write slot, empty OP-041, COD-010 drift
    bad_trace = {
        "callsFromEntryPoint": [{
            "topLevelMethodSig": "0x19822f7c",
            "topLevelTargetAddress": syn_sender.lower(),
            "oog": True,
            "opcodes": {"TIMESTAMP": 1, "GAS": 1, "CREATE2": 1, "TLOAD": 1, "BALANCE": 1},
            "access": {
                syn_sender.lower(): {
                    "reads": {hex(base_s): "0x01", hex(base_g): "0x02"},
                    "writes": {hex(base_s + 1): 1},
                },
                syn_val.lower(): {"reads": {"0x00": "0x01"}, "writes": {}},
            },
            "contractInfo": {
                "0x0000000000000000000000000000000000041041": {"opcode": "EXTCODESIZE", "length": 0, "header": "0x"},
            },
            "extCodeAccessInfo": {},
        }],
        "calls": [{"type": "STATICCALL", "from": syn_sender, "to": "0x0000000000000000000000000000000000000001", "value": 0}],
    }
    drifted_hashes = {**syn_hashes, syn_a.lower(): "0x" + "99" * 32}
    res_bad = evaluate_tracer_output(bad_trace, syn_sender, 3, syn_val, syn_a, syn_t, syn_hashes, drifted_hashes)
    bad_all_caught = all(not r["pass"] for r in res_bad)

    # Verify N1 (non-opcodes removed), N2 (pqSkippedS0 not-applicable), N-C (OP-020 absent => pass),
    # N-B (OP-061/OP-062 precompile allow-list + project PQ-no-ecrecover), and S4 (COD-010 rename + proxy label)
    n1_ok = ("SETCODEFROM" not in ERC7562_BANNED_OPCODES_OP011) and ("SLOTNUM" not in ERC7562_BANNED_OPCODES_OP011)
    valid_legacy_trace = {
        "callsFromEntryPoint": [{
            "topLevelMethodSig": "0x19822f7c",
            "topLevelTargetAddress": syn_sender.lower(),
            "opcodes": {"SLOAD": 2},
            "access": {
                syn_sender.lower(): {
                    "reads": {hex(base_s): "0x01", hex(base_s + 1): "0x01"},
                    "writes": {},
                }
            },
            "contractInfo": {},
            "extCodeAccessInfo": {},
        }],
        "calls": [
            {"type": "STATICCALL", "from": syn_sender, "to": "0x0000000000000000000000000000000000000001", "value": 0},
            {"type": "STATICCALL", "from": syn_sender, "to": "0x0000000000000000000000000000000000000100", "value": 0},
        ],
    }
    res_leg = evaluate_tracer_output(
        valid_legacy_trace,
        syn_sender,
        1,
        syn_val,
        code_hashes_before={syn_sender.lower(): "0x" + "11" * 32},
        code_hashes_after={syn_sender.lower(): "0x" + "11" * 32},
        trace_method="handleOps(BeforeExecution_cutoff)",
    )
    by_chk = {r["check"]: r for r in res_leg}
    by_chk_bad = {r["check"]: r for r in res_bad}
    op020_leg = by_chk.get("callsFromEntryPoint_exists_and_no_oog", {})
    op020_bad = by_chk_bad.get("callsFromEntryPoint_exists_and_no_oog", {})
    sto010_leg = by_chk.get("sender_storage_reads_in_expected_S_range", {})
    cod010_leg = by_chk.get("codehash_identical_pre_submit_vs_inclusion_block", {})
    op062_leg = by_chk.get("no_unauthorized_value_calls_allowed_precompiles_and_pq_excludes_ecrecover", {})

    # N-B: test disallowed precompile calls (0x12 and 0x00) in Legacy mode must FAIL OP-062
    bad_precompile_trace = {
        **valid_legacy_trace,
        "calls": [
            {"type": "STATICCALL", "from": syn_sender, "to": "0x0000000000000000000000000000000000000012", "value": 0},
            {"type": "STATICCALL", "from": syn_sender, "to": "0x0000000000000000000000000000000000000000", "value": 0},
        ],
    }
    res_bad_precomp = evaluate_tracer_output(
        bad_precompile_trace,
        syn_sender,
        1,
        syn_val,
        code_hashes_before={syn_sender.lower(): "0x" + "11" * 32},
        code_hashes_after={syn_sender.lower(): "0x" + "11" * 32},
    )
    op062_bad_precomp = {r["check"]: r for r in res_bad_precomp}.get(
        "no_unauthorized_value_calls_allowed_precompiles_and_pq_excludes_ecrecover", {}
    )
    nb_op062_ok = (
        op062_leg.get("pass") is True
        and op062_leg.get("erc7562Rule") == "OP-061/OP-062 + project PQ-no-ecrecover"
        and len(op062_leg.get("observed", {}).get("allowedPrecompileCalls", [])) == 2
        and len(op062_leg.get("observed", {}).get("disallowedPrecompileCalls", [])) == 0
        and op062_bad_precomp.get("pass") is False
        and len(op062_bad_precomp.get("observed", {}).get("disallowedPrecompileCalls", [])) == 2
    )
    n2_pq_na_ok = (
        sto010_leg.get("observed", {}).get("pqSkippedS0") == "not-applicable"
        and sto010_leg.get("observed", {}).get("pqSkippedS0Verdict") == "not-applicable"
    )
    nc_op020_ok = (
        op020_leg.get("pass") is True
        and op020_leg.get("observed", {}).get("anyOog") is False
        and op020_leg.get("observed", {}).get("oogKeyPresent") is False
        and op020_leg.get("observed", {}).get("oogVerdict") == OP020_ABSENT_OOG_VERDICT
        and op020_leg.get("verdict") == OP020_ABSENT_OOG_VERDICT
        and op020_bad.get("pass") is False
        and op020_bad.get("observed", {}).get("anyOog") is True
        and op020_bad.get("observed", {}).get("oogVerdict") == "fail"
        and op020_bad.get("verdict") == "fail"
    )
    s4_ok = (
        bool(cod010_leg)
        and cod010_leg.get("label") == COD010_PROXY_LABEL
        and "codehash_set_identical_before_and_after_revalidation" not in by_chk
    )
    logger.record(
        "erc7562_assertion_engine_unit_test",
        "PASS" if (valid_all_pass and bad_all_caught and n1_ok and n2_pq_na_ok and nc_op020_ok and nb_op062_ok and s4_ok) else "FAIL",
        f"validPQPassed={sum(1 for r in res_valid if r['pass'])}/{len(res_valid)}, "
        f"syntheticViolationsCaught={sum(1 for r in res_bad if not r['pass'])}/{len(res_bad)}, "
        f"n1CleanBannedList={n1_ok}, n2PqSkippedS0NA={n2_pq_na_ok}, ncOp020AbsentPass={nc_op020_ok}, "
        f"nbOp062AllowList={nb_op062_ok}, s4Cod010ProxyLabel={s4_ok}",
    )

    # 5a. M2 + N4 startup log parser regression tests (4 mandatory cases + ANSI + N4 structured chain-spec)
    log_fixture_path = _locate_rundler_log_fixture_for_check(repo, rundler_log_fixture)
    fixture_full_text: str | None = None
    excerpt_source = "embedded_lines_97_108"
    excerpt_97_108 = RUN5_STARTUP_EXCERPT_LINES_97_108
    if log_fixture_path is not None:
        fixture_full_text = gzip.decompress(log_fixture_path.read_bytes()).decode("utf-8", errors="replace")
        fixture_lines = fixture_full_text.splitlines()
        if len(fixture_lines) >= 108:
            excerpt_97_108 = "\n".join(fixture_lines[96:108])
            excerpt_source = f"{log_fixture_path.name}:L97-108"

    # (a) Real Run-5 excerpt lines 97-108 (+ ANSI-wrapped variant) -> PASS
    t_a = parse_rundler_startup_log(excerpt_97_108, 8_000_000)
    ansi_wrapped_a = (
        "\x1b[2m2026-12-06T19:09:11Z\x1b[0m \x1b[32mINFO\x1b[0m\n"
        "        \x1b[32munsafe_mode: false,\x1b[0m\n"
        "        \x1b[32menable_unsafe_fallback: false,\x1b[0m\n"
    )
    t_a_ansi = parse_rundler_startup_log(ansi_wrapped_a, 8_000_000)
    case_a_ok = (
        t_a["unsafeFalseVerified"] is True
        and t_a["unsafeFlagAbsent"] is True
        and t_a["maxVerificationGasSeen"] is True
        and t_a_ansi["unsafeFalseVerified"] is True
    )
    # (b) Same excerpt with each value flipped to true -> FAIL
    flip_um = excerpt_97_108.replace("unsafe_mode: false", "unsafe_mode: true", 1)
    flip_ef = excerpt_97_108.replace("enable_unsafe_fallback: false", "enable_unsafe_fallback: true", 1)
    t_b1 = parse_rundler_startup_log(flip_um, 8_000_000)
    t_b2 = parse_rundler_startup_log(flip_ef, 8_000_000)
    case_b_ok = (
        t_b1["unsafeFalseVerified"] is False
        and t_b1["unsafeFlagAbsent"] is False
        and t_b2["unsafeFalseVerified"] is False
        and t_b2["unsafeFlagAbsent"] is False
    )
    # (c) Dump removed / missing either field / duplicate field -> FAIL
    t_c_empty = parse_rundler_startup_log("Mounted locked EntryPoint v0.7\n", 8_000_000)
    t_c_missing_ef = parse_rundler_startup_log("        unsafe_mode: false,\n", 8_000_000)
    t_c_missing_um = parse_rundler_startup_log("        enable_unsafe_fallback: false,\n", 8_000_000)
    t_c_dup = parse_rundler_startup_log(excerpt_97_108 + "\n        unsafe_mode: false,\n", 8_000_000)
    case_c_ok = (
        t_c_empty["unsafeFalseVerified"] is False
        and t_c_missing_ef["unsafeFalseVerified"] is False
        and t_c_missing_um["unsafeFalseVerified"] is False
        and t_c_dup["unsafeFalseVerified"] is False
    )
    # (d) --unsafe in the text -> FAIL
    t_d = parse_rundler_startup_log(excerpt_97_108 + "\nrundler node --unsafe\n", 8_000_000)
    case_d_ok = (t_d["unsafeFalseVerified"] is False and t_d["unsafeFlagAbsent"] is False)

    # N4 structured ChainSpec negative & positive check
    t_n4_neg = parse_rundler_startup_log("random line 31337 60000000 16777216 eip7623 5000000\n", 5_000_000)
    n4_neg_ok = not any([
        t_n4_neg["chainId31337Seen"],
        t_n4_neg["blockGasLimit60MSeen"],
        t_n4_neg["txGasLimit16777216Seen"],
        t_n4_neg["maxVerificationGasSeen"],
        t_n4_neg["eip7623Seen"],
    ])
    t_n4_pos = parse_rundler_startup_log(
        "    id: 31337,\n    block_gas_limit: 60000000,\n    transaction_gas_limit: 16777216,\n"
        "    eip7623_enabled: true,\n        max_verification_gas: 5000000,\n",
        5_000_000,
    )
    n4_pos_ok = all([
        t_n4_pos["chainId31337Seen"],
        t_n4_pos["blockGasLimit60MSeen"],
        t_n4_pos["txGasLimit16777216Seen"],
        t_n4_pos["maxVerificationGasSeen"],
        t_n4_pos["eip7623Seen"],
    ])

    all_profiles_log_ok = True
    profiles_checked = 0
    if fixture_full_text is not None:
        marker_re = re.compile(r"^===== PROFILE: ([^\s]+) =====\n", re.MULTILINE)
        sec_matches = list(marker_re.finditer(fixture_full_text))
        for idx_s, sm in enumerate(sec_matches):
            pname = sm.group(1)
            if pname not in PROFILES:
                continue
            s_start = sm.end()
            s_end = sec_matches[idx_s + 1].start() if idx_s + 1 < len(sec_matches) else len(fixture_full_text)
            sec_res = parse_rundler_startup_log(fixture_full_text[s_start:s_end], PROFILES[pname])
            profiles_checked += 1
            if not (
                sec_res["unsafeFalseVerified"]
                and sec_res["unsafeFlagAbsent"]
                and sec_res["chainId31337Seen"]
                and sec_res["blockGasLimit60MSeen"]
                and sec_res["txGasLimit16777216Seen"]
                and sec_res["maxVerificationGasSeen"]
                and sec_res["eip7623Seen"]
            ):
                all_profiles_log_ok = False

    m2_ok = case_a_ok and case_b_ok and case_c_ok and case_d_ok and n4_neg_ok and n4_pos_ok and all_profiles_log_ok
    logger.record(
        "m2_n4_startup_log_parser_regression",
        "PASS" if m2_ok else "FAIL",
        f"source={excerpt_source} caseA_realPass={case_a_ok} caseB_trueFail={case_b_ok} "
        f"caseC_missingFail={case_c_ok} caseD_cliFlagFail={case_d_ok} "
        f"n4Structured={n4_pos_ok and n4_neg_ok} fixtureProfilesVerified={profiles_checked}",
    )

    # 5a1. N-G WSL-side resolved RUNDLER_BIN path + SHA-256 startup log verification
    ng_good_log = (
        "Mounted locked EntryPoint v0.7 at 0x0000000071727De22E5E9d8BAf0edAc6f37da032 and funded the local signer\n"
        f"Resolved RUNDLER_BIN: {WSL_RUNDLER_BIN}\n"
        f"Resolved RUNDLER_BIN_SHA256: {EXPECTED_RUNDLER_BIN_SHA256}\n"
    )
    ng_wrong_sha_log = (
        f"Resolved RUNDLER_BIN: {WSL_RUNDLER_BIN}\n"
        f"Resolved RUNDLER_BIN_SHA256: {'0' * 64}\n"
    )
    ng_wrong_path_log = (
        "Resolved RUNDLER_BIN: /tmp/override-rundler\n"
        f"Resolved RUNDLER_BIN_SHA256: {EXPECTED_RUNDLER_BIN_SHA256}\n"
    )
    ng_missing_both = "Mounted locked EntryPoint v0.7\n"
    ng_missing_sha = f"Resolved RUNDLER_BIN: {WSL_RUNDLER_BIN}\n"
    ng_missing_path = f"Resolved RUNDLER_BIN_SHA256: {EXPECTED_RUNDLER_BIN_SHA256}\n"
    ng_dup_log = ng_good_log + f"Resolved RUNDLER_BIN: {WSL_RUNDLER_BIN}\n"
    r_ng_good = parse_resolved_rundler_binary_log(ng_good_log)
    r_ng_wrong_sha = parse_resolved_rundler_binary_log(ng_wrong_sha_log)
    r_ng_wrong_path = parse_resolved_rundler_binary_log(ng_wrong_path_log)
    r_ng_missing = parse_resolved_rundler_binary_log(ng_missing_both)
    r_ng_missing_sha = parse_resolved_rundler_binary_log(ng_missing_sha)
    r_ng_missing_path = parse_resolved_rundler_binary_log(ng_missing_path)
    r_ng_dup = parse_resolved_rundler_binary_log(ng_dup_log)
    start_local_sha_helper_ok = (
        start_local_mod is not None
        and hasattr(start_local_mod, "file_sha256")
        and start_local_mod.file_sha256(start_local_path)
        == hashlib.sha256(start_local_path.read_bytes()).hexdigest()
    )
    ng_ok = (
        r_ng_good["resolvedBinaryVerified"] is True
        and r_ng_wrong_sha["resolvedBinaryVerified"] is False
        and r_ng_wrong_sha["resolvedSha256Verified"] is False
        and r_ng_wrong_path["resolvedBinaryVerified"] is False
        and r_ng_wrong_path["resolvedPathVerified"] is False
        and r_ng_missing["resolvedBinaryVerified"] is False
        and r_ng_missing_sha["resolvedBinaryVerified"] is False
        and r_ng_missing_path["resolvedBinaryVerified"] is False
        and r_ng_dup["resolvedBinaryVerified"] is False
        and start_local_sha_helper_ok
    )
    logger.record(
        "n_g_wsl_resolved_binary_log_check",
        "PASS" if ng_ok else "FAIL",
        f"goodPass={r_ng_good['resolvedBinaryVerified']} wrongShaFail={not r_ng_wrong_sha['resolvedBinaryVerified']} "
        f"wrongPathFail={not r_ng_wrong_path['resolvedBinaryVerified']} missingFail={not r_ng_missing['resolvedBinaryVerified']} "
        f"dupFail={not r_ng_dup['resolvedBinaryVerified']} startLocalFileSha256={start_local_sha_helper_ok}",
    )

    # 5a2. M1 + N-E bundle proposal gas exact op-hash pairing & fail-closed unit test
    syn_hash_1 = "0x" + "11" * 32
    syn_hash_2 = "0x" + "22" * 32
    syn_hash_extra = "0x" + "ee" * 32
    syn_sender_lc = syn_sender.lower()
    syn_log_2ops = (
        f"  \x1b[2m2026-12-07T05:26:46.458504Z\x1b[0m \x1b[34mDEBUG\x1b[0m rundler_builder::bundle_proposer: "
        f"Bundle proposal after gas limit had 1 ops and 790370 gas limit\n"
        f"  \x1b[2m2026-12-07T05:26:46.762951Z\x1b[0m \x1b[32mINFO\x1b[0m rundler_builder::bundle_sender: "
        f"Selected bundle for {ENTRY_POINT_V07.lower()}: nonce: 0. Ops: [({syn_sender_lc}, {syn_hash_1})]. Num rejected: 0.\n"
        f"  \x1b[2m2026-12-07T05:27:15.844029Z\x1b[0m \x1b[34mDEBUG\x1b[0m rundler_builder::bundle_proposer: "
        f"Bundle proposal after gas limit had 1 ops and 8209027 gas limit\n"
        f"  \x1b[2m2026-12-07T05:27:16.100000Z\x1b[0m \x1b[32mINFO\x1b[0m rundler_builder::bundle_sender: "
        f"Selected bundle for {ENTRY_POINT_V07.lower()}: nonce: 1. Ops: [({syn_sender_lc}, {syn_hash_2})]. Num rejected: 0.\n"
    )
    syn_op_1: dict[str, Any] = {
        "userOpHash": syn_hash_1,
        "submitStartedAtUtc": "2026-12-07T05:26:45.000000+00:00",
        "receiptObservedAtUtc": "2026-12-07T05:26:48.000000+00:00",
        "outerTxGasLimit": 851_938,
    }
    syn_op_2: dict[str, Any] = {
        "userOpHash": syn_hash_2,
        "submitStartedAtUtc": "2026-12-07T05:27:10.000000+00:00",
        "receiptObservedAtUtc": "2026-12-07T05:27:18.000000+00:00",
        "outerTxGasLimit": 8_641_528,
    }
    syn_parsed_ok = parse_bundle_proposal_gas(syn_log_2ops)
    syn_sum_ok = match_proposal_gas_to_ops(
        [("ModeA.legacyExecute", syn_op_1), ("ModeA.hybridMLDSARotate", syn_op_2)],
        syn_parsed_ok,
    )
    syn_match_pass = (
        len(syn_parsed_ok["proposals"]) == 2
        and syn_op_1["proposalMatched"] is True
        and syn_op_1["rundlerProposalGasLimit"] == 790_370
        and syn_op_1["withinDefault05BuilderTarget"] is True
        and syn_op_2["proposalMatched"] is True
        and syn_op_2["rundlerProposalGasLimit"] == 8_209_027
        and syn_op_2["outerTxGasLimit"] == 8_641_528
        and syn_op_2["withinDefault05BuilderTarget"] is True
        and syn_sum_ok["allMatched"] is True
        and syn_sum_ok["pairingMethod"] == "exact_op_hash_via_selected_bundle"
    )

    # Shuffled proposal log (op2 block before op1 block) -> FAIL
    syn_log_shuffled = (
        f"  2026-12-07T05:27:15.844029Z DEBUG rundler_builder::bundle_proposer: "
        f"Bundle proposal after gas limit had 1 ops and 8209027 gas limit\n"
        f"  2026-12-07T05:27:16.100000Z INFO rundler_builder::bundle_sender: "
        f"Selected bundle for {ENTRY_POINT_V07.lower()}: nonce: 1. Ops: [({syn_sender_lc}, {syn_hash_2})].\n"
        f"  2026-12-07T05:26:46.458504Z DEBUG rundler_builder::bundle_proposer: "
        f"Bundle proposal after gas limit had 1 ops and 790370 gas limit\n"
        f"  2026-12-07T05:26:46.762951Z INFO rundler_builder::bundle_sender: "
        f"Selected bundle for {ENTRY_POINT_V07.lower()}: nonce: 0. Ops: [({syn_sender_lc}, {syn_hash_1})].\n"
    )
    shuf_op1, shuf_op2 = dict(syn_op_1), dict(syn_op_2)
    syn_sum_shuf = match_proposal_gas_to_ops(
        [("ModeA.op1", shuf_op1), ("ModeA.op2", shuf_op2)],
        parse_bundle_proposal_gas(syn_log_shuffled),
    )
    syn_shuf_fail = (
        syn_sum_shuf["allMatched"] is False
        and shuf_op1["proposalMatched"] is False
        and shuf_op1["rundlerProposalGasLimit"] is None
        and shuf_op2["proposalMatched"] is False
        and shuf_op2["rundlerProposalGasLimit"] is None
    )

    # Missing proposal line (2 ops, only op1 in log) -> FAIL
    syn_log_missing = "\n".join(syn_log_2ops.splitlines()[:2]) + "\n"
    miss_op1, miss_op2 = dict(syn_op_1), dict(syn_op_2)
    syn_sum_miss = match_proposal_gas_to_ops(
        [("ModeA.op1", miss_op1), ("ModeA.op2", miss_op2)],
        parse_bundle_proposal_gas(syn_log_missing),
    )
    syn_miss_fail = (
        syn_sum_miss["allMatched"] is False
        and miss_op2["proposalMatched"] is False
        and miss_op2["rundlerProposalGasLimit"] is None
        and miss_op2["withinDefault05BuilderTarget"] is False
    )

    # Duplicated proposal line (same op hash appears twice) -> FAIL
    syn_log_dup = syn_log_2ops + (
        f"  2026-12-07T05:27:16.500000Z DEBUG rundler_builder::bundle_proposer: "
        f"Bundle proposal after gas limit had 1 ops and 8209027 gas limit\n"
        f"  2026-12-07T05:27:16.600000Z INFO rundler_builder::bundle_sender: "
        f"Selected bundle for {ENTRY_POINT_V07.lower()}: nonce: 1. Ops: [({syn_sender_lc}, {syn_hash_2})].\n"
    )
    dup_op1, dup_op2 = dict(syn_op_1), dict(syn_op_2)
    syn_sum_dup = match_proposal_gas_to_ops(
        [("ModeA.op1", dup_op1), ("ModeA.op2", dup_op2)],
        parse_bundle_proposal_gas(syn_log_dup),
    )
    syn_dup_fail = (
        syn_sum_dup["allMatched"] is False
        and dup_op2["proposalMatched"] is False
        and dup_op2["rundlerProposalGasLimit"] is None
    )

    # Extra proposal line (extra unknown hash) + hash mismatch -> FAIL
    syn_log_extra = syn_log_2ops + (
        f"  2026-12-07T05:27:20.000000Z DEBUG rundler_builder::bundle_proposer: "
        f"Bundle proposal after gas limit had 1 ops and 123456 gas limit\n"
        f"  2026-12-07T05:27:20.100000Z INFO rundler_builder::bundle_sender: "
        f"Selected bundle for {ENTRY_POINT_V07.lower()}: nonce: 2. Ops: [({syn_sender_lc}, {syn_hash_extra})].\n"
    )
    ext_op1, ext_op2 = dict(syn_op_1), dict(syn_op_2)
    syn_sum_extra = match_proposal_gas_to_ops(
        [("ModeA.op1", ext_op1), ("ModeA.op2", ext_op2)],
        parse_bundle_proposal_gas(syn_log_extra),
    )
    mm_op = {**syn_op_1, "userOpHash": "0x" + "ff" * 32}
    syn_sum_mm = match_proposal_gas_to_ops([("ModeA.wrongHash", mm_op)], parse_bundle_proposal_gas(syn_log_missing))
    syn_extra_and_mm_fail = (
        syn_sum_extra["allMatched"] is False
        and syn_sum_extra["exactCountMatch"] is False
        and syn_sum_mm["allMatched"] is False
        and mm_op["proposalMatched"] is False
        and mm_op["rundlerProposalGasLimit"] is None
    )

    fixture_prop_detail = "fixture=absent"
    fixture_prop_ok = True
    if fixture_full_text is not None:
        all_parsed = parse_bundle_proposal_gas(fixture_full_text)
        all_props = all_parsed["proposals"]
        prop_gases = [int(p["proposalGasLimit"]) for p in all_props]
        all_sel_matched = all(p["selectedBundleMatched"] and len(p["opHashes"]) == 1 for p in all_props)
        max_g = max(prop_gases) if prop_gases else -1
        g_07 = sum(1 for g in prop_gases if g < 1_000_000)
        g_38 = sum(1 for g in prop_gases if 3_000_000 <= g < 4_500_000)
        g_51 = sum(1 for g in prop_gases if 4_500_000 <= g < 6_000_000)
        g_82 = sum(1 for g in prop_gases if g >= 8_000_000)

        # If matching trace JSON fixture is present (e.g. Run 6), run full per-profile exact op-hash matching 69/69
        trace_fixture_path = _locate_trace_json_fixture_for_check(repo, log_fixture_path)
        trace_pair_matched = 0
        trace_pair_expected = 0
        trace_pair_ok = True
        if trace_fixture_path is not None:
            trace_fixture = json.loads(trace_fixture_path.read_text(encoding="utf-8"))
            marker_re_ne = re.compile(r"^===== PROFILE: ([^\s]+) =====\n", re.MULTILINE)
            sec_matches_ne = list(marker_re_ne.finditer(fixture_full_text))
            for idx_s, sm in enumerate(sec_matches_ne):
                pname = sm.group(1)
                if pname not in PROFILES:
                    continue
                prof_data = (trace_fixture.get("profiles") or {}).get(pname)
                if not isinstance(prof_data, dict):
                    continue
                s_start = sm.end()
                s_end = sec_matches_ne[idx_s + 1].start() if idx_s + 1 < len(sec_matches_ne) else len(fixture_full_text)
                sec_parsed = parse_bundle_proposal_gas(fixture_full_text[s_start:s_end])
                sec_ops: list[tuple[str, dict[str, Any]]] = []
                if pname == "env.canonical-500k.example":
                    leg_d = (prof_data.get("canonical500kControl") or {}).get("legacyExecute")
                    if isinstance(leg_d, dict):
                        sec_ops.append(("canonical500k.legacyExecute", dict(leg_d)))
                else:
                    for mk, ml in (("modeA", "ModeA"), ("modeB", "ModeB")):
                        for st in (prof_data.get(mk) or {}).get("steps") or []:
                            if isinstance(st, dict) and st.get("admitted", True):
                                sec_ops.append((f"{ml}.{st.get('caseName', 'unknown')}", dict(st)))
                sec_sum = match_proposal_gas_to_ops(sec_ops, sec_parsed)
                trace_pair_matched += sec_sum["matchedOpCount"]
                trace_pair_expected += sec_sum["expectedIncludedOpCount"]
                if not sec_sum["allMatched"]:
                    trace_pair_ok = False

        is_known_69_fixture = (
            rundler_log_fixture is not None
            or log_fixture_path.name in ("n2-rundler-logs-t2-run6.txt.gz", "n2-rundler-logs-t2.txt.gz")
        )
        if is_known_69_fixture:
            fixture_prop_ok = (
                len(all_props) == 69
                and all_sel_matched
                and len(all_parsed["orphanSelectedBundles"]) == 0
                and max_g == 8_209_027
                and all(g <= SELECTION_TARGET_GAS for g in prop_gases)
                and (g_07, g_38, g_51, g_82) == (9, 28, 8, 24)
                and trace_pair_ok
                and (trace_fixture_path is None or (trace_pair_matched == 69 and trace_pair_expected == 69))
            )
        else:
            fixture_prop_ok = (
                len(all_props) >= 1
                and all_sel_matched
                and len(all_parsed["orphanSelectedBundles"]) == 0
                and all(g <= SELECTION_TARGET_GAS for g in prop_gases)
                and trace_pair_ok
            )
        fixture_prop_detail = (
            f"fixture={log_fixture_path.name} count={len(all_props)} selectedPaired={all_sel_matched} "
            f"traceHashMatched={trace_pair_matched}/{trace_pair_expected} maxGas={max_g} "
            f"target={SELECTION_TARGET_GAS} groups=(~0.7M:{g_07},~3.8M:{g_38},~5.1M:{g_51},~8.2M:{g_82})"
        )
    ne_m1_ok = (
        syn_match_pass
        and syn_shuf_fail
        and syn_miss_fail
        and syn_dup_fail
        and syn_extra_and_mm_fail
        and fixture_prop_ok
    )
    logger.record(
        "m1_n_e_bundle_proposal_gas_hash_pairing_unit_test",
        "PASS" if ne_m1_ok else "FAIL",
        f"synMatched={syn_match_pass} synShuffledFail={syn_shuf_fail} synMissingFail={syn_miss_fail} "
        f"synDupFail={syn_dup_fail} synExtraAndMismatchFail={syn_extra_and_mm_fail} {fixture_prop_detail}",
    )

    # 5b. ABI uint-branch guard regression test (always runs, no artifact needed)
    syn_kf = _compute_create_address(ANVIL_DEFAULT_DEPLOYER, 0)
    syn_val_create = _compute_create_address(ANVIL_DEFAULT_DEPLOYER, 1)
    syn_af_a = _compute_create_address(ANVIL_DEFAULT_DEPLOYER, 2)
    syn_af_b = _compute_create_address(ANVIL_DEFAULT_DEPLOYER, 3)

    addr_in_uint_caught = False
    addr_in_uint_msg = ""
    try:
        abi_encode_tuple(["address", "uint8", "address"], [ENTRY_POINT_V07, syn_val_create, syn_val_create])
    except ValueError as err:
        addr_in_uint_msg = str(err)
        addr_in_uint_caught = ("uint8" in addr_in_uint_msg) and (syn_val_create in addr_in_uint_msg)

    bool_in_uint_caught = False
    try:
        abi_encode_tuple(["uint8"], [True])
    except ValueError as err:
        bool_in_uint_caught = "uint8" in str(err)

    overflow_uint8_caught = False
    try:
        abi_encode_tuple(["uint8"], [256])
    except ValueError as err:
        overflow_uint8_caught = "uint8" in str(err)

    uint_guard_ok = addr_in_uint_caught and bool_in_uint_caught and overflow_uint8_caught
    logger.record(
        "abi_encode_tuple_uint_guard_regression",
        "PASS" if uint_guard_ok else "FAIL",
        f"addrAsUint8Raised={addr_in_uint_caught} boolAsUint8Raised={bool_in_uint_caught} "
        f"overflowUint8Raised={overflow_uint8_caught} sampleMsg={addr_in_uint_msg!r}",
    )

    # 5c. AccountFactory two-factory constructor + ABI regression test against real Foundry artifacts
    af_art_path = _locate_account_factory_artifact_for_check(repo, contracts_out)
    if af_art_path is None:
        logger.record(
            "account_factory_abi_ctor_regression",
            "NOT-RUN",
            "AccountFactory.json artifact not found under --contracts-out, --repo, or sibling contracts/out; "
            "pass --contracts-out or --repo to run ABI constructor regression check.",
        )
    else:
        af_art = json.loads(af_art_path.read_text(encoding="utf-8"))
        af_abi = af_art["abi"]
        enc_a = encode_account_factory_ctor_args(af_abi, ENTRY_POINT_V07, STORAGE_MODE_A, syn_val_create)
        enc_b = encode_account_factory_ctor_args(af_abi, ENTRY_POINT_V07, STORAGE_MODE_B, syn_val_create)

        ep_word = b"\x00" * 12 + bytes.fromhex(ENTRY_POINT_V07.removeprefix("0x"))
        val_word = b"\x00" * 12 + bytes.fromhex(syn_val_create.removeprefix("0x"))
        exp_a = ep_word + (0).to_bytes(32, "big") + val_word + _u256(48 * 3600)
        exp_b = ep_word + (1).to_bytes(32, "big") + val_word + _u256(48 * 3600)
        ctor_a_ok = (len(enc_a) == 128 and enc_a == exp_a)
        ctor_b_ok = (len(enc_b) == 128 and enc_b == exp_b)

        fn_create_chk = find_abi_function(af_abi, ["createAccount"])
        fn_get_chk = find_abi_function(af_abi, ["getAddress"])
        sample_owner = ANVIL_DEFAULT_DEPLOYER
        sample_salt = "0x" + "ab" * 32
        create_ok = (
            fn_create_chk is not None
            and encode_account_factory_call(fn_create_chk, sample_owner, sample_salt)
            == "0x" + (keccak256(b"createAccount(address,bytes32)")[:4] + _addr32(sample_owner) + _b32(sample_salt)).hex()
        )
        get_addr_ok = (
            fn_get_chk is not None
            and encode_account_factory_call(fn_get_chk, sample_owner, sample_salt)
            == "0x" + (keccak256(b"getAddress(address,bytes32)")[:4] + _addr32(sample_owner) + _b32(sample_salt)).hex()
        )

        # Also check sibling MLDSAValidator, MLDSAKeyFactory, and CREATE2 fixture reproduction if present.
        out_root = af_art_path.parent.parent
        sibling_checks: list[str] = []
        extra_ok = True

        val_art_path = out_root / "MLDSAValidator.sol" / "MLDSAValidator.json"
        if val_art_path.exists():
            val_art = json.loads(val_art_path.read_text(encoding="utf-8"))
            val_enc = encode_mldsa_validator_ctor_args(val_art["abi"], syn_kf)
            val_ok = val_enc == (b"\x00" * 12 + bytes.fromhex(syn_kf.removeprefix("0x")))
            extra_ok = extra_ok and val_ok
            sibling_checks.append(f"MLDSAValidatorCtor={val_ok}")

        kf_art_path = out_root / "MLDSAKeyFactory.sol" / "MLDSAKeyFactory.json"
        if kf_art_path.exists():
            kf_art = json.loads(kf_art_path.read_text(encoding="utf-8"))
            fn_ra = find_abi_function(kf_art["abi"], ["registerA"])
            fn_rt = find_abi_function(kf_art["abi"], ["registerT"])
            sample_pk = b"\x55" * 1312
            exp_tail = _u256(ML_DSA_44_PARAM_SET) + _u256(64) + _u256(len(sample_pk)) + _pad32_right(sample_pk)
            ra_ok = fn_ra is not None and encode_mldsa_register_call(fn_ra, sample_pk) == "0x" + (keccak256(b"registerA(uint8,bytes)")[:4] + exp_tail).hex()
            rt_ok = fn_rt is not None and encode_mldsa_register_call(fn_rt, sample_pk) == "0x" + (keccak256(b"registerT(uint8,bytes)")[:4] + exp_tail).hex()
            extra_ok = extra_ok and ra_ok and rt_ok
            sibling_checks.append(f"registerA={ra_ok},registerT={rt_ok}")

        qsa_art_path = out_root / "QuantumSafeAccount.sol" / "QuantumSafeAccount.json"
        if qsa_art_path.exists() and fixture is not None:
            qsa_art = json.loads(qsa_art_path.read_text(encoding="utf-8"))
            qsa_bc = bytes.fromhex(qsa_art["bytecode"]["object"].removeprefix("0x"))
            owner1 = to_checksum_address(fixture["keys"]["owner1"]["material"])
            create2_matches: list[bool] = []
            for lbl, sm, fac in (("A", STORAGE_MODE_A, syn_af_a), ("B", STORAGE_MODE_B, syn_af_b)):
                salt_hex = fixture["accounts"][lbl]["salt"]
                qsa_ctor = abi_encode_tuple(
                    ["address", "address", "uint8", "bytes32", "address", "uint48"],
                    [owner1, ENTRY_POINT_V07, sm, salt_hex, syn_val_create, 48 * 3600],
                )
                pred = _compute_create2_address(fac, salt_hex, qsa_bc + qsa_ctor)
                create2_matches.append(pred.lower() == fixture["accounts"][lbl]["address"].lower())
            c2_ok = all(create2_matches)
            extra_ok = extra_ok and c2_ok
            sibling_checks.append(f"CREATE2_A_B_fixtureMatch={c2_ok}")

        af_reg_ok = ctor_a_ok and ctor_b_ok and create_ok and get_addr_ok and extra_ok
        logger.record(
            "account_factory_abi_ctor_regression",
            "PASS" if af_reg_ok else "FAIL",
            f"artifact={af_art_path.name} ctorA(mode=0)={ctor_a_ok} ctorB(mode=1)={ctor_b_ok} "
            f"createAccount2Args={create_ok} getAddress2Args={get_addr_ok} "
            f"siblingChecks=[{', '.join(sibling_checks)}]",
        )

    # 6. Live host prerequisites (PC/WSL vs VM)
    if is_windows_host() or Path(WSL_RUNDLER_BIN).exists():
        try:
            _, sha_js, sz_js = load_verified_tracer_js(wsl_tracer_path, distro, user)
            logger.record("host_compiled_tracer_js", "PASS", f"path={wsl_tracer_path} bytes={sz_js} sha256={sha_js}")
        except Exception as err:  # noqa: BLE001
            logger.record("host_compiled_tracer_js", "FAIL", str(err))
        try:
            out = run_wsl_bytes(["sha256sum", WSL_RUNDLER_BIN], distro, user).decode("utf-8").strip()
            r_sha = out.split()[0]
            ok_r = r_sha == EXPECTED_RUNDLER_BIN_SHA256
            logger.record("host_rundler_binary_sha", "PASS" if ok_r else "FAIL", f"sha256={r_sha}")
        except Exception as err:  # noqa: BLE001
            logger.record("host_rundler_binary_sha", "FAIL", str(err))
    else:
        logger.record(
            "host_live_stack_checks",
            "NOT-RUN-ON-VM",
            "No WSL / Anvil / locked Rundler binary on this VM; live checks run on PC coordinator host.",
        )

    return 0 if logger.failures == 0 else 1


# ---------------------------------------------------------------------------
# Main live execution orchestrator
# ---------------------------------------------------------------------------
class ProfileRunError(RuntimeError):
    """Carries partial profile_result and redacted raw Rundler log on failure."""

    def __init__(
        self,
        message: str,
        partial_result: dict[str, Any],
        raw_log: str,
        original: BaseException,
    ) -> None:
        super().__init__(message)
        self.partial_result = partial_result
        self.raw_log = raw_log
        self.original = original


def run_live_profile(
    repo: Path,
    scratch_dir: Path,
    profile: str,
    tracer_js: str,
    tracer_js_sha: str,
    tracer_js_path: str,
    ep_sim_bytecode: str | None,
    ep_sim_path: str | None,
    distro: str,
    user: str,
    logger: CheckLogger,
) -> tuple[dict[str, Any], str]:
    """Execute one profile end-to-end against live Anvil + locked Rundler."""
    fixture_path = repo / "contracts" / "test" / "fixtures" / "phase6-migration.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))

    # Verify ports are clean before starting (fail closed if a stale server is running).
    for port in (ANVIL_PORT, RUNDLER_PORT, METRICS_PORT):
        if _is_port_open(port):
            raise RuntimeError(f"Port {HOST}:{port} is already listening before starting {profile}; stop stale server first.")

    # Fail closed if scratch_dir is inside repo (OP-041 probe must never enter repo/contracts/src)
    try:
        scratch_dir.resolve().relative_to(repo.resolve())
        raise RuntimeError(f"--scratch-dir ({scratch_dir}) must be OUTSIDE --repo ({repo})")
    except ValueError:
        pass

    profile_tracer_timeout = load_profile_tracer_timeout(repo, profile)
    profile_receipt_wait_seconds = derive_userop_receipt_wait_seconds(profile_tracer_timeout)
    profile_result: dict[str, Any] = {
        "profile": profile,
        "status": "running",
        "maxVerificationGas": PROFILES[profile],
        "tracerTimeout": profile_tracer_timeout,
        "waitUseropReceiptTimeoutSeconds": profile_receipt_wait_seconds,
        "httpTimeoutSeconds": HTTP_TIMEOUT_SECONDS,
        "targetBuilderRatio": DEFAULT_BUILDER_RATIO,
        "selectionTargetGas": SELECTION_TARGET_GAS,
        "tracerJs": {
            "wslPath": tracer_js_path,
            "sha256": tracer_js_sha,
            "entryPointSimulationsArtifact": ep_sim_path,
            "harnessReplayNote": HARNESS_TRACER_REPLAY_SOURCE,
        },
    }

    stack = LocalStackRunner(repo, profile, distro, user)
    try:
        with ExitStack() as cleanup:
            cleanup.callback(stack.stop)
            stack.start()
            hc_out = stack.run_health_check_script()
            logger.record(f"health_check_{profile}", "PASS", hc_out.replace("\n", " | "))
            profile_result["healthCheckOutput"] = hc_out

            deployment = deploy_locked_contracts(repo, fixture, logger)
            profile_result["contracts"] = {
                "entryPoint": ENTRY_POINT_V07,
                "mldsaKeyFactory": deployment["mldsaKeyFactory"],
                "mldsaValidator": deployment["mldsaValidator"],
                "accountFactoryA": deployment["accountFactoryA"],
                "accountFactoryB": deployment["accountFactoryB"],
                "accountA": deployment["accounts"]["A"],
                "accountB": deployment["accounts"]["B"],
            }

            if profile == "env.canonical-500k.example":
                profile_result["canonical500kControl"] = run_canonical_500k_control(
                    fixture,
                    deployment,
                    tracer_js,
                    ep_sim_bytecode,
                    stack.signer_address,
                    stack,
                    logger,
                    tracer_timeout=profile_tracer_timeout,
                )
            else:
                mode_a_out: dict[str, Any] = {}
                profile_result["modeA"] = mode_a_out
                run_positive_journey(
                    "A",
                    fixture,
                    deployment,
                    tracer_js,
                    ep_sim_bytecode,
                    stack.signer_address,
                    logger,
                    out=mode_a_out,
                    tracer_timeout=profile_tracer_timeout,
                )
                mode_b_out: dict[str, Any] = {}
                profile_result["modeB"] = mode_b_out
                run_positive_journey(
                    "B",
                    fixture,
                    deployment,
                    tracer_js,
                    ep_sim_bytecode,
                    stack.signer_address,
                    logger,
                    out=mode_b_out,
                    tracer_timeout=profile_tracer_timeout,
                )
                if profile == "env.default.example":
                    profile_result["op041Controls"] = run_op041_controls(
                        deployment,
                        scratch_dir,
                        tracer_js,
                        ep_sim_bytecode,
                        stack.signer_address,
                        distro,
                        user,
                        stack,
                        logger,
                        tracer_timeout=profile_tracer_timeout,
                    )
                    profile_result["securityNegatives"] = run_security_negatives(deployment, stack, logger)
    except Exception as exc:  # noqa: BLE001
        raw_log_text = "".join(stack.get_redacted_logs())
        stack.assert_no_secrets_in_text(raw_log_text, f"rundler_logs[{profile}]")
        profile_result["status"] = "failed"
        profile_result["error"] = f"{type(exc).__name__}: {exc}"
        profile_result["failedAtUtc"] = datetime.now(timezone.utc).isoformat()
        profile_result["rundlerStartupLogSummary"] = parse_rundler_startup_log(raw_log_text, PROFILES[profile])
        stack.assert_no_secrets_in_text(json.dumps(profile_result), f"profile_result[{profile}]")
        raise ProfileRunError(str(exc), profile_result, raw_log_text, exc) from exc

    # Stack is now cleanly stopped; verify no ports remain open.
    time.sleep(0.3)
    leftover = [p for p in (ANVIL_PORT, RUNDLER_PORT, METRICS_PORT) if _is_port_open(p)]
    logger.record(
        f"shutdown_clean_{profile}",
        "PASS" if not leftover else "FAIL",
        f"leftoverListeningPorts={leftover}",
    )

    raw_log_text = "".join(stack.get_redacted_logs())
    stack.assert_no_secrets_in_text(raw_log_text, f"rundler_logs[{profile}]")
    profile_result["status"] = "completed"
    startup_audit = parse_rundler_startup_log(raw_log_text, PROFILES[profile])
    logger.record(
        f"rundler_startup_log_unsafe_false_{profile}",
        "PASS" if startup_audit["unsafeFalseVerified"] else "FAIL",
        f"logBytes={startup_audit['logByteLength']} unsafeFalse={startup_audit['unsafeFalseVerified']} "
        f"unsafeModeMatches={startup_audit['unsafeModeMatches']} "
        f"enableUnsafeFallbackMatches={startup_audit['enableUnsafeFallbackMatches']} "
        f"unsafeCliFlag={startup_audit['unsafeCliFlagPresent']}",
    )
    chain_spec_log_ok = (
        startup_audit["chainId31337Seen"]
        and startup_audit["blockGasLimit60MSeen"]
        and startup_audit["txGasLimit16777216Seen"]
        and startup_audit["maxVerificationGasSeen"]
        and startup_audit["eip7623Seen"]
    )
    logger.record(
        f"rundler_startup_log_chain_spec_{profile}",
        "PASS" if chain_spec_log_ok else "FAIL",
        f"id31337={startup_audit['chainId31337Seen']} blockGas60M={startup_audit['blockGasLimit60MSeen']} "
        f"txGas16777216={startup_audit['txGasLimit16777216Seen']} "
        f"maxVerifGas({PROFILES[profile]})={startup_audit['maxVerificationGasSeen']} "
        f"eip7623={startup_audit['eip7623Seen']}",
    )
    resolved_bin = startup_audit["resolvedRundlerBinary"]
    logger.record(
        f"rundler_startup_log_resolved_binary_{profile}",
        "PASS" if resolved_bin["resolvedBinaryVerified"] else "FAIL",
        f"pathMatches={resolved_bin['resolvedPathMatches']} (expected {WSL_RUNDLER_BIN}) "
        f"sha256Matches={resolved_bin['resolvedSha256Matches']} (expected {EXPECTED_RUNDLER_BIN_SHA256})",
    )
    profile_result["rundlerStartupLogSummary"] = startup_audit
    profile_result["bundleProposalGasSummary"] = reconcile_profile_proposal_gas(
        profile, profile_result, raw_log_text, logger
    )
    stack.assert_no_secrets_in_text(json.dumps(profile_result), f"profile_result[{profile}]")
    return profile_result, raw_log_text


def main() -> int:
    parser = argparse.ArgumentParser(
        description="QuantumSafe Phase 7 T2 — Real Bundler (Rundler) Runtime ERC-7562 Tracer Verification"
    )
    parser.add_argument("--repo", default=DEFAULT_REPO, help="Path to QuantumSafe repository root on PC")
    parser.add_argument(
        "--profile",
        choices=[*PROFILES.keys(), "all"],
        default="env.default.example",
        help="Rundler env profile to run (default: env.default.example; use 'all' for all three profiles)",
    )
    parser.add_argument("--scratch-dir", default=DEFAULT_SCRATCH_DIR, help="External scratch dir for OP-041 probe")
    parser.add_argument("--wsl-distro", default=DEFAULT_WSL_DISTRO, help="WSL distro name on Windows")
    parser.add_argument("--wsl-user", default=DEFAULT_WSL_USER, help="WSL user name on Windows")
    parser.add_argument("--tracer-js-wsl-path", default=WSL_TRACER_JS_PATH, help="Compiled validationTracerV0_7.js path in WSL")
    parser.add_argument("--refs-dir", default=None, help="Optional refs dir fallback for --check-only")
    parser.add_argument("--contracts-out", default=None, help="Optional Foundry contracts/out dir for --check-only ABI regression tests")
    parser.add_argument("--rundler-log-fixture", default=None, help="Optional gzipped Run-5 Rundler log fixture for --check-only parser tests")
    parser.add_argument("--check-only", action="store_true", help="Validate config, fixtures, crypto, and assertions without starting a live chain")
    parser.add_argument("--reset-archive", action="store_true", help="Overwrite existing n2-runtime-trace.json instead of merging profiles")
    args = parser.parse_args()

    logger = CheckLogger()
    repo = Path(args.repo)
    refs_dir = Path(args.refs_dir) if args.refs_dir else None
    contracts_out = Path(args.contracts_out) if args.contracts_out else None
    rundler_log_fixture = Path(args.rundler_log_fixture) if args.rundler_log_fixture else None

    if args.check_only:
        return run_check_only(
            repo,
            refs_dir,
            contracts_out,
            args.tracer_js_wsl_path,
            args.wsl_distro,
            args.wsl_user,
            logger,
            rundler_log_fixture=rundler_log_fixture,
        )

    # S3: refuse to run live harness if RUNDLER_BIN or ANVIL_BIN override is set, ensuring the
    # SHA-256-verified fixed WSL binary path is necessarily the binary that executes.
    assert_no_binary_overrides()

    # Live run prerequisites: verify compiled tracer JS SHA-256 and locked Rundler binary SHA-256 FIRST.
    tracer_js, tracer_js_sha, tracer_js_bytes = load_verified_tracer_js(
        args.tracer_js_wsl_path, args.wsl_distro, args.wsl_user
    )
    logger.record(
        "verify_compiled_tracer_js",
        "PASS",
        f"path={args.tracer_js_wsl_path} bytes={tracer_js_bytes} sha256={tracer_js_sha}",
    )

    rundler_sha_out = run_wsl_bytes(["sha256sum", WSL_RUNDLER_BIN], args.wsl_distro, args.wsl_user).decode("utf-8").strip()
    rundler_sha = rundler_sha_out.split()[0]
    if rundler_sha != EXPECTED_RUNDLER_BIN_SHA256:
        raise RuntimeError(f"Rundler binary SHA-256 mismatch: {rundler_sha} != {EXPECTED_RUNDLER_BIN_SHA256}")
    rundler_help = run_wsl_bytes([WSL_RUNDLER_BIN, "--help"], args.wsl_distro, args.wsl_user).decode("utf-8", errors="replace")
    rundler_help_head = "\n".join(rundler_help.splitlines()[:3])
    logger.record("verify_locked_rundler_binary", "PASS", f"sha256={rundler_sha}")

    ep_sim_bytecode, ep_sim_path = locate_entrypoint_simulations_bytecode(args.wsl_distro, args.wsl_user)
    logger.record(
        "locate_entrypoint_simulations",
        "PASS" if ep_sim_bytecode else "WARN",
        f"path={ep_sim_path or 'not-found (will use handleOps BeforeExecution cutoff)'}",
    )

    scratch_dir = Path(args.scratch_dir)
    scratch_dir.mkdir(parents=True, exist_ok=True)

    profiles_to_run = list(PROFILES.keys()) if args.profile == "all" else [args.profile]
    archive_json_path = repo / "docs" / "archive" / "phase7" / "n2-runtime-trace.json"
    archive_gz_path = repo / "docs" / "archive" / "phase7" / "n2-rundler-logs.txt.gz"

    if archive_json_path.exists() and not args.reset_archive:
        archive: dict[str, Any] = json.loads(archive_json_path.read_text(encoding="utf-8"))
    else:
        archive = {
            "schemaVersion": 1,
            "task": "phase7-t2-n2-runtime-tracer",
            "profiles": {},
        }

    archive["updatedAtUtc"] = datetime.now(timezone.utc).isoformat()
    archive["rundlerBinary"] = {
        "wslPath": WSL_RUNDLER_BIN,
        "sha256": rundler_sha,
        "helpHead": rundler_help_head,
    }
    archive["compiledTracerJs"] = {
        "wslPath": args.tracer_js_wsl_path,
        "sha256": tracer_js_sha,
        "sizeBytes": tracer_js_bytes,
        "trimmedSuffix": ";export{};",
        "harnessReplayNote": HARNESS_TRACER_REPLAY_SOURCE,
    }
    archive["altoCrosscheck"] = evaluate_alto_crosscheck_prereqs()

    new_logs: dict[str, str] = {}
    for prof in profiles_to_run:
        try:
            prof_res, raw_log = run_live_profile(
                repo=repo,
                scratch_dir=scratch_dir,
                profile=prof,
                tracer_js=tracer_js,
                tracer_js_sha=tracer_js_sha,
                tracer_js_path=args.tracer_js_wsl_path,
                ep_sim_bytecode=ep_sim_bytecode,
                ep_sim_path=ep_sim_path,
                distro=args.wsl_distro,
                user=args.wsl_user,
                logger=logger,
            )
            archive["profiles"][prof] = prof_res
            new_logs[prof] = raw_log
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, ProfileRunError):
                archive["profiles"][prof] = exc.partial_result
                new_logs[prof] = exc.raw_log
            else:
                archive["profiles"][prof] = {
                    "profile": prof,
                    "status": "failed",
                    "error": f"{type(exc).__name__}: {exc}",
                    "failedAtUtc": datetime.now(timezone.utc).isoformat(),
                }
                new_logs.setdefault(prof, f"[no Rundler log captured before exception: {type(exc).__name__}: {exc}]\n")
            archive["status"] = "failed"
            archive["failedProfile"] = prof
            archive["error"] = f"{type(exc).__name__}: {exc}"
            if new_logs:
                log_offsets = update_gzipped_rundler_logs(archive_gz_path, new_logs)
                archive["rundlerLogArchive"] = {
                    "path": "docs/archive/phase7/n2-rundler-logs.txt.gz",
                    "sha256": hashlib.sha256(archive_gz_path.read_bytes()).hexdigest(),
                    "profileOffsets": log_offsets,
                }
            archive["checkSummary"] = {
                "totalChecks": len(logger.records),
                "failures": logger.failures,
                "checks": logger.records,
            }
            write_json_atomic(archive_json_path, archive)
            print(
                f"\n[PARTIAL-ARCHIVE] Preserved partial evidence & Rundler logs on failure -> "
                f"{archive_json_path} & {archive_gz_path} "
                f"(profile={prof}, checks={len(logger.records)}, failures={logger.failures})",
                file=sys.stderr,
                flush=True,
            )
            raise

    archive["status"] = "completed" if logger.failures == 0 else "completed_with_failures"
    archive.pop("failedProfile", None)
    archive.pop("error", None)
    # Aggregate Gate 2 builder-ratio summary from Rundler proposal gas across all archived profiles (M1).
    prop_summaries = [
        p.get("bundleProposalGasSummary")
        for p in archive.get("profiles", {}).values()
        if isinstance(p, dict) and isinstance(p.get("bundleProposalGasSummary"), dict)
    ]
    total_prop_lines = sum(int(s.get("proposalLineCount", 0)) for s in prop_summaries)
    total_matched_ops = sum(int(s.get("matchedOpCount", 0)) for s in prop_summaries)
    total_expected_ops = sum(int(s.get("expectedIncludedOpCount", 0)) for s in prop_summaries)
    max_prop_candidates = [int(s["maxProposalGasLimit"]) for s in prop_summaries if s.get("maxProposalGasLimit") is not None]
    overall_max_prop = max(max_prop_candidates) if max_prop_candidates else None
    overall_margin_gas = (SELECTION_TARGET_GAS - overall_max_prop) if overall_max_prop is not None else None
    overall_margin_pct = (
        round((overall_margin_gas / SELECTION_TARGET_GAS) * 100.0, 2) if overall_margin_gas is not None else None
    )
    archive["gate2BuilderRatioSummary"] = {
        "targetBuilderRatio": DEFAULT_BUILDER_RATIO,
        "selectionTargetGas": SELECTION_TARGET_GAS,
        "totalProposalLines": total_prop_lines,
        "totalMatchedOps": total_matched_ops,
        "totalExpectedIncludedOps": total_expected_ops,
        "maxProposalGasLimit": overall_max_prop,
        "marginBelowTargetGas": overall_margin_gas,
        "marginBelowTargetPct": overall_margin_pct,
        "allMatchedWithinDefault05Target": bool(
            total_matched_ops == total_expected_ops
            and overall_max_prop is not None
            and overall_max_prop <= SELECTION_TARGET_GAS
        ),
        "answer": GATE2_BUILDER_RATIO_NOTE,
    }
    log_offsets = update_gzipped_rundler_logs(archive_gz_path, new_logs)
    archive["rundlerLogArchive"] = {
        "path": "docs/archive/phase7/n2-rundler-logs.txt.gz",
        "sha256": hashlib.sha256(archive_gz_path.read_bytes()).hexdigest(),
        "profileOffsets": log_offsets,
    }
    archive["checkSummary"] = {
        "totalChecks": len(logger.records),
        "failures": logger.failures,
        "checks": logger.records,
    }

    write_json_atomic(archive_json_path, archive)
    print(
        f"\nArchived evidence -> {archive_json_path} & {archive_gz_path} "
        f"(checks={len(logger.records)}, failures={logger.failures})",
        flush=True,
    )
    return 0 if logger.failures == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"[FAIL] Unhandled error: {exc}", file=sys.stderr, flush=True)
        sys.exit(1)
