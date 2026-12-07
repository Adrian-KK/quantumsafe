"""Start the Phase 7 development chain and Rundler in WSL Ubuntu."""

import argparse
from contextlib import ExitStack
import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import time

from health_check import ENTRY_POINT, HOST, check, rpc
from secp256k1_pure import verify_key_address_pair


HERE = Path(__file__).resolve().parent
DEFAULT_ANVIL = Path("/root/.foundry/bin/anvil")
DEFAULT_RUNDLER = Path("/root/rundler/target/release/rundler")
FIXTURE = HERE.parents[1] / "contracts/cache/phase2-entrypoint.json"
ANVIL_PORT = 8545
METRICS_PORT = 8080  # Locked Rundler CLI default.
STARTUP_TIMEOUT = 30
PROFILES = {
    "env.default.example": "5000000",
    "env.adr009.example": "8000000",
    "env.canonical-500k.example": "500000",
}


def load_profile(name):
    profile = dict(line.split("=", 1) for line in (HERE / name).read_text().splitlines())
    expected = {
        "MAX_VERIFICATION_GAS": PROFILES[name],
        "TARGET_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO": "0.5",
        "MAX_BUNDLE_TRANSACTION_GAS_LIMIT_RATIO": "0.9",
        "ENABLED_ENTRY_POINTS": "v0.7",
        "RPC_HOST": HOST,
        "RPC_PORT": "3000",
        "TRACER_TIMEOUT": "90s",
        "PROVIDER_CLIENT_TIMEOUT_SECONDS": "120",
        "RPC_TIMEOUT_SECONDS": "120",
    }
    if profile != expected:
        raise RuntimeError(f"{name} differs from the locked Phase 7 settings")
    return profile


def wait_until_ready(process, name, probe):
    deadline = time.monotonic() + STARTUP_TIMEOUT
    while process.poll() is None:
        try:
            return probe()
        except (OSError, HTTPException, RuntimeError, ValueError) as error:
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Timed out waiting for {name}: {error}") from None
            time.sleep(0.25)
    raise RuntimeError(f"{name} exited during startup (exit {process.returncode})")


def stop_process(process, name):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    print(f"Stopped {name}", flush=True)


def mount_fixture(fixture, signer_address):
    chain_id = rpc(ANVIL_PORT, "eth_chainId")[1]
    node = rpc(ANVIL_PORT, "anvil_nodeInfo")[1]
    head = rpc(ANVIL_PORT, "eth_getBlockByNumber", "latest", False)[1]
    if (int(chain_id, 16), node["hardFork"], int(head["gasLimit"], 16)) != (31337, "Prague", 60000000):
        raise RuntimeError("Expected Anvil Prague on chain 31337 with a 60,000,000 block gas limit")

    for address, code in (
        (ENTRY_POINT, fixture["entryPointCode"]),
        (fixture["senderCreator"], fixture["senderCreatorCode"]),
    ):
        if rpc(ANVIL_PORT, "eth_getCode", address, "latest")[1] != "0x":
            raise RuntimeError(f"Fixture address already occupied: {address}")
        rpc(ANVIL_PORT, "anvil_setCode", address, code)
        if rpc(ANVIL_PORT, "eth_getCode", address, "latest")[1] != code:
            raise RuntimeError(f"Fixture bytecode readback failed at {address}")

    slot, value = fixture["guardSlot"], fixture["guardValue"]
    rpc(ANVIL_PORT, "anvil_setStorageAt", ENTRY_POINT, slot, value)
    if rpc(ANVIL_PORT, "eth_getStorageAt", ENTRY_POINT, slot, "latest")[1] != value:
        raise RuntimeError("EntryPoint guard slot readback failed")
    balance = 100 * 10**18
    rpc(ANVIL_PORT, "anvil_setBalance", signer_address, hex(balance))
    if int(rpc(ANVIL_PORT, "eth_getBalance", signer_address, "latest")[1], 16) != balance:
        raise RuntimeError("Anvil signer funding readback failed")
    print(f"Mounted locked EntryPoint v0.7 at {ENTRY_POINT} and funded the local signer", flush=True)


def resolve_binaries():
    anvil_bin = Path(os.environ.get("ANVIL_BIN") or DEFAULT_ANVIL)
    rundler_bin = Path(os.environ.get("RUNDLER_BIN") or DEFAULT_RUNDLER)
    return anvil_bin, rundler_bin


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(profile_name, check_only):
    profile = load_profile(profile_name)
    anvil_bin, rundler_bin = resolve_binaries()
    signer_key = os.environ.get("SIGNER_PRIVATE_KEYS", "")
    signer_address = os.environ.get("DEV_SIGNER_ADDRESS", "")
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", signer_key) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", signer_address):
        raise RuntimeError("Provide one local test key in SIGNER_PRIVATE_KEYS and its DEV_SIGNER_ADDRESS")
    try:
        verify_key_address_pair(signer_key, signer_address)
    except ValueError as error:
        raise RuntimeError(str(error)) from None

    fixture_bytes = FIXTURE.read_bytes()
    fixture_sha = "54a04ce7c74b25654603e1705b9d1e99928c8818f2eb89ba9ce2adc93c80ac3a"
    if hashlib.sha256(fixture_bytes).hexdigest() != fixture_sha:
        raise RuntimeError(f"Unexpected SHA-256 for the locked EntryPoint fixture: {FIXTURE}")
    fixture = json.loads(fixture_bytes)

    version = subprocess.check_output([anvil_bin, "--version"], env={}, text=True)
    if "1.5.1-v1.5.1" not in version or "b0a9dd9ceda36f63e2326ce530c10e6916f4b8a2" not in version:
        raise RuntimeError("Expected locked Anvil v1.5.1 (b0a9dd9c)")

    rpc_port = int(profile["RPC_PORT"])
    for port in (ANVIL_PORT, rpc_port, METRICS_PORT):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind((HOST, port))
            except OSError as error:
                raise RuntimeError(f"Cannot bind {HOST}:{port}: {error}") from None

    rundler_env = {**profile, "SIGNER_PRIVATE_KEYS": signer_key}
    if os.environ.get("RUST_LOG"):
        rundler_env["RUST_LOG"] = os.environ["RUST_LOG"]

    with ExitStack() as cleanup:
        anvil = subprocess.Popen(
            [anvil_bin, "--host", HOST, "--port", str(ANVIL_PORT), "--hardfork", "prague",
             "--gas-limit", "60000000", "--chain-id", "31337", "--accounts", "0"],
            env={}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cleanup.callback(stop_process, anvil, "Anvil")
        wait_until_ready(anvil, "Anvil", lambda: rpc(ANVIL_PORT, "eth_chainId"))
        mount_fixture(fixture, signer_address)

        rundler_resolved = rundler_bin.resolve(strict=True)
        rundler_sha256 = file_sha256(rundler_resolved)
        print(f"Resolved RUNDLER_BIN: {rundler_resolved}", flush=True)
        print(f"Resolved RUNDLER_BIN_SHA256: {rundler_sha256}", flush=True)

        rundler = subprocess.Popen(
            [rundler_resolved, "node", "--chain_spec", str(HERE / "chain-spec.local.toml"),
             "--node_http", f"http://{HOST}:{ANVIL_PORT}", "--metrics.host", HOST],
            env=rundler_env,
        )
        cleanup.callback(stop_process, rundler, "Rundler")
        wait_until_ready(rundler, "Rundler", lambda: check(rpc_port))
        if check_only:
            return

        print("Local stack ready. Press Ctrl+C to stop both processes.", flush=True)
        while anvil.poll() is None and rundler.poll() is None:
            time.sleep(0.25)
        raise RuntimeError(f"Local stack exited (Anvil={anvil.poll()}, Rundler={rundler.poll()})")


def interrupt(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="env.default.example")
    parser.add_argument("--check-only", action="store_true", help="Stop both processes after the health check")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    try:
        run(args.profile, args.check_only)
    except KeyboardInterrupt:
        parser.exit(130)
    except (OSError, HTTPException, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")
