"""Export public Phase 5 PoP and UserOp vectors using the existing test-only signer."""

import argparse
import hashlib
import json
import re
import secrets
import subprocess
import tempfile
from pathlib import Path

from phase4_vectors import CHAIN_ID, CONTRACTS, ENTRY_POINT, FIXTURES, OWNER, account_address, cast, post

PACKED = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
ENVELOPE = "(uint8,uint8,bytes32,uint64,uint48,uint48,bytes,bytes)"
REQUEST = "(uint8,address,bytes32,uint8,bytes32,uint64,uint48,uint48)"
RECIPIENT = "0x000000000000000000000000000000000000bEEF"
ZERO = "0x" + "00" * 32
WINDOW_START, WINDOW_END = 1_796_342_300, 1_796_342_500
VECTORS = FIXTURES / "phase5-userops.json"

# name -> (policy mode, nonce, transfer wei, validAfter, validUntil)
CASES = {
    "Legacy": (1, 1, 1, 0, 0),
    "Hybrid": (2, 2, 1, 0, 0),
    "HybridOther": (2, 2, 2, 0, 0),
    "HybridWindow": (2, 2, 1, WINDOW_START, WINDOW_END),
    "HybridExpired": (2, 2, 1, 1, 10),
    "HybridNext": (2, 3, 1, 0, 0),
    "PQ": (3, 3, 1, 0, 0),
    "PQWindow": (3, 3, 1, WINDOW_START, WINDOW_END),
}


def abi(types, *values):
    return cast("abi-encode", f"f{types}", *map(str, values))


def route(operation, mode, key_id, epoch, payload):
    selector = cast("sig", f"executeUserOp({PACKED},bytes32)")
    return selector + abi("(uint8,uint8,bytes32,uint64,bytes)", operation, mode, key_id, epoch, payload)[2:]


def packed(account, nonce, calldata, verification_gas, call_gas, pre_verification_gas):
    return [
        account, nonce, "0x", calldata, f"0x{(verification_gas << 128) | call_gas:064x}", pre_verification_gas,
        f"0x{(10**9 << 128) | (2 * 10**9):064x}", "0x", "0x",
    ]


def user_op_hash(op):
    account, nonce, init, call, gas, pre, fees, paymaster, _ = op
    inner = cast("keccak", abi("(address,uint256,bytes32,bytes32,bytes32,uint256,bytes32,bytes32)",
                               account, nonce, cast("keccak", init), cast("keccak", call), gas, pre, fees,
                               cast("keccak", paymaster)))
    return cast("keccak", abi("(bytes32,address,uint256)", inner, ENTRY_POINT, CHAIN_ID))


def key_id_for(account, salt):
    return cast("keccak", abi("(address,bytes32)", account, salt))


def execute(account, key_id, case):
    mode, nonce, value, after, until = CASES[case]
    active_id = ZERO if mode == 1 else key_id
    call = route(0, mode, active_id, 2, abi("(address,uint256,bytes)", RECIPIENT, value, "0x"))
    op = packed(account, nonce, call, 500_000 if mode == 1 else 3_500_000, 250_000, 100_000)
    return op, (mode, active_id, 2, after, until)


def registration(account, key_id, pop):
    pk = "0x" + pop["pk"]
    payload = abi("(bytes32,uint64,uint16,bytes32,bytes,bytes)", key_id, 0, 0x0101, cast("keccak", pk), pk,
                  "0x" + pop["sig"])
    op = packed(account, 0, route(1, 1, ZERO, 1, payload), 500_000, 4_500_000, 100_000)
    return op, (1, ZERO, 1, 0, 0)


def envelope(fields, ecdsa, mldsa):
    values = ",".join(map(str, (1, *fields, "0x" + ecdsa, "0x" + mldsa)))
    return abi(f"({ENVELOPE})", f"({values})")


def vector(pk, msg, sig, expected=True):
    return {"pk": pk, "msg": msg, "sig": sig, "expected": expected}


def flip(signature):
    return f"{int(signature[:2], 16) ^ 1:02x}" + signature[2:]


def sign_post(host, token, route_name, key, request):
    signed = post(host, token, f"/v1/sign/{route_name}", {"keyHandle": key["keyHandle"], "request": request})
    return vector(key["publicKey"], signed["digest"], signed["signature"])


def verify_service(host, token, fixture):
    result = post(host, token, "/v1/verify", {
        "publicKey": fixture["pk"], "message": fixture["msg"], "signature": fixture["sig"],
    })
    assert result["valid"] is fixture["expected"]


def export_session(host, token):
    key = post(host, token, "/v1/keys", {})  # Ephemeral test-only ML-DSA key, shared across A/B.
    vectors, requests = {}, {}
    for index, label in enumerate("ab"):
        account, salt = account_address(index)
        key_id = key_id_for(account, salt)
        common = {"chainId": f"{CHAIN_ID:064x}", "account": account[2:].lower()}
        pop = sign_post(host, token, "pop", key, {
            **common, "operation": 1, "pkHash": key["pkHash"], "targetKeyId": key_id[2:],
            "targetKeyVersion": f"{0:016x}", "policyEpoch": f"{1:016x}",
        })
        verify_service(host, token, pop)
        vectors[label + "Pop"] = pop
        op, fields = registration(account, key_id, pop)
        requests[label + "Register"] = (1, account, user_op_hash(op), *fields)
        for case in CASES:
            op, fields = execute(account, key_id, case)
            mode, active_id, epoch, after, until = fields
            op_hash = user_op_hash(op)
            name = label + case
            requests[name] = (0, account, op_hash, *fields)
            if mode == 1:
                continue
            mldsa = sign_post(host, token, "userop", key, {
                **common, "operation": 0, "entryPoint": ENTRY_POINT[2:].lower(), "userOpHash": op_hash[2:],
                "version": 1, "mode": mode, "keyId": active_id[2:], "policyEpoch": f"{epoch:016x}",
                "validAfter": after, "validUntil": until,
            })
            verify_service(host, token, mldsa)
            vectors[name + "Mldsa"] = mldsa
        for case in ("Hybrid", "PQ"):
            good = vectors[label + case + "Mldsa"]
            bad = vector(good["pk"], good["msg"], flip(good["sig"]), False)
            verify_service(host, token, bad)
            vectors[label + case + "TamperedMldsa"] = bad
        hybrid, other = (vectors[label + case + "Mldsa"] for case in ("Hybrid", "HybridOther"))
        splice = vector(hybrid["pk"], hybrid["msg"], other["sig"], False)
        verify_service(host, token, splice)
        vectors[label + "HybridSplicedMldsa"] = splice
    return vectors, requests


def solidity_signatures(vectors, requests):
    encoded = "[" + ",".join("(" + ",".join(map(str, request)) + ")" for request in requests.values()) + "]"
    output = subprocess.check_output([
        "forge", "script", "script/ExportPhase5Signatures.s.sol:ExportPhase5Signatures",
        "--sig", f"run({REQUEST}[])", encoded, "--color", "never", "-vv",
    ], cwd=CONTRACTS, text=True, encoding="utf-8", errors="replace")
    signed = re.findall(r"^\s+0x([0-9a-f]{64}(?:[0-9a-f]{130})?)\s*$", output, re.MULTILINE)
    for (name, request), result in zip(requests.items(), signed, strict=True):
        mode = request[3]
        digest, ecdsa = result[:64], result[64:]
        if request[0] == 0 and mode != 1:
            assert vectors[name + "Mldsa"]["msg"] == digest, name
        if mode != 3:
            assert len(ecdsa) == 130, name
            vectors[name + "Ecdsa"] = vector(OWNER[2:].lower(), digest, ecdsa)
            if name.endswith(("Legacy", "Hybrid")):
                vectors[name + "TamperedEcdsa"] = vector(OWNER[2:].lower(), digest, flip(ecdsa), False)


def export(signer):
    cache = CONTRACTS / "cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="phase5-signer-", dir=cache) as directory:
        storage = Path(directory) / "keys"
        with subprocess.Popen(
            [str(signer), "serve", str(storage), "0", "120"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        ) as daemon:
            try:
                daemon.stdin.write(secrets.token_urlsafe(32) + "\n")
                daemon.stdin.flush()
                host = json.loads(daemon.stdout.readline())["listening"]
                if not host.startswith("127.0.0.1:"):
                    raise RuntimeError("The test daemon must listen on IPv4 loopback")
                token = (storage / "session.token").read_text(encoding="ascii")
                vectors, requests = export_session(host, token)
            finally:
                if daemon.poll() is None:
                    daemon.stdin.write("shutdown\n")
                    daemon.stdin.flush()
                    if daemon.wait(timeout=15) != 0:
                        raise RuntimeError("Test signer failed to shut down")
    solidity_signatures(vectors, requests)
    VECTORS.write_text(json.dumps(vectors, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(vectors)} public vectors, SHA-256 {hashlib.sha256(VECTORS.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("signer", type=Path, help="Path to the existing test-only quantumsafe-mldsa executable")
    export(parser.parse_args().signer.resolve())
