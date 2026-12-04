"""Export public test-only Register.v1.PoP vectors from the existing Phase 3 daemon."""

import argparse
import json
import secrets
import subprocess
import tempfile
import urllib.request
from pathlib import Path

CONTRACTS = Path(__file__).resolve().parents[1]
FIXTURES = CONTRACTS / "test" / "fixtures"
ENTRY_POINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
OWNER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"  # Public Anvil test account #0.
SALT_LABEL = "QuantumSafe Phase 4 test account"
CHAIN_ID = 31337


def cast(*args):
    return subprocess.check_output(["cast", *args], cwd=CONTRACTS, text=True).strip()


def creation_code(name):
    artifact = CONTRACTS / "out" / f"{name}.sol" / f"{name}.json"
    return json.loads(artifact.read_bytes())["bytecode"]["object"]


def create_address(nonce):
    return cast("compute-address", OWNER, "--nonce", str(nonce)).split()[-1]


def account_address(storage_mode):
    salt = cast("keccak", SALT_LABEL)
    arguments = cast(
        "abi-encode", "f(address,address,uint8,bytes32,address)",
        OWNER, ENTRY_POINT, str(storage_mode), salt, create_address(1),
    )
    init_hash = cast("keccak", creation_code("QuantumSafeAccount") + arguments[2:])
    address = cast(
        "compute-address", create_address(2 + storage_mode), "--salt", salt, "--init-code-hash", init_hash,
    ).split()[-1]
    return address, salt


def post(host, token, route, payload):
    request = urllib.request.Request(
        f"http://{host}{route}", data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def export(signer):
    cache = CONTRACTS / "cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="phase4-signer-", dir=cache) as directory:
        storage = Path(directory) / "keys"
        with subprocess.Popen(
            [str(signer), "serve", str(storage), "0", "120"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        ) as daemon:
            try:
                # A fresh test-only password stays in the inherited pipe and process memory.
                daemon.stdin.write(secrets.token_urlsafe(32) + "\n")
                daemon.stdin.flush()
                host = json.loads(daemon.stdout.readline())["listening"]
                if not host.startswith("127.0.0.1:"):
                    raise RuntimeError("The test daemon must listen on IPv4 loopback")
                token = (storage / "session.token").read_text(encoding="ascii")
                keys = [post(host, token, "/v1/keys", {}) for _ in range(2)]
                vectors = {}
                for mode, label in enumerate(("a", "b")):
                    address, salt = account_address(mode)
                    encoded_id = cast("abi-encode", "f(address,bytes32)", address, salt)
                    key_id = cast("keccak", encoded_id)[2:]
                    for version, (key, suffix) in enumerate(zip(keys, ("First", "Replacement"), strict=True)):
                        request = {
                            "operation": 1, "chainId": f"{CHAIN_ID:064x}", "account": address[2:].lower(),
                            "pkHash": key["pkHash"], "targetKeyId": key_id,
                            "targetKeyVersion": f"{version:016x}", "policyEpoch": f"{version + 1:016x}",
                        }
                        proof = post(host, token, "/v1/sign/pop", {"keyHandle": key["keyHandle"], "request": request})
                        public_key = key["publicKey"]
                        digest, signature = proof["digest"], proof["signature"]
                        assert post(host, token, "/v1/verify", {
                            "publicKey": public_key, "message": digest, "signature": signature,
                        })["valid"]
                        vectors[label + suffix] = {"pk": public_key, "msg": digest, "sig": signature, "expected": True}
            finally:
                if daemon.poll() is None:
                    daemon.stdin.write("shutdown\n")
                    daemon.stdin.flush()
                    if daemon.wait(timeout=15) != 0:
                        raise RuntimeError("Test signer failed to shut down")
    FIXTURES.mkdir(exist_ok=True)
    (FIXTURES / "phase4-pop.json").write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("signer", type=Path, help="Path to the existing quantumsafe-mldsa daemon executable")
    export(parser.parse_args().signer.resolve())
