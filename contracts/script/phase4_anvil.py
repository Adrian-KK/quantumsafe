"""Replay and measure Phase 4 on a fresh, loopback-only Anvil using public test accounts."""

import argparse
import json
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from phase4_vectors import (
    CHAIN_ID, CONTRACTS, ENTRY_POINT, FIXTURES, OWNER, account_address, cast, create_address, creation_code,
)

BLOCK_LIMIT = 60_000_000
TX_LIMIT = 16_777_216
ESTIMATE_MARGIN = 100_000
PACKED_OP = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
EVIDENCE = CONTRACTS.parent / "docs" / "archive" / "phase4"


class Anvil:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}"
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.transactions = {}

    def rpc(self, method, *params):
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        request = urllib.request.Request(self.url, json.dumps(payload).encode(), {"Content-Type": "application/json"})
        with self.http.open(request, timeout=90) as response:
            reply = json.load(response)
        if "error" in reply:
            raise RuntimeError(f"{method} failed: {reply['error']}")
        return reply["result"]

    def call(self, target, signature, *args):
        data = cast("calldata", signature, *args)
        return self.rpc("eth_call", {"to": target, "data": data}, "latest")

    def send(self, name, data, to=None, value=0):
        tx = {"from": OWNER, "data": data, "value": hex(value), "gasPrice": hex(2_000_000_000)}
        if to is not None:
            tx["to"] = to
        estimate = int(self.rpc("eth_estimateGas", tx), 16)
        declared = estimate + ESTIMATE_MARGIN
        assert declared <= TX_LIMIT, (name, estimate, declared)
        tx_hash = self.rpc("eth_sendTransaction", {**tx, "gas": hex(declared)})
        for _ in range(150):
            receipt = self.rpc("eth_getTransactionReceipt", tx_hash)
            if receipt is not None:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError(f"No mined receipt for {name} ({tx_hash})")
        transaction = self.rpc("eth_getTransactionByHash", tx_hash)
        used = int(receipt["gasUsed"], 16)
        assert int(receipt["status"], 16) == 1 and receipt["transactionHash"] == tx_hash
        assert int(transaction["gas"], 16) == declared and used <= estimate <= declared
        data_bytes = bytes.fromhex(data[2:])
        zeros = data_bytes.count(0)
        tokens = zeros + 4 * (len(data_bytes) - zeros)
        record = {
            "gasUsed": used, "estimatedGas": estimate, "gasLimit": declared,
            "estimationMargin": ESTIMATE_MARGIN, "calldataBytes": len(data_bytes), "zeroBytes": zeros,
            "calldataGas": 4 * tokens, "calldataFloorIncludingBase": 21_000 + 10 * tokens, "receipt": receipt,
        }
        self.transactions[name] = record
        return record

    def deploy(self, name, contract, signature=None, *args):
        init_code = creation_code(contract)
        if signature is not None:
            init_code += cast("abi-encode", signature, *args)[2:]
        return self.send(name, init_code)["receipt"]["contractAddress"]


def words(data):
    body = data.removeprefix("0x")
    assert len(body) % 64 == 0
    return [body[offset:offset + 64] for offset in range(0, len(body), 64)]


def binary(data):
    content = bytes.fromhex(data[2:])
    start = int.from_bytes(content[:32], "big")
    size = int.from_bytes(content[start:start + 32], "big")
    return content[start + 32:start + 32 + size]


def mount_entry_point(anvil):
    fixture = json.loads((CONTRACTS / "cache" / "phase2-entrypoint.json").read_bytes())
    assert fixture["entryPoint"].lower() == ENTRY_POINT.lower()
    for address, code in ((fixture["entryPoint"], fixture["entryPointCode"]),
                          (fixture["senderCreator"], fixture["senderCreatorCode"])):
        assert anvil.rpc("eth_getCode", address, "latest") == "0x"
        anvil.rpc("anvil_setCode", address, code)
        assert anvil.rpc("eth_getCode", address, "latest") == code
    anvil.rpc("anvil_setStorageAt", ENTRY_POINT, fixture["guardSlot"], fixture["guardValue"])
    assert anvil.rpc("eth_getStorageAt", ENTRY_POINT, fixture["guardSlot"], "latest") == fixture["guardValue"]
    assert len(bytes.fromhex(fixture["entryPointCode"][2:])) == 11_908
    return {
        "address": ENTRY_POINT, "senderCreator": fixture["senderCreator"], "localRuntimeBytes": 11_908,
        "mainnetCanonicalRuntimeBytes": 16_035, "codeHash": cast("keccak", fixture["entryPointCode"]),
    }


def prepare(anvil, factory, public_key, key_number):
    pk = "0x" + public_key
    pk_hash = cast("keccak", pk)
    data = words(anvil.call(factory, "addressesOf(uint8,bytes32)", "0", pk_hash))
    result = {"pkHash": pk_hash}
    for role, expected_size, address_word in zip(("A", "T"), (12289, 3137), data, strict=True):
        address = "0x" + address_word[-40:]
        code = anvil.rpc("eth_getCode", address, "latest")
        if code == "0x":
            calldata = cast("calldata", f"register{role}(uint8,bytes)", "0", pk)
            anvil.send(f"key{key_number}.register{role}", calldata, factory)
            code = anvil.rpc("eth_getCode", address, "latest")
        runtime = bytes.fromhex(code[2:])
        assert len(runtime) == expected_size and runtime[0] == 0
        result[role] = {"address": address, "bytes": len(runtime), "codeHash": cast("keccak", code)}
    return result


def read_state(anvil, account):
    raw = words(anvil.call(account, "registryState()"))
    a, t = words(anvil.call(account, "precomputedCodeHashes()"))
    return {
        "ecdsaSigner": "0x" + raw[0][-40:], "mode": int(raw[1], 16), "policyEpoch": int(raw[2], 16),
        "keyId": "0x" + raw[3], "pkHash": "0x" + raw[4], "keyVersion": int(raw[5], 16),
        "paramSet": int(raw[6], 16), "ready": bool(int(raw[7], 16)),
        "publicKeyCopy": binary(anvil.call(account, "publicKeyCopy()")).hex(),
        "aCodeHash": "0x" + a, "tCodeHash": "0x" + t,
    }


def frames(trace):
    yield trace
    for child in trace.get("calls", []):
        yield from frames(child)


def check_user_op(anvil, name, call, account, nonce, expected_success):
    record = anvil.send(name, call, ENTRY_POINT)
    receipt = record["receipt"]
    topics = {
        "op": cast("keccak", "UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)"),
        "register": cast("keccak", "PQKeyRegistered(bytes32,bytes32,uint64,uint64,bool,bytes32,bytes32)"),
        "revert": cast("keccak", "UserOperationRevertReason(bytes32,address,uint256,bytes)"),
    }
    logs = receipt["logs"]
    [event] = [log for log in logs if log["topics"][0] == topics["op"]]
    nonce_word, success, _, _ = words(event["data"])
    assert event["address"].lower() == ENTRY_POINT.lower() and event["topics"][2][-40:] == account[2:].lower()
    assert int(nonce_word, 16) == nonce and bool(int(success, 16)) == expected_success
    assert int(anvil.call(ENTRY_POINT, "getNonce(address,uint192)", account, "0"), 16) == nonce + 1
    record["userOpHash"] = event["topics"][1]
    record["userOpSuccess"] = expected_success
    record["entryPointNonceAfter"] = nonce + 1
    record["readBack"] = state = read_state(anvil, account)

    registered = [log for log in logs if log["topics"][0] == topics["register"]]
    failures = [log for log in logs if log["topics"][0] == topics["revert"]]
    if expected_success:
        [registration] = registered
        assert not failures and registration["address"].lower() == account.lower()
        assert registration["topics"][1:] == [state["keyId"], state["pkHash"]]
        version, epoch, replaced, a, t = words(registration["data"])
        assert (int(version, 16), int(epoch, 16), int(replaced, 16)) == (nonce + 1, nonce + 2, int(nonce != 0))
        assert ["0x" + a, "0x" + t] == [state["aCodeHash"], state["tCodeHash"]]
    else:
        [reverted] = failures
        assert not registered and reverted["topics"][1] == event["topics"][1]
        # The bytes offset in this (uint256,bytes) event is relative to its complete data.
        reason_offset = int(words(reverted["data"])[1], 16) * 2 + 2
        reason_length = int(reverted["data"][reason_offset:reason_offset + 64], 16) * 2
        reason = "0x" + reverted["data"][reason_offset + 64:reason_offset + 64 + reason_length]
        assert reason == cast("sig", "InvalidProofOfPossession()")
        record["revertSelector"] = reason

    traced = anvil.rpc("debug_traceTransaction", receipt["transactionHash"], {"tracer": "callTracer"})
    for method, signature in (("validateUserOp", f"validateUserOp({PACKED_OP},bytes32,uint256)"),
                              ("executeUserOp", f"executeUserOp({PACKED_OP},bytes32)")):
        selector = cast("sig", signature)
        [frame] = [frame for frame in frames(traced) if frame.get("to", "").lower() == account.lower()
                   and frame.get("input", "").startswith(selector)]
        record[method] = {"gasUsed": int(frame["gasUsed"], 16), "gasForwarded": int(frame["gas"], 16),
                          "selector": selector, "error": frame.get("error")}
    assert record["validateUserOp"]["error"] is None
    assert bool(record["executeUserOp"]["error"]) != expected_success
    record["userOpFields"] = {"preVerificationGas": 100_000, "verificationGasLimit": 500_000,
                              "callGasLimit": 4_500_000, "ecdsaSignatureBytes": 65, "popBytes": 2420,
                              "publicKeyBytes": 1312}
    return state


def replay(anvil, both_modes):
    assert anvil.rpc("eth_chainId") == hex(CHAIN_ID)
    assert anvil.rpc("anvil_nodeInfo")["hardFork"] == "Prague"
    assert int(anvil.rpc("eth_getBlockByNumber", "latest", False)["gasLimit"], 16) == BLOCK_LIMIT
    assert anvil.rpc("eth_getTransactionCount", OWNER, "latest") == "0x0"
    fixture = mount_entry_point(anvil)
    key_factory = anvil.deploy("deployKeyFactory", "MLDSAKeyFactory")
    validator = anvil.deploy("deployValidator", "MLDSAValidator", "f(address)", key_factory)
    assert [key_factory.lower(), validator.lower()] == [create_address(i).lower() for i in (0, 1)]
    factories = []
    for index, mode in enumerate(("A", "B") if both_modes else ("A",)):
        factory = anvil.deploy(f"deployFactory{mode}", "AccountFactory", "f(address,uint8,address,uint48)",
                               ENTRY_POINT, str(index), validator, "172800")
        assert factory.lower() == create_address(index + 2).lower()
        factories.append(factory)
    accounts = {}
    for index, factory in enumerate(factories):
        mode = "AB"[index]
        account, salt = account_address(index)
        predicted = words(anvil.call(factory, "getAddress(address,bytes32)", OWNER, salt))[0][-40:]
        assert predicted == account[2:].lower()
        anvil.send(f"deployAccount{mode}", cast("calldata", "createAccount(address,bytes32)", OWNER, salt), factory)
        anvil.send(f"deposit{mode}", cast("calldata", "depositTo(address)", account), ENTRY_POINT, 10**18)
        account_state = read_state(anvil, account)
        assert account_state["ecdsaSigner"] == OWNER.lower() and account_state["policyEpoch"] == 1
        assert account_state["mode"] == 1 and account_state["keyVersion"] == 0 and not account_state["ready"]
        accounts[mode] = {"address": account, "factory": factory, "initialState": account_state}
    vectors = json.loads((FIXTURES / "phase4-pop.json").read_bytes())
    keys = [prepare(anvil, key_factory, vectors[f"a{suffix}"]["pk"], n)
            for n, suffix in enumerate(("First", "Replacement"), start=1)]
    calls = json.loads((CONTRACTS / "cache" / "phase4-calls.json").read_bytes())
    for mode, config in accounts.items():
        account = config["address"]
        for nonce, suffix in enumerate(("First", "Replacement")):
            case = mode.lower() + suffix
            state = check_user_op(anvil, case, calls[case], account, nonce, True)
            key = keys[nonce]
            assert (state["mode"], state["policyEpoch"], state["keyVersion"], state["paramSet"], state["ready"]) == (
                1, nonce + 2, nonce + 1, 0, True,
            )
            assert state["keyId"] == anvil.call(account, "derivedKeyId()") and state["pkHash"] == key["pkHash"]
            assert [state["aCodeHash"], state["tCodeHash"]] == [key[role]["codeHash"] for role in "AT"]
            assert state["publicKeyCopy"] == (vectors[case]["pk"] if mode == "A" else "")
    if not both_modes:
        state = check_user_op(anvil, "aWrongPoP", calls["aWrongPoP"], accounts["A"]["address"], 2, False)
        assert state == anvil.transactions["aReplacement"]["readBack"]
    evidence = {"chainId": CHAIN_ID, "hardfork": "prague", "blockGasLimit": BLOCK_LIMIT, "txGasCap": TX_LIMIT,
                "entryPointFixture": fixture, "keyFactory": key_factory, "validator": validator,
                "accounts": accounts, "keys": keys, "transactions": anvil.transactions}
    return evidence


def main(both_modes, output):
    subprocess.run(["forge", "script", "script/ExportEntryPointFixture.s.sol:ExportEntryPointFixture"],
                   check=True, cwd=CONTRACTS)
    a, b = (account_address(index)[0] for index in (0, 1))
    subprocess.run(["forge", "script", "script/ExportPhase4Calls.s.sol:ExportPhase4Calls",
                    "--sig", "run(address,address)", a, b], check=True, cwd=CONTRACTS)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    anvil = Anvil(port)
    with subprocess.Popen(
        ["anvil", "--host", "127.0.0.1", "--port", str(port), "--hardfork", "prague", "--gas-limit",
         str(BLOCK_LIMIT), "--chain-id", str(CHAIN_ID), "--timestamp", "1796342400"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=CONTRACTS,
    ) as process:
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("Anvil exited before becoming ready")
                try:
                    if "anvil" in anvil.rpc("web3_clientVersion").lower():
                        break
                except urllib.error.URLError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Anvil did not become ready")
            evidence = replay(anvil, both_modes)
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=15)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(".tmp")
    temporary.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8", newline="\n")
    temporary.replace(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--both-modes", action="store_true", help="Measure successful registrations in both modes")
    parser.add_argument("--output", type=Path, help="Override the JSON evidence path")
    args = parser.parse_args()
    main(args.both_modes, args.output or EVIDENCE / ("anvil-gas.json" if args.both_modes else "anvil-live.json"))
