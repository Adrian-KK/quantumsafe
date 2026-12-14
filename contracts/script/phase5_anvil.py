"""Replay the Phase 5 public fixtures on loopback Anvil and archive RPC evidence."""

import argparse
import ast
import json
import socket
import subprocess
import time
import urllib.error
from pathlib import Path

from phase4_anvil import Anvil, BLOCK_LIMIT, TX_LIMIT, frames, mount_entry_point, prepare, read_state, words
from phase4_vectors import CHAIN_ID, CONTRACTS, ENTRY_POINT, OWNER, account_address, cast, create_address
from phase5_vectors import (
    PACKED, RECIPIENT, VECTORS, ZERO, abi, envelope, execute, key_id_for, registration, user_op_hash,
)

EVIDENCE = CONTRACTS.parent / "docs" / "archive" / "phase5" / "anvil-live.json"
OP_EVENT = "UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)"
REGISTER_EVENT = "PQKeyRegistered(bytes32,bytes32,uint64,uint64,bool,bytes32,bytes32)"


def as_tuple(op):
    return "(" + ",".join(map(str, op)) + ")"


def handle_ops(op):
    return cast("calldata", f"handleOps({PACKED}[],address)", f"[{as_tuple(op)}]", OWNER)


def signed(op, fields, vectors, label):
    ecdsa = vectors.get(label + "Ecdsa", {}).get("sig", "")
    mldsa = vectors.get(label + "Mldsa", {}).get("sig", "")
    op[-1] = envelope(fields, ecdsa, mldsa)
    return op


def nonce(anvil, account):
    return int(anvil.call(ENTRY_POINT, "getNonce(address,uint192)", account, "0"), 16)


def status(anvil, account):
    return {
        "nonce": nonce(anvil, account), "registry": read_state(anvil, account),
        "deposit": anvil.call(ENTRY_POINT, "balanceOf(address)", account),
        "walletBalance": anvil.rpc("eth_getBalance", account, "latest"),
        "recipientBalance": anvil.rpc("eth_getBalance", RECIPIENT, "latest"),
    }


def switch_mode(anvil, account, mode):
    registry_domain = cast("keccak", "QuantumSafe.KeyRegistry.v1")
    base = int(cast("keccak", abi("(address,bytes32)", account, registry_domain)), 16)
    signer_slot, policy_slot = (f"0x{base + i:064x}" for i in range(2))
    before = read_state(anvil, account)
    policy = int(anvil.rpc("eth_getStorageAt", account, policy_slot, "latest"), 16)
    new_policy = f"0x{((policy & ~0xff) | mode):064x}"
    anvil.rpc("anvil_setStorageAt", account, policy_slot, new_policy)
    changed = {policy_slot: new_policy}
    expected = {**before, "mode": mode}
    if mode == 3:
        anvil.rpc("anvil_setStorageAt", account, signer_slot, ZERO)
        changed[signer_slot] = ZERO
        expected["ecdsaSigner"] = "0x" + "00" * 20
    after = read_state(anvil, account)
    assert after == expected
    return {"slotsWritten": changed, "before": before, "after": after}


def check_call(anvil, label, op, transfer):
    account, expected_nonce = op[:2]
    before = status(anvil, account)
    assert before["nonce"] == expected_nonce
    digest = user_op_hash(op)
    assert anvil.call(ENTRY_POINT, f"getUserOpHash({PACKED})", as_tuple(op)) == digest
    calldata = handle_ops(op)
    record = anvil.send(label, calldata, ENTRY_POINT)
    event_topic = cast("keccak", OP_EVENT)
    [event] = [log for log in record["receipt"]["logs"] if log["topics"][0] == event_topic]
    assert event["address"].lower() == ENTRY_POINT.lower()
    assert event["topics"][1] == digest and event["topics"][2][-40:] == account[2:].lower()
    event_nonce, success, actual_cost, actual_gas = (int(word, 16) for word in words(event["data"]))
    assert event_nonce == expected_nonce and success == 1
    after = status(anvil, account)
    assert after["nonce"] == expected_nonce + 1
    assert int(after["recipientBalance"], 16) == int(before["recipientBalance"], 16) + transfer
    assert int(after["walletBalance"], 16) == int(before["walletBalance"], 16) - transfer
    if transfer:
        assert before["registry"] == after["registry"]
    else:
        topic = cast("keccak", REGISTER_EVENT)
        [registration_event] = [log for log in record["receipt"]["logs"] if log["topics"][0] == topic]
        assert registration_event["topics"][1:] == [after["registry"]["keyId"], after["registry"]["pkHash"]]
        assert registration_event["address"].lower() == account.lower()
    transaction = record["receipt"]["transactionHash"]
    trace = anvil.rpc("debug_traceTransaction", transaction, {"tracer": "callTracer"})
    for name, suffix in (("validateUserOp", ",bytes32,uint256"), ("executeUserOp", ",bytes32")):
        selector = cast("sig", f"{name}({PACKED}{suffix})")
        [frame] = [call for call in frames(trace) if call.get("to", "").lower() == account.lower()
                   and call.get("input", "").startswith(selector)]
        assert not frame.get("error"), frame.get("error")
        record[name] = {
            "gasUsed": int(frame["gasUsed"], 16), "gasForwarded": int(frame["gas"], 16), "selector": selector,
            "calls": [{"type": child["type"], "to": child["to"], "gasUsed": int(child["gasUsed"], 16)}
                      for child in frame.get("calls", [])],
        }
    validation_gas = record["validateUserOp"]["gasUsed"]
    packed_limits = int(op[4], 16)
    record.update({
        "handleOpsCalldata": calldata, "userOpHash": digest, "userOpSuccess": True, "actualUserOpCost": actual_cost,
        "actualUserOpGas": actual_gas, "entryPointNonceAfter": after["nonce"], "readBack": after["registry"],
        "verificationGasLimitRecommended": (validation_gas * 6 + 4) // 5 + 100_000,
        "userOpFields": {
            "signatureEnvelopeBytes": len(bytes.fromhex(op[-1][2:])), "preVerificationGas": op[5],
            "verificationGasLimit": packed_limits >> 128, "callGasLimit": packed_limits % (1 << 128),
        },
    })
    return record


def abi_bytes(data, index):
    start = int.from_bytes(data[32 * index:32 * (index + 1)], "big")
    size = int.from_bytes(data[start:start + 32], "big")
    return data[start + 32:start + 32 + size]


def check_failure(anvil, op, expected):
    account = op[0]
    before = status(anvil, account)
    data = handle_ops(op)
    tx = {"from": OWNER, "to": ENTRY_POINT, "data": data, "gas": hex(TX_LIMIT), "gasPrice": hex(2 * 10**9)}
    try:
        anvil.rpc("eth_call", tx, "latest")
    except RuntimeError as error:
        prefix = "eth_call failed: "
        if not str(error).startswith(prefix):
            raise
        result = ast.literal_eval(str(error)[len(prefix):])
    else:
        raise AssertionError(f"Validation unexpectedly accepted {expected}")
    raw = result["data"]
    body = bytes.fromhex(raw[10:])
    expected_type = "FailedOpWithRevert(uint256,string,bytes)" if expected.startswith("AA23") else "FailedOp(uint256,string)"
    assert raw[:10] == cast("sig", expected_type) and int.from_bytes(body[:32], "big") == 0
    reason = abi_bytes(body, 1).decode()
    assert reason == expected
    inner = "0x" + abi_bytes(body, 2).hex() if expected.startswith("AA23") else None
    if inner is not None:
        assert inner == cast("sig", "PolicySnapshotMismatch()")
    after = status(anvil, account)
    assert before == after
    return {"rpcError": result, "reason": reason, "innerRevert": inner, "ethCall": tx, "before": before, "after": after}


def measure_matched_input(anvil, op, fields, signature):
    mode = fields[0]
    op = op.copy()
    ecdsa = "" if mode == 3 else "00" * 64 + "1b"
    op[-1] = envelope(fields, ecdsa, "" if mode == 1 else signature)
    data = handle_ops(op)
    trace = anvil.rpc(
        "debug_traceCall", {"from": OWNER, "to": ENTRY_POINT, "data": data, "gas": hex(TX_LIMIT)},
        "latest", {"tracer": "callTracer"},
    )
    selector = cast("sig", f"validateUserOp({PACKED},bytes32,uint256)")
    [frame] = [call for call in frames(trace) if call.get("to", "").lower() == op[0].lower()
               and call.get("input", "").startswith(selector)]
    assert not frame.get("error") and int(frame["output"], 16) == 1
    assert trace.get("error")
    return {
        "validationFrameGas": int(frame["gasUsed"], 16), "calldataBytes": len(bytes.fromhex(data[2:])),
        "signatureEnvelopeBytes": len(bytes.fromhex(op[-1][2:])),
    }


def replay(anvil):
    assert anvil.rpc("eth_chainId") == hex(CHAIN_ID)
    assert anvil.rpc("anvil_nodeInfo")["hardFork"] == "Prague"
    assert int(anvil.rpc("eth_getBlockByNumber", "latest", False)["gasLimit"], 16) == BLOCK_LIMIT
    assert anvil.rpc("eth_getTransactionCount", OWNER, "latest") == "0x0"
    entry_point = mount_entry_point(anvil)
    key_factory = anvil.deploy("deployKeyFactory", "MLDSAKeyFactory")
    validator = anvil.deploy("deployValidator", "MLDSAValidator", "f(address)", key_factory)
    assert [key_factory.lower(), validator.lower()] == [create_address(i).lower() for i in (0, 1)]
    factories = [anvil.deploy(f"deployFactory{label}", "AccountFactory", "f(address,uint8,address,uint48)",
                              ENTRY_POINT, str(index), validator, "172800") for index, label in enumerate("AB")]
    # Both Legacy controls transfer to an existing recipient, as do the Hybrid and PQ controls.
    anvil.send("fundTransferRecipient", "0x", RECIPIENT, 1)
    vectors = json.loads(VECTORS.read_bytes())
    key = prepare(anvil, key_factory, vectors["aPop"]["pk"], 1)
    matched_signature = vectors["aHybridOtherMldsa"]["sig"]
    accounts, negatives, switches, matched = {}, {}, {}, {}
    for index, label in enumerate("ab"):
        account, salt = account_address(index)
        factory = factories[index]
        assert factory.lower() == create_address(2 + index).lower()
        predicted = words(anvil.call(factory, "getAddress(address,bytes32)", OWNER, salt))[0]
        assert predicted[-40:] == account[2:].lower()
        accounts[label] = {"address": account, "factory": factory}
        anvil.send(label + "DeployAccount", cast("calldata", "createAccount(address,bytes32)", OWNER, salt), factory)
        anvil.send(label + "Deposit", cast("calldata", "depositTo(address)", account), ENTRY_POINT, 10**18)
        anvil.send(label + "FundWallet", "0x", account, 10**18)
        key_id = key_id_for(account, salt)
        reg, fields = registration(account, key_id, vectors[label + "Pop"])
        registered = check_call(anvil, label + "Register", signed(reg, fields, vectors, label + "Register"), 0)["readBack"]
        assert registered["mode"] == 1 and registered["policyEpoch"] == 2 and registered["keyVersion"] == 1
        assert registered["pkHash"] == key["pkHash"] and registered["keyId"] == key_id
        assert registered["ready"] and registered["paramSet"] == 0
        assert [registered[role.lower() + "CodeHash"] for role in "AT"] == [key[role]["codeHash"] for role in "AT"]
        assert registered["publicKeyCopy"] == (vectors[label + "Pop"]["pk"] if index == 0 else "")
        legacy, fields = execute(account, key_id, "Legacy")
        matched[label + "Legacy"] = measure_matched_input(anvil, legacy, fields, matched_signature)
        check_call(anvil, label + "Legacy", signed(legacy, fields, vectors, label + "Legacy"), 1)

        switches[label + "Hybrid"] = switch_mode(anvil, account, 2)
        hybrid, fields = execute(account, key_id, "Hybrid")
        matched[label + "Hybrid"] = measure_matched_input(anvil, hybrid, fields, matched_signature)
        ecdsa = vectors[label + "HybridEcdsa"]["sig"]
        hybrid[-1] = envelope(fields, ecdsa, "00" * 2420)
        negatives[label + "HybridMissingMLDSA"] = check_failure(anvil, hybrid, "AA24 signature error")
        expired, expired_fields = execute(account, key_id, "HybridExpired")
        negatives[label + "HybridExpired"] = check_failure(
            anvil, signed(expired, expired_fields, vectors, label + "HybridExpired"), "AA22 expired or not due")
        check_call(anvil, label + "Hybrid", signed(hybrid, fields, vectors, label + "Hybrid"), 1)

        switches[label + "PQ"] = switch_mode(anvil, account, 3)
        pq, fields = execute(account, key_id, "PQ")
        matched[label + "PQ"] = measure_matched_input(anvil, pq, fields, matched_signature)
        pq[-1] = envelope((1, ZERO, 2, 0, 0), ecdsa, "")
        negatives[label + "PQDowngrade"] = check_failure(anvil, pq, "AA23 reverted")
        check_call(anvil, label + "PQ", signed(pq, fields, vectors, label + "PQ"), 1)

    for policy in ("Legacy", "Hybrid", "PQ"):
        assert matched["a" + policy] == matched["b" + policy], (policy, matched)
    return {
        "chainId": CHAIN_ID, "hardfork": "prague", "blockGasLimit": BLOCK_LIMIT, "txGasCap": TX_LIMIT,
        "toolVersion": anvil.rpc("web3_clientVersion"), "entryPointFixture": entry_point,
        "keyFactory": key_factory, "validator": validator, "key": key, "accounts": accounts,
        "transactions": anvil.transactions, "fixturePolicySwitches": switches, "negativeCalls": negatives,
        "matchedValidationInputs": matched,
    }


def main(output):
    subprocess.run(["forge", "script", "script/ExportEntryPointFixture.s.sol:ExportEntryPointFixture"],
                   check=True, cwd=CONTRACTS)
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
                raise RuntimeError("Anvil did not start on loopback")
            evidence = replay(anvil)
        finally:
            process.terminate()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(evidence['transactions'])} receipts and {len(evidence['negativeCalls'])} validation reverts: {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=EVIDENCE)
    main(parser.parse_args().output)
