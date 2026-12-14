"""Run and measure the Phase 6 lifecycle on a fresh, loopback-only Prague Anvil."""

import ast
import json
import re
import socket
import subprocess
import time
import urllib.error
from functools import lru_cache

from phase4_anvil import Anvil, BLOCK_LIMIT, TX_LIMIT, frames, mount_entry_point, prepare, read_state, words
from phase5_anvil import abi_bytes, as_tuple, handle_ops
from phase5_vectors import PACKED, envelope
from phase6_vectors import (
    ARCHIVE, CHAIN_ID, CONTRACTS, ECDSA, ENTRY_POINT, EXECUTE, GUARDIAN, HYBRID, LEGACY, MIGRATE, MLDSA,
    OWNER, PQ, RECIPIENT, REGISTER, ROTATE, ROOT, VECTORS, ZERO, abi, cast, packed, route, sha256,
    use_pinned_tools, word, write_json,
)

ZERO_ADDRESS = word(0, 20)
SELECTION_TARGET = 8_388_608
BUILDER_CAP = 15_099_494
OP_EVENT = "UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)"
EVENTS = {
    "register": "PQKeyRegistered(bytes32,bytes32,uint64,uint64,bool,bytes32,bytes32)",
    "migrate": "PolicyMigrated(uint8,uint8,bytes32,uint64,bytes32,uint64,uint64)",
    "ecdsaRotate": "ECDSAKeyRotated(address,address,uint64)",
    "pqRotate": "PQKeyRotated(bytes32,bytes32,bytes32,uint64,uint64,bytes32,bytes32)",
    "guardian": "GuardianConfigured(uint8,uint16,bytes32,uint64,uint64)",
}
RECOVERY_REQUEST = "(uint8,uint8,bytes32,uint64,uint64,uint64,uint8,bytes32,uint64,uint16,bytes32,uint48,uint48)"
VALIDATE = f"validateUserOp({PACKED},bytes32,uint256)"
EXECUTION = f"executeUserOp({PACKED},bytes32)"


@lru_cache(maxsize=None)
def selector(signature):
    return cast("sig", signature)


@lru_cache(maxsize=None)
def topic(signature):
    return cast("keccak", signature)


def number(data, index):
    return int.from_bytes(data[32 * index:32 * (index + 1)], "big")


def view(anvil, to, signature, args=""):
    return anvil.rpc("eth_call", {"to": to, "data": selector(signature) + args.removeprefix("0x")}, "latest")


def storage(anvil, account, base, count):
    return [anvil.rpc("eth_getStorageAt", account, word(base + i), "latest") for i in range(count)]


@lru_cache(maxsize=None)
def base_slot(account, domain):
    return int(cast("keccak", abi("(address,bytes32)", account, topic(domain))), 16)


def snapshot(anvil, account, raw=False):
    result = {
        "registry": read_state(anvil, account),
        "nonce": int(view(anvil, ENTRY_POINT, "getNonce(address,uint192)", account[2:].zfill(64) + "0" * 64), 16),
        "deposit": int(view(anvil, ENTRY_POINT, "balanceOf(address)", account[2:].zfill(64)), 16),
        "wallet": int(anvil.rpc("eth_getBalance", account, "latest"), 16),
        "recipient": int(anvil.rpc("eth_getBalance", RECIPIENT, "latest"), 16),
        "guardianVersion": int(view(anvil, account, "guardianSetVersion()"), 16),
        "guardians": [words(view(anvil, account, "guardianState(uint8)", word(i))) for i in range(3)],
    }
    base = base_slot(account, "QuantumSafe.KeyRegistry.v1")
    result["rawSignerSlot"] = storage(anvil, account, base, 1)[0]
    if raw:
        result["registrySlots"] = storage(anvil, account, base, 48)
        result["guardianSlots"] = storage(anvil, account, base_slot(account, "QuantumSafe.GuardianRegistry.v1"), 13)
    return result


def operation(account, case):
    op = packed(account, case["nonce"], case["callData"], case["verificationGas"], case["callGas"],
                case["preVerificationGas"])
    op[-1] = case["signature"]
    return op


def payload_parts(case):
    data = bytes.fromhex(case["callData"][10:])
    payload = abi_bytes(data, 4)
    op = case["operation"]
    if op == MIGRATE:
        return payload, b"", abi_bytes(payload, 6)
    if op == REGISTER:
        return payload, abi_bytes(payload, 4), abi_bytes(payload, 5)
    if op == ROTATE:
        return payload, abi_bytes(payload, 5), abi_bytes(payload, 6)
    if op == GUARDIAN:
        return payload, abi_bytes(payload, 4), abi_bytes(payload, 5)
    return payload, b"", b""


def calldata_stats(data):
    zeros = data.count(0)
    tokens = zeros + 4 * (len(data) - zeros)
    return {"bytes": len(data), "zeroBytes": zeros, "nonzeroBytes": len(data) - zeros,
            "tokens": tokens, "calldataGas": 4 * tokens}


def calldata_split(case, calldata, record):
    _, material, proof = payload_parts(case)
    signature = bytes.fromhex(case["signature"][2:])
    env = signature[number(signature, 0):]
    ec, pq = abi_bytes(env, 6), abi_bytes(env, 7)
    assert (len(material), len(proof)) == (case["materialBytes"], case["popBytes"])
    total = calldata_stats(bytes.fromhex(calldata[2:]))
    authorizations = calldata_stats(ec + pq)
    management = calldata_stats(material + proof)
    remainder = {key: total[key] - authorizations[key] - management[key] for key in total}
    assert all(value >= 0 for value in remainder.values())
    assert total["calldataGas"] == record["calldataGas"]
    assert record["calldataFloorIncludingBase"] == 21_000 + 10 * total["tokens"]
    return {
        "authorization": {**authorizations, "ecdsaBytes": len(ec), "mldsaBytes": len(pq)},
        "managementMaterialAndPoP": {**management, "materialBytes": len(material), "popBytes": len(proof)},
        "remainingCalldataAndAbi": remainder, "total": total,
        "calldataFloorIncludingBase": record["calldataFloorIncludingBase"],
        "floorBoundReceipt": record["gasUsed"] == record["calldataFloorIncludingBase"],
        "preVerificationGasSigned": case["preVerificationGas"],
        "preVerificationGasMinusCalldataCharge": case["preVerificationGas"] - total["calldataGas"],
    }


def validate_state(case, before, after, material, keys, key_id, label):
    payload, _, _ = payload_parts(case)
    op = case["operation"]
    registry = dict(before["registry"])
    guardians = [entry.copy() for entry in before["guardians"]]
    guardian_version = before["guardianVersion"]
    registry["policyEpoch"] += int(op != EXECUTE)
    epoch = registry["policyEpoch"]
    event = None
    if op == REGISTER or (op == ROTATE and number(payload, 0) == 2):
        pk_hash = topic("0x" + material.hex())
        key = keys[pk_hash]
        old_hash = registry["pkHash"]
        version = registry["keyVersion"] + 1
        version_word, epoch_word = word(version), word(epoch)
        a, t = (key[role]["codeHash"] for role in "AT")
        registry.update(keyId=key_id, pkHash=pk_hash, keyVersion=version, paramSet=0, ready=True,
                        publicKeyCopy=material.hex() if label == "A" else "", aCodeHash=a, tCodeHash=t)
        if op == REGISTER:
            event = "register", [key_id, pk_hash], [version_word, epoch_word, ZERO, a, t]
        else:
            event = "pqRotate", [key_id, old_hash, pk_hash], [version_word, epoch_word, a, t]
    elif op == ROTATE:
        old_signer = registry["ecdsaSigner"]
        registry["ecdsaSigner"] = "0x" + material.hex()
        event = "ecdsaRotate", [word(int(old_signer, 16)), word(int.from_bytes(material, "big"))], [word(epoch)]
    elif op == MIGRATE:
        old_mode, new_mode = registry["mode"], number(payload, 1)
        assert new_mode == old_mode + 1
        registry["mode"] = new_mode
        if new_mode == PQ:
            registry["ecdsaSigner"] = ZERO_ADDRESS
            assert guardian_version > 0
            assert all(int(guardian[1], 16) == MLDSA for guardian in guardians)
            guardian_hashes = {f"0x{guardian[0]}" for guardian in guardians}
            assert len(guardian_hashes) == 3 and old_mode == HYBRID
            assert ZERO not in guardian_hashes and registry["pkHash"] not in guardian_hashes
        event = ("migrate", [word(old_mode), word(new_mode), key_id],
                 [word(registry["keyVersion"]), registry["pkHash"], word(epoch), word(guardian_version)])
    elif op == GUARDIAN:
        index, algorithm = number(payload, 1), number(payload, 2)
        guardian_version += 1
        pk_hash = topic("0x" + material.hex())
        address, a, t = "0" * 64, ZERO, ZERO
        if algorithm == MLDSA:
            a, t = (keys[pk_hash][role]["codeHash"] for role in "AT")
        else:
            address = material.hex().zfill(64)
        guardians[index] = [pk_hash[2:], word(algorithm)[2:], word(1)[2:], address, a[2:], t[2:]]
        event = "guardian", [word(index), pk_hash], [word(algorithm), word(guardian_version), word(epoch)]
    assert after["registry"] == registry, (label, case["nonce"], after["registry"], registry)
    assert after["guardians"] == guardians and after["guardianVersion"] == guardian_version
    assert after["rawSignerSlot"] == word(int(registry["ecdsaSigner"], 16))
    return event


def call_frames(anvil, tx_hash, account):
    trace = anvil.rpc("debug_traceTransaction", tx_hash, {"tracer": "callTracer"})
    result = {}
    for label, signature in (("validate", VALIDATE), ("execute", EXECUTION)):
        prefix = selector(signature)
        [frame] = [item for item in frames(trace) if item.get("to", "").lower() == account.lower()
                   and item.get("input", "").startswith(prefix)]
        assert not frame.get("error"), frame.get("error")
        result[label] = {
            "gasUsed": int(frame["gasUsed"], 16), "gasForwarded": int(frame["gas"], 16),
            "selector": prefix, "calls": [{"type": item["type"], "to": item["to"],
                                         "gasUsed": int(item["gasUsed"], 16)}
                                        for item in frame.get("calls", [])],
        }
    return result


def run_case(anvil, label, name, configuration, keys, branch=False):
    account, case = configuration["address"], configuration["cases"][name]
    before = snapshot(anvil, account)
    assert (before["nonce"], before["registry"]["mode"], before["registry"]["policyEpoch"],
            before["registry"]["keyVersion"], before["guardianVersion"]) == (
        case["nonce"], case["mode"], case["epoch"], case["keyVersionBefore"], case["guardianVersionBefore"],
    ), name
    op = operation(account, case)
    assert anvil.call(ENTRY_POINT, f"getUserOpHash({PACKED})", as_tuple(op)) == case["userOpHash"]
    calldata = handle_ops(op)
    record = anvil.send(f"{label}.{name}", calldata, ENTRY_POINT)
    logs = record["receipt"]["logs"]
    [event] = [item for item in logs if item["topics"][0] == topic(OP_EVENT)]
    assert event["address"].lower() == ENTRY_POINT.lower() and event["topics"][1] == case["userOpHash"]
    assert event["topics"][2][-40:] == account[2:].lower()
    nonce, success, cost, actual = (int(raw, 16) for raw in words(event["data"]))
    assert nonce == case["nonce"] and success == 1 and cost > 0
    after = snapshot(anvil, account)
    assert after["nonce"] == nonce + 1 and after["deposit"] == before["deposit"] - cost
    transfer = int(case["operation"] == EXECUTE)
    assert after["recipient"] == before["recipient"] + transfer and after["wallet"] == before["wallet"] - transfer
    _, material, _ = payload_parts(case)
    expected = validate_state(case, before, after, material, keys, configuration["keyId"], label)
    if expected is not None:
        event_name, expected_topics, expected_words = expected
        [management] = [item for item in logs if item["address"].lower() == account.lower()]
        assert management["topics"] == [topic(EVENTS[event_name]), *expected_topics]
        assert management["data"] == "0x" + "".join(value[2:] for value in expected_words)
    trace = call_frames(anvil, record["receipt"]["transactionHash"], account)
    record.update(
        userOpHash=case["userOpHash"], userOpSuccess=True, actualUserOpCost=cost, actualUserOpGas=actual,
        operation=case["operation"], policyMode=case["mode"], branchSnapshot=branch,
        callTracer=trace, before=before, after=after, calldataSplit=calldata_split(case, calldata, record),
        signedLimits={"verification": case["verificationGas"], "execution": case["callGas"],
                      "preVerification": case["preVerificationGas"]},
    )


def reverted_call(anvil, to, data, sender=OWNER):
    tx = {"from": sender, "to": to, "data": data, "gas": hex(TX_LIMIT), "gasPrice": hex(2 * 10**9)}
    try:
        anvil.rpc("eth_call", tx, "latest")
    except RuntimeError as error:
        prefix = "eth_call failed: "
        if not str(error).startswith(prefix):
            raise
        result = ast.literal_eval(str(error)[len(prefix):])
        return tx, result
    raise AssertionError(f"Expected eth_call revert for {data[:10]}")


def reject(anvil, account, op, expected, stage="validation", reason_data=None):
    before = snapshot(anvil, account, raw=True)
    if stage == "execution":
        digest = anvil.call(ENTRY_POINT, f"getUserOpHash({PACKED})", as_tuple(op))
        validation = cast("calldata", VALIDATE, as_tuple(op), digest, "0")
        validation_result = anvil.rpc("eth_call", {"from": ENTRY_POINT, "to": account, "data": validation}, "latest")
        assert validation_result == ZERO
        calldata = cast("calldata", EXECUTION, as_tuple(op), digest)
        tx, error = reverted_call(anvil, account, calldata, ENTRY_POINT)
        assert error["data"] == selector(expected)
    elif stage == "recovery":
        tx, error = reverted_call(anvil, account, op)
        assert error["data"] == selector(expected)
    else:
        tx, error = reverted_call(anvil, ENTRY_POINT, handle_ops(op))
        raw = error["data"]
        data = bytes.fromhex(raw[10:])
        assert number(data, 0) == 0
        if expected.startswith("AA24"):
            assert raw[:10] == selector("FailedOp(uint256,string)") and abi_bytes(data, 1).decode() == expected
        else:
            assert raw[:10] == selector("FailedOpWithRevert(uint256,string,bytes)")
            assert abi_bytes(data, 1).decode() == "AA23 reverted"
            assert "0x" + abi_bytes(data, 2).hex() == (reason_data or selector(expected))
    after = snapshot(anvil, account, raw=True)
    assert before == after, expected
    return {"stage": stage, "reason": expected, "ethCall": tx, "rpcError": error, "before": before, "after": after}


def inspect_failures(anvil, label, configuration, checkpoint, reverts):
    account, cases = configuration["address"], configuration["cases"]
    at = {
        "legacyGuardian": [("migrateWrongVersion", "MigrationTargetMismatch()", "execution"),
                           ("migrateWrongPoPEpoch", "InvalidProofOfPossession()", "execution"),
                           ("migrateWrongPoPDomain", "InvalidProofOfPossession()", "execution")],
        "legacyToHybrid": [("legacyRaceExecute", "PolicySnapshotMismatch()", "validation"),
                           ("legacyNextEpoch", "PolicySnapshotMismatch()", "validation")],
        "hybridExecute": [("pqGuardiansMissing", "PQGuardiansNotReady()", "execution")],
        "hybridECDSARotate": [("hybridOldOwner", "AA24 signature error", "validation")],
        "hybridGuardian1": [("pqGuardiansNotReady", "PQGuardiansNotReady()", "execution")],
        "hybridMLDSARotate": [("hybridOldKey", "AA24 signature error", "validation")],
        "hybridToPQ": [("hybridRaceExecute", "PolicySnapshotMismatch()", "validation")],
        "pqMLDSARotate": [("pqOldKey", "AA24 signature error", "validation")],
        "pqNewKey": [("pqECDSAGuardian", "PQGuardianRequired()", "validation")],
    }
    for name, reason, stage in at.get(checkpoint, []):
        reverts[f"{label}.{name}"] = reject(anvil, account, operation(account, cases[name]), reason, stage)
    if checkpoint == "hybridToPQ":
        state = snapshot(anvil, account)
        registry = state["registry"]
        reverts[f"{label}.legacyAfterPQ"] = reject(
            anvil, account, operation(account, cases["legacyRaceExecute"]), "PolicySnapshotMismatch()",
        )
        op = operation(account, cases["pqExecute"])
        hybrid_signature = bytes.fromhex(cases["hybridRaceExecute"]["signature"][2:])
        ecdsa = abi_bytes(hybrid_signature[number(hybrid_signature, 0):], 6)
        op[-1] = envelope((LEGACY, ZERO, registry["policyEpoch"], 0, 0), ecdsa.hex(), "")
        reverts[f"{label}.ecdsaOnlyAfterPQ"] = reject(anvil, account, op, "PolicySnapshotMismatch()")
        payload = abi("(uint8,uint8,bytes32,uint64,bytes32,uint64,bytes)", PQ, HYBRID, registry["keyId"],
                      registry["keyVersion"], registry["pkHash"], state["guardianVersion"], "0x")
        calldata = route(MIGRATE, PQ, registry["keyId"], registry["policyEpoch"], payload)
        op = operation(account, cases["pqExecute"])
        op[3] = calldata
        reverts[f"{label}.pqDowngrade"] = reject(
            anvil, account, op, "UnsupportedMode(uint8)",
            reason_data=selector("UnsupportedMode(uint8)") + word(PQ)[2:],
        )
    if checkpoint == "pqGuardian":
        request = f"(1,3,{configuration['keyId']},0,0,0,2,{ZERO},0,257,{ZERO},0,0)"
        for name, args, values in (
            ("approvePQRecovery", f"{RECOVERY_REQUEST},uint8,bytes", (request, "0", "0x")),
            ("finalizePQRecovery", f"{RECOVERY_REQUEST},bytes,bytes", (request, "0x", "0x")),
        ):
            data = cast("calldata", f"{name}({args})", *values)
            reverts[f"{label}.{name}"] = reject(anvil, account, data, "InvalidRecoveryWindow()", "recovery")


def replay(anvil, fixture):
    assert anvil.rpc("eth_chainId") == hex(CHAIN_ID)
    assert anvil.rpc("anvil_nodeInfo")["hardFork"] == "Prague"
    assert int(anvil.rpc("eth_getBlockByNumber", "latest", False)["gasLimit"], 16) == BLOCK_LIMIT
    mounted = mount_entry_point(anvil)
    factory = anvil.deploy("deployKeyFactory", "MLDSAKeyFactory")
    validator = anvil.deploy("deployValidator", "MLDSAValidator", "f(address)", factory)
    factories = {label: anvil.deploy(f"deployFactory{label}", "AccountFactory", "f(address,uint8,address,uint48)",
                                    ENTRY_POINT, str(i), validator, "172800") for i, label in enumerate("AB")}
    accounts = {}
    for label, entry in fixture["accounts"].items():
        account, salt = entry["address"], entry["salt"]
        calldata = cast("calldata", "createAccount(address,bytes32)", OWNER, salt)
        anvil.send(f"deployAccount{label}", calldata, factories[label], 0)
        assert anvil.rpc("eth_getCode", account, "latest") != "0x"
        anvil.send(f"fundWallet{label}", "0x", account, 10**18)
        anvil.send(f"deposit{label}", cast("calldata", "depositTo(address)", account), ENTRY_POINT, 10**18)
        accounts[label] = {"address": account, "factory": factories[label], "initialState": snapshot(anvil, account)}
    keys = {}
    for label, material in fixture["keys"].items():
        if material["algorithm"] == ECDSA:
            continue
        key = prepare(anvil, factory, material["material"][2:], label)
        assert key["pkHash"] == material["pkHash"]
        keys[key["pkHash"]] = key
    reverts = {}
    alternatives = {"legacyExecute": "legacyECDSARotate", "register": "legacyMLDSAGuardian",
                    "hybridExecute": "hybridECDSAGuardian"}
    for label, entry in fixture["accounts"].items():
        for name in entry["journey"]:
            run_case(anvil, label, name, entry, keys)
            if name in alternatives:
                checkpoint = anvil.rpc("evm_snapshot")
                run_case(anvil, label, alternatives[name], entry, keys, branch=True)
                assert anvil.rpc("evm_revert", checkpoint)
            inspect_failures(anvil, label, entry, name, reverts)
        accounts[label]["finalState"] = snapshot(anvil, entry["address"], raw=True)
    return {
        "toolVersion": anvil.rpc("web3_clientVersion"), "chainId": CHAIN_ID, "hardfork": "prague",
        "blockGasLimit": BLOCK_LIMIT, "txGasCap": TX_LIMIT, "entryPointFixture": mounted,
        "accountStorageWritesViaRpc": 0, "snapshotBenchmarks": list(alternatives.values()),
        "fixtureSha256": sha256(VECTORS), "accounts": accounts, "keyFactory": factory, "validator": validator,
        "precomputations": keys, "transactions": anvil.transactions, "ethCallReverts": reverts,
    }


def grade(value, green, yellow):
    return "green" if value <= green else "yellow" if value <= yellow else "red"


def forge_frames():
    result = {}
    for version in ("1.5.1", "1.10.1"):
        log = ARCHIVE / f"foundry-audit-{version}.log.txt"
        result[version] = {}
        for case, stage, gas in re.findall(r"^  ([AB]\.\w+) (validate|execute): (\d+)$",
                                          log.read_text(encoding="utf-8"), re.MULTILINE):
            result[version].setdefault(case, {})[stage] = int(gas)
    return result


def verdict(live):
    foundry = forge_frames()
    records = {}
    rotation = {}
    lights = ("green", "yellow", "red")
    for label, tx in live["transactions"].items():
        if "userOpSuccess" not in tx:
            continue
        validation_gas = tx["callTracer"]["validate"]["gasUsed"]
        recommended = (6 * validation_gas + 4) // 5 + 100_000
        gas_limit = tx["gasLimit"]
        dual = tx["policyMode"] != LEGACY and tx["calldataSplit"]["managementMaterialAndPoP"]["popBytes"] == 2420
        axis1 = max(grade(validation_gas, 3_500_000, 5_000_000), grade(recommended, 5_000_000, 8_000_000),
                    key=lights.index)
        axis2 = None if dual else grade(gas_limit, 5_500_000, BUILDER_CAP)
        axis3 = grade(gas_limit, SELECTION_TARGET, BUILDER_CAP) if dual else None
        judgement = max(filter(None, (axis1, axis2, axis3)), key=lights.index)
        frames_by_version = {version: values[label] for version, values in foundry.items()}
        assert all(set(row) == {"validate", "execute"} for row in frames_by_version.values()), label
        records[label] = {
            "policyMode": tx["policyMode"], "operation": tx["operation"], "anvilCallTracer": tx["callTracer"],
            "forgeStandaloneFrames": frames_by_version, "verificationGasLimitRecommended": recommended,
            "receiptGasUsed": tx["gasUsed"], "ethEstimateGas": tx["estimatedGas"], "outerGasLimit": gas_limit,
            "signedLimits": tx["signedLimits"], "calldata": tx["calldataSplit"],
            "axis1": axis1, "axis2": axis2, "axis3": axis3, "judgement": judgement,
            "aboveDefaultSelectionGas": max(0, gas_limit - SELECTION_TARGET),
        }
        if "MLDSARotate" in label:
            rotation[label] = {
                "actual": tx["gasUsed"], "outer": gas_limit,
                "actualInsidePhase5Estimate": 5_900_000 <= tx["gasUsed"] <= 6_200_000,
                "outerInsidePhase5Estimate": 7_500_000 <= gas_limit <= 8_500_000,
                "actualDeltaFromEstimateLow": tx["gasUsed"] - 5_900_000,
                "outerDeltaFromEstimateLow": gas_limit - 7_500_000,
            }
    peak_outer = max(row["outerGasLimit"] for row in records.values())
    builder_changes = subprocess.check_output(["git", "diff", "e719e5a", "--", "bundler/"], cwd=ROOT)
    assert not builder_changes
    summary = {
        "axis1": max((row["axis1"] for row in records.values()), key=lights.index),
        "axis2": max((row["axis2"] for row in records.values() if row["axis2"]), key=lights.index),
        "axis3": max((row["axis3"] for row in records.values() if row["axis3"]), key=lights.index),
        "maxValidationGas": max(row["anvilCallTracer"]["validate"]["gasUsed"] for row in records.values()),
        "maxRecommendedVerificationGas": max(row["verificationGasLimitRecommended"] for row in records.values()),
        "maxOuterGas": peak_outer, "minimumMeasuredBuilderRatio": peak_outer / TX_LIMIT,
        "defaultBuilderRatio": 0.5, "builderConfigurationChanged": False,
        "recommendation": ("Retain 0.5 for Phase 7 and verify against the real Bundler tracer." if peak_outer <= SELECTION_TARGET
                           else f"Phase 7 needs at least {peak_outer} gas of selection budget for the measured maximum "
                                f"({peak_outer / TX_LIMIT:.6f} of the EIP-7825 cap). Verify with the real Bundler tracer."),
    }
    summary["overall"] = max((summary["axis1"], summary["axis2"], summary["axis3"]), key=lights.index)
    return {
        "authoritative": live["toolVersion"] + " callTracer validation and execution frames",
        "forgeMeasurement": "Cold standalone validation and execution frames, separated by Foundry version",
        "caps": {"verificationDefault": 5_000_000, "verificationADR009": 8_000_000,
                 "selectionTarget": SELECTION_TARGET, "builderHardCap": BUILDER_CAP, "transactionCap": TX_LIMIT},
        "records": records, "summary": summary,
        "rotationVersusPhase5": {"actualEstimate": [5_900_000, 6_200_000], "outerEstimate": [7_500_000, 8_500_000],
                                "measurements": rotation},
    }


def main():
    use_pinned_tools()
    subprocess.run(["forge", "script", "script/ExportEntryPointFixture.s.sol:ExportEntryPointFixture"],
                   check=True, cwd=CONTRACTS, stdout=subprocess.DEVNULL)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    anvil = Anvil(port)
    command = ["anvil", "--host", "127.0.0.1", "--port", str(port), "--hardfork", "prague",
               "--gas-limit", str(BLOCK_LIMIT), "--chain-id", str(CHAIN_ID), "--timestamp", "1796342400"]
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=CONTRACTS) as process:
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
            live = replay(anvil, json.loads(VECTORS.read_bytes()))
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=15)
    write_json(ARCHIVE / "anvil-live.json", live)
    write_json(ARCHIVE / "gas-verdict.json", verdict(live))
    print(f"{len(live['transactions'])} capped receipts and {len(live['ethCallReverts'])} exact eth_call reverts")


if __name__ == "__main__":
    main()
