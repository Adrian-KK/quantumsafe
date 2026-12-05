"""Archive Phase 6 static runtime checks with the Phase 5 opcode rules."""

import hashlib
import json

import phase5_disassembly
from phase6_vectors import ARCHIVE, CONTRACTS, use_pinned_tools, write_json


def bytecode(name):
    artifact = json.loads((CONTRACTS / "out" / f"{name}.sol" / f"{name}.json").read_bytes())
    result = {}
    for name, field in (("creation", "bytecode"), ("runtime", "deployedBytecode")):
        code = bytes.fromhex(artifact[field]["object"][2:])
        result[f"{name}Bytes"] = len(code)
        result[f"{name}Sha256"] = hashlib.sha256(code).hexdigest()
    return result


def check():
    use_pinned_tools()
    phase5_disassembly.EVIDENCE = ARCHIVE
    result = {name: phase5_disassembly.check(name) for name in ("QuantumSafeAccount", "MLDSAValidator")}
    result["bytecode"] = bytecodes = {
        name: bytecode(name) for name in ("QuantumSafeAccount", "AccountFactory", "MLDSAValidator")
    }
    baseline = json.loads((ARCHIVE / "preflight.json").read_bytes())["bytecode"]["MLDSAValidator"]
    assert bytecodes["MLDSAValidator"] == baseline
    result["validatorByteIdenticalToPhase5"] = True
    for name in ("QuantumSafeAccount", "AccountFactory"):
        size = bytecodes[name]["runtimeBytes"]
        assert size < 24_576, (name, size)
        bytecodes[name]["eip170HeadroomBytes"] = 24_576 - size
    result["castVersion"] = phase5_disassembly.cast("--version").splitlines()[0]
    result["scope"] = "Full runtime templates. Runtime validation frames are checked in Phase6ValidationAudit.t.sol."
    write_json(ARCHIVE / "disassembly-check.json", result)
    print("Static opcode checks, EIP-170 runtime sizes and Phase 5 validator bytecode identity verified")


if __name__ == "__main__":
    check()
