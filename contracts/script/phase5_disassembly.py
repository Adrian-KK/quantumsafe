"""Record static opcode checks for the compiled account and adapter runtimes."""

import gzip
import hashlib
import json
import re
from collections import Counter

from phase4_vectors import CONTRACTS, cast

EVIDENCE = CONTRACTS.parent / "docs" / "archive" / "phase5"
ENVIRONMENT = {
    "BALANCE", "ORIGIN", "GASPRICE", "BLOCKHASH", "COINBASE", "TIMESTAMP", "NUMBER", "DIFFICULTY",
    "PREVRANDAO", "GASLIMIT", "SELFBALANCE", "BASEFEE", "BLOBHASH", "BLOBBASEFEE", "SLOTNUM",
    "TLOAD", "TSTORE", "SETCODEFROM", "CREATE", "CREATE2", "SELFDESTRUCT",
}
CALLS = {"CALL", "CALLCODE", "DELEGATECALL", "STATICCALL"}
REPORTED = CALLS | {"EXTCODESIZE", "EXTCODEHASH", "EXTCODECOPY", "SLOAD", "SSTORE", "GAS", "INVALID"}


def check(name):
    artifact = CONTRACTS / "out" / f"{name}.sol" / f"{name}.json"
    bytecode = json.loads(artifact.read_bytes())["deployedBytecode"]["object"]
    disassembly = cast("disassemble", bytecode) + "\n"
    instructions = re.findall(r"^([0-9a-f]+):\s+(\w+)", disassembly, re.MULTILINE)
    assert len(instructions) == len(disassembly.splitlines())
    counts = Counter(op for _, op in instructions)
    forbidden = {op: counts[op] for op in sorted(ENVIRONMENT)}
    assert not any(forbidden.values()), forbidden
    gas_sites = [{"pc": int(pc, 16), "next": instructions[i + 1][1]}
                 for i, (pc, op) in enumerate(instructions) if op == "GAS"]
    assert all(site["next"] in CALLS for site in gas_sites), gas_sites
    if name == "MLDSAValidator":
        assert not any(counts[op] for op in CALLS | {"SLOAD", "SSTORE", "GAS"})

    data = disassembly.encode("utf-8")
    filename = f"{name}.disasm.txt.gz"
    (EVIDENCE / filename).write_bytes(gzip.compress(data, mtime=0))
    return {
        "bytes": len(bytes.fromhex(bytecode[2:])),
        "runtimeTemplateSha256": hashlib.sha256(bytes.fromhex(bytecode[2:])).hexdigest(),
        "instructionCount": len(instructions),
        "disassembly": filename,
        "disassemblySha256": hashlib.sha256(data).hexdigest(),
        "forbiddenOpcodeCounts": forbidden,
        "otherOpcodeCounts": {op: counts[op] for op in sorted(REPORTED)},
        "gasSites": gas_sites,
    }


if __name__ == "__main__":
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    result = {name: check(name) for name in ("QuantumSafeAccount", "MLDSAValidator")}
    result["castVersion"] = cast("--version").splitlines()[0]
    result["scope"] = "Entire runtime templates. Per-mode validation opcode and storage assertions use Foundry traces."
    (EVIDENCE / "disassembly-check.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
