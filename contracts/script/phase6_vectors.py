"""Export public Phase 6 fixtures from a single temporary, loopback Rust signer."""

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import tempfile
from pathlib import Path

from phase5_anvil import abi_bytes
from phase4_vectors import CHAIN_ID, CONTRACTS, ENTRY_POINT, FIXTURES, OWNER, account_address, cast, post
from phase5_vectors import RECIPIENT, ZERO, abi, envelope, key_id_for, packed, route, user_op_hash

ROOT = CONTRACTS.parent
VECTORS = FIXTURES / "phase6-migration.json"
TOOLS = CONTRACTS / "lib" / "phase4-tools"
DOMAINS = ("UserOp", "Register", "Migrate", "Rotate", "GuardianConfig")
KEYS = ("key1", "key2", "key3", "g0", "g1", "g2", "g3")
EXECUTE, REGISTER, MIGRATE, ROTATE, GUARDIAN = range(5)
LEGACY, HYBRID, PQ = 1, 2, 3
ECDSA, MLDSA = 1, 0x101


def use_pinned_tools():
    if (TOOLS / "cast.exe").is_file():
        os.environ["PATH"] = str(TOOLS) + os.pathsep + os.environ["PATH"]


def write_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8", newline="\n")
    temporary.replace(path)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def word(value, width=32):
    return "0x" + value.to_bytes(width, "big").hex()


def domain(operation, pop=False):
    label = f"QuantumSafe.{DOMAINS[operation]}.v1"
    return cast("keccak", label + (".PoP" if pop else ""))


def ecdsa_sign(key, digest):
    return cast("wallet", "sign", "--no-hash", "--private-key", key, digest)


def solidity_digests(account, calldata, user_hash):
    output = subprocess.check_output([
        "forge", "script", "script/ExportPhase6Signatures.s.sol:ExportPhase6Signatures",
        "--sig", "run(address,bytes,bytes32)", account, calldata, user_hash, "--color", "never", "-vv",
    ], cwd=CONTRACTS, text=True, encoding="utf-8", errors="replace")
    [actual] = re.findall(r"^\s+0x([0-9a-f]{128})\s*$", output, re.MULTILINE)
    return actual[:64], actual[64:]


def ecdsa_keys():
    # Reuse the public Anvil test identity used to derive the fixture account addresses.
    source = (CONTRACTS / "test" / "helpers" / "AnvilTestKeys.sol").read_text(encoding="utf-8")
    result = {"owner1": re.search(r"\bFIRST = (0x[0-9a-f]{64});", source)[1]}
    for label in ("owner2", "guardian", "guardianAlt"):
        result[label] = cast("keccak", f"QuantumSafe Phase 6 public test-only {label}")
    return result


class Signer:
    def __init__(self, host, token):
        self.host, self.token = host, token
        self.keys = {label: post(host, token, "/v1/keys", {}) for label in KEYS}
        self.ecdsa = ecdsa_keys()
        self.actors = {label: cast("wallet", "address", "--private-key", key)
                       for label, key in self.ecdsa.items()}
        assert self.actors["owner1"].lower() == OWNER.lower()

    def ml_sign(self, label, endpoint, request, digest):
        key = self.keys[label]
        result = post(self.host, self.token, f"/v1/sign/{endpoint}", {
            "keyHandle": key["keyHandle"], "request": request,
        })
        assert "0x" + result["digest"] == digest, (endpoint, label)
        assert post(self.host, self.token, "/v1/verify", {
            "publicKey": key["publicKey"], "message": result["digest"], "signature": result["signature"],
        })["valid"]
        return "0x" + result["signature"]

    def material(self, label):
        if label in self.actors:
            material = self.actors[label].lower()
            return ECDSA, material, cast("keccak", material)
        key = self.keys[label]
        return MLDSA, "0x" + key["publicKey"], "0x" + key["pkHash"]

    def public_keys(self):
        return {label: {"material": material, "pkHash": key_hash, "algorithm": algorithm}
                for label in (*KEYS, *self.actors)
                for algorithm, material, key_hash in (self.material(label),)}


class Journey:
    def __init__(self, signer, storage_mode):
        self.signer = signer
        self.account, self.salt = account_address(storage_mode)
        self.key_id = key_id_for(self.account, self.salt)
        self.common = {"chainId": word(CHAIN_ID)[2:], "account": self.account[2:].lower()}
        self.mode, self.nonce, self.epoch = LEGACY, 0, 1
        self.key_version, self.guardian_version = 0, 0
        self.owner, self.active = "owner1", None
        self.cases, self.order = {}, []
        self.comparisons = []

    def pop(self, operation, label, key_id, version, epoch=None, domain_operation=None):
        epoch = self.epoch if epoch is None else epoch
        op = operation if domain_operation is None else domain_operation
        algorithm, material, key_hash = self.signer.material(label)
        digest = cast("keccak", abi("(bytes32,uint256,address,bytes32,bytes32,uint64,uint64)",
                                    domain(op, True), CHAIN_ID, self.account, key_hash, key_id, version, epoch))
        if algorithm == ECDSA:
            proof = ecdsa_sign(self.signer.ecdsa[label], digest)
        else:
            proof = self.signer.ml_sign(label, "pop", {
                **self.common, "operation": op, "pkHash": key_hash[2:], "targetKeyId": key_id[2:],
                "targetKeyVersion": word(version, 8)[2:], "policyEpoch": word(epoch, 8)[2:],
            }, digest)
        return material, key_hash, proof, digest

    def add(self, name, operation, payload, *, pop=ZERO, material_bytes=0, pop_bytes=0,
            nonce=None, epoch=None, owner=None, active=None, expected="success", main=True):
        nonce = self.nonce if nonce is None else nonce
        epoch = self.epoch if epoch is None else epoch
        owner = self.owner if owner is None else owner
        active = self.active if active is None else active
        mode = self.mode
        key_id = ZERO if mode == LEGACY else self.key_id
        validation = 500_000 if mode == LEGACY else 3_500_000
        execution = 4_500_000 if pop_bytes == 2420 else 250_000
        pre_verification = 160_000 if pop_bytes == 2420 else 100_000
        calldata = route(operation, mode, key_id, epoch, payload)
        op = packed(self.account, nonce, calldata, validation, execution, pre_verification)
        op_hash = user_op_hash(op)
        digest = cast("keccak", abi(
            "(bytes32,uint256,address,address,bytes32,uint8,uint8,bytes32,uint64,uint48,uint48)",
            domain(operation), CHAIN_ID, self.account, ENTRY_POINT, op_hash, 1, mode, key_id, epoch, 0, 0,
        ))
        ecdsa = "" if mode == PQ else ecdsa_sign(self.signer.ecdsa[owner], digest)[2:]
        mldsa = ""
        if mode != LEGACY:
            mldsa = self.signer.ml_sign(active, "userop", {
                **self.common, "operation": operation, "entryPoint": ENTRY_POINT[2:].lower(),
                "userOpHash": op_hash[2:], "version": 1, "mode": mode, "keyId": key_id[2:],
                "policyEpoch": word(epoch, 8)[2:], "validAfter": 0, "validUntil": 0,
            }, digest)[2:]
        signature = envelope((mode, key_id, epoch, 0, 0), ecdsa, mldsa)
        self.cases[name] = {
            "operation": operation, "mode": mode, "nonce": nonce, "epoch": epoch,
            "keyVersionBefore": self.key_version, "guardianVersionBefore": self.guardian_version,
            "callData": calldata, "signature": signature, "userOpHash": op_hash,
            "signingDigest": digest, "popDigest": pop, "materialBytes": material_bytes, "popBytes": pop_bytes,
            "verificationGas": validation, "callGas": execution, "preVerificationGas": pre_verification,
            "expected": expected,
        }
        if main:
            self.order.append(name)
            self.nonce += 1
            if operation != EXECUTE:
                self.epoch += 1
        self.comparisons.append((name, mode, pop, digest, calldata, op_hash))

    def execute(self, name, **options):
        self.add(name, EXECUTE, abi("(address,uint256,bytes)", RECIPIENT, 1, "0x"), **options)

    def register(self):
        material, key_hash, proof, digest = self.pop(REGISTER, "key1", self.key_id, 0)
        self.add("register", REGISTER, abi("(bytes32,uint64,uint16,bytes32,bytes,bytes)",
                                         self.key_id, 0, MLDSA, key_hash, material, proof),
                 pop=digest, material_bytes=1312, pop_bytes=2420)
        self.active, self.key_version = "key1", 1

    def migrate(self, name, *, main=True, malformed_proof=None, version=None, **options):
        version = self.key_version if version is None else version
        key_hash = self.signer.material(self.active)[2]
        proof, digest = "0x", ZERO
        if self.mode == LEGACY:
            _, _, proof, digest = self.pop(MIGRATE, self.active, self.key_id, version)
            if malformed_proof == "epoch":
                proof = self.pop(MIGRATE, self.active, self.key_id, version, epoch=self.epoch - 1)[2]
            elif malformed_proof == "domain":
                proof = self.pop(REGISTER, self.active, self.key_id, version)[2]
        self.add(name, MIGRATE, abi("(uint8,uint8,bytes32,uint64,bytes32,uint64,bytes)",
                                    self.mode, self.mode + 1, self.key_id, version, key_hash,
                                    self.guardian_version, proof),
                 pop=digest, pop_bytes=(len(proof) - 2) // 2, main=main, **options)
        if main:
            self.mode += 1

    def rotate(self, name, label, *, main=True, **options):
        algorithm = self.signer.material(label)[0]
        slot = 1 if algorithm == ECDSA else 2
        material, key_hash, proof, digest = self.pop(
            ROTATE, label, ZERO if slot == 1 else self.key_id, self.key_version,
        )
        current_hash = self.signer.material(self.owner if slot == 1 else self.active)[2]
        self.add(name, ROTATE, abi("(uint8,bytes32,uint64,uint16,bytes32,bytes,bytes)",
                                   slot, current_hash, self.key_version, algorithm, key_hash, material, proof),
                 pop=digest, material_bytes=(len(material) - 2) // 2, pop_bytes=(len(proof) - 2) // 2,
                 main=main, **options)
        if main and slot == 1:
            self.owner = label
        if main and slot == 2:
            self.active = label
            self.key_version += 1

    def guardian(self, name, index, label, *, main=True):
        algorithm = self.signer.material(label)[0]
        material, key_hash, proof, digest = self.pop(GUARDIAN, label, word(index), self.guardian_version)
        self.add(name, GUARDIAN, abi("(uint64,uint8,uint16,bytes32,bytes,bytes)", self.guardian_version,
                                     index, algorithm, key_hash, material, proof),
                 pop=digest, material_bytes=(len(material) - 2) // 2, pop_bytes=(len(proof) - 2) // 2, main=main)
        if main:
            self.guardian_version += 1

    def journey(self):
        self.execute("legacyExecute")
        self.rotate("legacyECDSARotate", "owner2", main=False)
        self.execute("legacyNewOwner", nonce=2, epoch=2, owner="owner2", main=False)
        self.register()
        self.guardian("legacyMLDSAGuardian", 2, "g2", main=False)
        self.guardian("legacyGuardian", 2, "guardian")
        self.execute("legacyRaceExecute", nonce=self.nonce + 1, main=False, expected="PolicySnapshotMismatch")
        self.execute("legacyNextEpoch", nonce=self.nonce + 1, epoch=self.epoch + 1,
                     main=False, expected="PolicySnapshotMismatch")
        self.migrate("migrateWrongVersion", main=False, version=2, expected="MigrationTargetMismatch")
        self.migrate("migrateWrongPoPEpoch", main=False, malformed_proof="epoch", expected="InvalidProofOfPossession")
        self.migrate("migrateWrongPoPDomain", main=False, malformed_proof="domain", expected="InvalidProofOfPossession")
        self.migrate("legacyToHybrid")
        self.execute("hybridExecute")
        self.migrate("pqGuardiansMissing", main=False, expected="PQGuardiansNotReady")
        self.guardian("hybridECDSAGuardian", 2, "guardianAlt", main=False)
        self.rotate("hybridECDSARotate", "owner2")
        self.execute("hybridOldOwner", owner="owner1", main=False, expected="AA24 signature error")
        self.execute("hybridNewOwner")
        self.guardian("hybridGuardian0", 0, "g0")
        self.guardian("hybridGuardian1", 1, "g1")
        self.migrate("pqGuardiansNotReady", main=False, expected="PQGuardiansNotReady")
        self.migrate("guardianRaceMigrate", nonce=self.nonce + 1, main=False, expected="PolicySnapshotMismatch")
        self.guardian("hybridGuardian2", 2, "g2")
        self.execute("rotationRaceExecute", nonce=self.nonce + 1, main=False, expected="PolicySnapshotMismatch")
        self.rotate("competingRotation", "key3", nonce=self.nonce + 1, main=False, expected="PolicySnapshotMismatch")
        self.rotate("hybridMLDSARotate", "key2")
        self.execute("hybridOldKey", active="key1", main=False, expected="AA24 signature error")
        self.execute("hybridNewKey")
        self.execute("hybridRaceExecute", nonce=self.nonce + 1, main=False, expected="PolicySnapshotMismatch")
        self.migrate("hybridToPQ")
        self.execute("pqExecute")
        self.rotate("pqMLDSARotate", "key3")
        self.execute("pqOldKey", active="key2", main=False, expected="AA24 signature error")
        self.execute("pqNewKey")
        self.guardian("pqECDSAGuardian", 0, "guardian", main=False)
        self.cases["pqECDSAGuardian"]["expected"] = "PQGuardianRequired"
        self.guardian("pqGuardian", 0, "g3")
        return {"address": self.account, "salt": self.salt, "keyId": self.key_id,
                "journey": self.order, "cases": self.cases}

    def compare_solidity(self):
        stats = {"authorization": 0, "pop": 0, "legacyAuthorizationPreimages": 0,
                 "authorizationOperations": set(), "popOperations": set()}
        for name, mode, pop, digest, calldata, user_hash in self.comparisons:
            assert solidity_digests(self.account, calldata, user_hash) == (digest[2:], pop[2:]), name
            operation = self.cases[name]["operation"]
            if mode == LEGACY:
                stats["legacyAuthorizationPreimages"] += 1
            else:
                stats["authorization"] += 1
                stats["authorizationOperations"].add(operation)
            if pop != ZERO and self.cases[name]["popBytes"] == 2420:
                stats["pop"] += 1
                stats["popOperations"].add(operation)
        return {key: sorted(value) if isinstance(value, set) else value for key, value in stats.items()}


def verify_wrong_pop_contexts(fixture, binary):
    """Reconcile the deliberately stale-epoch and wrong-domain Rust proofs with their original domains."""
    key = fixture["keys"]["key1"]
    result = {}
    for label, account in fixture["accounts"].items():
        checks = {}
        for name, operation in (("migrateWrongPoPEpoch", MIGRATE), ("migrateWrongPoPDomain", REGISTER)):
            case = account["cases"][name]
            epoch = case["epoch"]
            original_payload = abi_bytes(bytes.fromhex(case["callData"][10:]), 4)
            proof = abi_bytes(original_payload, 6).hex()
            if operation == MIGRATE:
                payload = "0x" + original_payload.hex()
                epoch -= 1
            else:
                payload = abi("(bytes32,uint64,uint16,bytes32,bytes,bytes)", account["keyId"],
                              case["keyVersionBefore"], MLDSA, key["pkHash"], key["material"], "0x" + proof)
            calldata = route(operation, LEGACY, ZERO, epoch, payload)
            _, digest = solidity_digests(account["address"], calldata, case["userOpHash"])
            expected = cast("keccak", abi("(bytes32,uint256,address,bytes32,bytes32,uint64,uint64)",
                                         domain(operation, True), CHAIN_ID, account["address"], key["pkHash"],
                                         account["keyId"], case["keyVersionBefore"], epoch))
            assert digest == expected[2:] and digest != case["popDigest"][2:], name
            verification = json.dumps({"publicKey": key["material"][2:], "message": digest, "signature": proof})
            response = subprocess.check_output([str(binary), "verify"], input=verification, text=True)
            assert json.loads(response)["valid"], name
            checks[name] = {"operation": operation, "epoch": epoch, "digest": "0x" + digest}
        result[label] = checks
    return result


def export(binary):
    use_pinned_tools()
    with tempfile.TemporaryDirectory(prefix="phase6-cont-signer-") as directory:
        storage = Path(directory) / "keys"
        with subprocess.Popen(
            [str(binary), "serve", str(storage), "0", "900"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        ) as daemon:
            try:
                daemon.stdin.write(secrets.token_urlsafe(32) + "\n")
                daemon.stdin.flush()
                host = json.loads(daemon.stdout.readline())["listening"]
                if not host.startswith("127.0.0.1:"):
                    raise RuntimeError("The test signer must listen on IPv4 loopback")
                signer = Signer(host, (storage / "session.token").read_text(encoding="ascii"))
                journeys = {label: Journey(signer, i) for i, label in enumerate("AB")}
                fixture = {"chainId": CHAIN_ID, "entryPoint": ENTRY_POINT, "recipient": RECIPIENT,
                           "keys": signer.public_keys(),
                           "accounts": {label: journey.journey() for label, journey in journeys.items()}}
            finally:
                if daemon.poll() is None:
                    daemon.stdin.write("shutdown\n")
                    daemon.stdin.flush()
                    if daemon.wait(timeout=15) != 0:
                        raise RuntimeError("Test signer failed to shut down")
    comparisons = {label: journey.compare_solidity() for label, journey in journeys.items()}
    for case in comparisons.values():
        assert case["authorizationOperations"] == [0, 2, 3, 4] and case["popOperations"] == [1, 2, 3, 4]
    alternate_contexts = verify_wrong_pop_contexts(fixture, binary)
    write_json(VECTORS, fixture)
    # The Phase 6 archive describes historical bytecode. Keep fresh CREATE2 provenance beside the vectors.
    provenance_file = FIXTURES / "migration-provenance.json"
    artifact = CONTRACTS / "out" / "QuantumSafeAccount.sol" / "QuantumSafeAccount.json"
    creation = bytes.fromhex(json.loads(artifact.read_bytes())["bytecode"]["object"][2:])
    provenance = {"accountCreationSha256": hashlib.sha256(creation).hexdigest(), "fixtures": {}}
    for path in (FIXTURES / "phase4-pop.json", FIXTURES / "phase5-userops.json"):
        provenance["fixtures"][path.relative_to(ROOT).as_posix()] = {
            "sha256": sha256(path), "vectors": len(json.loads(path.read_bytes())), "publicFieldsOnly": True,
        }
    provenance["fixtures"][VECTORS.relative_to(ROOT).as_posix()] = {
        "status": "generated", "sha256": sha256(VECTORS),
        "vectors": sum(len(journey.cases) for journey in journeys.values()), "publicFieldsOnly": True,
    }
    provenance["phase6RustSolidityDigestComparisons"] = comparisons
    provenance["phase6AlternatePoPContexts"] = alternate_contexts
    provenance["phase6Signer"] = "One temporary Rust daemon on IPv4 loopback. Seven ephemeral ML-DSA-44 keys."
    write_json(provenance_file, provenance)
    print(f"Exported {provenance['fixtures'][VECTORS.relative_to(ROOT).as_posix()]['vectors']} cases, "
          f"SHA-256 {sha256(VECTORS)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("signer", type=Path, help="Path to the locked quantumsafe-mldsa build")
    export(parser.parse_args().signer.resolve())
