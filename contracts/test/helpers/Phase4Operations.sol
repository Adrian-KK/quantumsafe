// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {ManagementCodec as Management} from "../../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../../src/codec/SignatureEnvelopeCodec.sol";
import {AnvilTestKeys} from "./AnvilTestKeys.sol";
import {LegacyUserOp as Ops} from "./LegacyUserOp.sol";
import {MLDSAFixtures as Fixtures} from "./MLDSAFixtures.sol";

library Phase4Operations {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    // Public Anvil default account #0, explicitly for local tests.
    address internal constant OWNER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
    bytes32 internal constant SALT = keccak256("QuantumSafe Phase 4 test account");
    uint256 internal constant CHAIN_ID = 31337;
    uint256 internal constant REGISTRATION_CALL_GAS = 4_500_000;
    uint256 internal constant REGISTRATION_VERIFICATION_GAS = 500_000;
    uint256 internal constant REGISTRATION_PRE_VERIFICATION_GAS = 100_000;

    struct Proof {
        bytes pk;
        bytes32 digest;
        bytes signature;
    }

    function proof(string memory name) internal view returns (Proof memory p) {
        string memory json = VM.readFile("./test/fixtures/phase4-pop.json");
        string memory path = string.concat(".", name);
        assert(VM.parseJsonBool(json, string.concat(path, ".expected")));
        p.pk = Fixtures.hexField(json, string.concat(path, ".pk"));
        p.digest = bytes32(Fixtures.hexField(json, string.concat(path, ".msg")));
        p.signature = Fixtures.hexField(json, string.concat(path, ".sig"));
    }

    function registerOp(
        IEntryPoint ep,
        address account,
        uint256 nonce,
        uint64 epoch,
        Management.RegisterPayload memory registration
    ) internal view returns (PackedUserOperation memory op) {
        op = Ops.make(account, nonce, address(0), 0, "");
        op.accountGasLimits = bytes32((REGISTRATION_VERIFICATION_GAS << 128) | REGISTRATION_CALL_GAS);
        op.preVerificationGas = REGISTRATION_PRE_VERIFICATION_GAS;
        op.callData = Ops.route(Management.REGISTER, 1, bytes32(0), epoch, encode(registration));
        op.signature = sign(ep, op, Management.REGISTER, epoch);
    }

    function encode(Management.RegisterPayload memory p) internal pure returns (bytes memory) {
        return abi.encode(
            p.candidateKeyId, p.expectedCandidateVersion, p.newAlgorithm, p.newKeyHash, p.newPublicKey, p.newKeyPoP
        );
    }

    function payload(address account, uint64 version, Proof memory p)
        internal
        pure
        returns (Management.RegisterPayload memory)
    {
        return Management.RegisterPayload(
            keccak256(abi.encode(account, SALT)), version, Management.MLDSA_44, keccak256(p.pk), p.pk, p.signature
        );
    }

    function sign(IEntryPoint ep, PackedUserOperation memory op, uint8 operation, uint64 epoch)
        internal
        view
        returns (bytes memory)
    {
        Signature.Envelope memory env = Ops.envelope(0, 0);
        env.policyEpoch = epoch;
        bytes32 digest = Signature.signingDigest(
            Management.domain(operation), block.chainid, op.sender, address(ep), ep.getUserOpHash(op), env
        );
        (uint8 v, bytes32 r, bytes32 s) = VM.sign(AnvilTestKeys.FIRST, digest);
        env.ecdsaSignature = abi.encodePacked(r, s, v);
        return abi.encode(env);
    }
}
