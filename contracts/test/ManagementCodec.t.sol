// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {IAccountExecute} from "@account-abstraction/interfaces/IAccountExecute.sol";
import {CanonicalABI as ABI} from "../src/codec/CanonicalABI.sol";
import {ManagementCodec as Codec} from "../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../src/codec/SignatureEnvelopeCodec.sol";

contract ManagementCodecTest is Test {
    uint64 private constant EPOCH = 44;
    uint64 private constant VERSION = 17;
    uint256 private constant CHAIN_ID = 31337;
    address private constant ACCOUNT = address(0x9999);
    bytes32 private constant ID = keccak256("candidate id");
    bytes32 private constant PRIOR_HASH = keccak256("current hash");

    function decodePoP(bytes calldata callData) external pure returns (bytes32 digest, bytes memory pop) {
        (Codec.Header memory header, bytes calldata payload) = Codec.decodeHeader(callData);
        digest = Codec.managementPopDigest(header, payload, CHAIN_ID, ACCOUNT);
        if (header.operation == 1) pop = Codec.decodeRegister(payload).newKeyPoP;
        if (header.operation == 2) pop = Codec.decodeMigrate(payload).newKeyPoP;
        if (header.operation == 3) pop = Codec.decodeRotate(payload).newKeyPoP;
        if (header.operation == 4) pop = Codec.decodeGuardian(payload).newKeyPoP;
    }

    function decodeMigration(bytes calldata payload) external pure returns (Codec.MigratePayload memory) {
        return Codec.decodeMigrate(payload);
    }

    function decodeExecution(bytes calldata callData) external pure returns (address, uint256, bytes memory) {
        (, bytes calldata payload) = Codec.decodeHeader(callData);
        return Codec.decodeExecution(payload);
    }

    function testOperationDomains() public pure {
        assertEq(Codec.domain(0), keccak256("QuantumSafe.UserOp.v1"));
        assertEq(Codec.domain(1), keccak256("QuantumSafe.Register.v1"));
        assertEq(Codec.domain(2), keccak256("QuantumSafe.Migrate.v1"));
        assertEq(Codec.domain(3), keccak256("QuantumSafe.Rotate.v1"));
        assertEq(Codec.domain(4), keccak256("QuantumSafe.GuardianConfig.v1"));
    }

    function decodeCancel(bytes calldata data) external pure returns (bytes32, uint64) {
        (, bytes calldata payload) = Codec.decodeHeader(data);
        return Codec.decodeRecoveryCancel(payload);
    }

    function testRecoveryCancelDomainAndCanonicalPayload() public {
        assertEq(Codec.domain(5), keccak256("QuantumSafe.RecoveryCancel.v1"));
        bytes memory data = _operation(5, 3, abi.encode(ID, VERSION));
        (bytes32 digest, uint64 nonce) = this.decodeCancel(data);
        assertEq(digest, ID);
        assertEq(nonce, VERSION);
        vm.expectRevert(Codec.NoIndependentPoP.selector);
        this.decodePoP(data);
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodeCancel(_operation(5, 3, abi.encode(ID, uint256(1) << 64)));
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodeCancel(_operation(5, 3, abi.encode(ID, VERSION, 0)));
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodeCancel(_operation(5, 3, abi.encode(ID)));
    }

    function testRegisterAndMigratePoP() public view {
        bytes memory pk = _material(1312);
        bytes memory pop = _material(2420);
        bytes32 pkHash = keccak256(pk);
        _assertPoP(
            1,
            1,
            abi.encode(ID, uint64(0), uint16(0x0101), pkHash, pk, pop),
            pop,
            "QuantumSafe.Register.v1.PoP",
            pkHash,
            ID,
            0,
            4196
        );
        _assertPoP(
            2,
            1,
            abi.encode(uint8(1), uint8(2), ID, VERSION, pkHash, uint64(0), pop),
            pop,
            "QuantumSafe.Migrate.v1.PoP",
            pkHash,
            ID,
            VERSION,
            2884
        );
    }

    function testHybridToPQHasNoIndependentPoP() public {
        bytes memory payload = abi.encode(uint8(2), uint8(3), ID, VERSION, PRIOR_HASH, uint64(12), bytes(""));
        Codec.MigratePayload memory p = this.decodeMigration(payload);
        assertEq(p.fromMode, 2);
        assertEq(p.toMode, 3);
        assertEq(p.targetKeyId, ID);
        assertEq(p.targetKeyVersion, VERSION);
        assertEq(p.targetKeyHash, PRIOR_HASH);
        assertEq(p.guardianSetVersion, 12);
        assertEq(p.newKeyPoP.length, 0);
        bytes memory callData = _operation(2, 2, payload);
        assertEq(callData.length, 452);
        vm.expectRevert(Codec.NoIndependentPoP.selector);
        this.decodePoP(callData);
        vm.expectRevert(Codec.InvalidManagementPayload.selector);
        this.decodeMigration(abi.encode(uint8(2), uint8(3), ID, VERSION, PRIOR_HASH, uint64(12), new bytes(2420)));
        vm.expectRevert(Codec.InvalidManagementPayload.selector);
        this.decodeMigration(abi.encode(uint8(1), uint8(2), ID, VERSION, PRIOR_HASH, uint64(0), new bytes(2419)));
    }

    function testMLDSARotateAndGuardianPoPAndByteBudget() public view {
        bytes memory pk = _material(1312);
        bytes memory pop = _material(2420);
        bytes32 pkHash = keccak256(pk);
        bytes memory rotate = abi.encode(uint8(2), PRIOR_HASH, VERSION, uint16(0x0101), pkHash, pk, pop);
        _assertPoP(3, 2, rotate, pop, "QuantumSafe.Rotate.v1.PoP", pkHash, ID, VERSION, 4228);
        _assertPoP(
            4,
            2,
            abi.encode(VERSION, uint8(2), uint16(0x0101), pkHash, pk, pop),
            pop,
            "QuantumSafe.GuardianConfig.v1.PoP",
            pkHash,
            bytes32(uint256(2)),
            VERSION,
            4196
        );

        Signature.Envelope memory envelope = Signature.Envelope(1, 2, ID, EPOCH, 0, 0, new bytes(65), pop);
        uint256 signatureLength = abi.encode(envelope).length;
        uint256 materialTail = abi.encode(pk).length - 32;
        uint256 popTail = abi.encode(pop).length - 32;
        assertEq(signatureLength + materialTail + popTail, 6688);
        assertEq(signatureLength + _operation(3, 2, rotate).length, 7108);
    }

    function testECDSARotateAndGuardianPoP() public view {
        bytes memory material = _material(20);
        bytes memory pop = _material(65);
        bytes32 keyHash = keccak256(material);
        _assertPoP(
            3,
            2,
            abi.encode(uint8(1), PRIOR_HASH, VERSION, uint16(1), keyHash, material, pop),
            pop,
            "QuantumSafe.Rotate.v1.PoP",
            keyHash,
            bytes32(0),
            VERSION,
            612
        );
        _assertPoP(
            4,
            2,
            abi.encode(VERSION, uint8(1), uint16(1), keyHash, material, pop),
            pop,
            "QuantumSafe.GuardianConfig.v1.PoP",
            keyHash,
            bytes32(uint256(1)),
            VERSION,
            580
        );
    }

    function testPoPBytesDoNotChangeTheirOwnDigest() public view {
        bytes memory pk = _material(1312);
        bytes memory pop = _material(2420);
        bytes memory a = _operation(1, 1, abi.encode(ID, VERSION, uint16(0x0101), keccak256(pk), pk, pop));
        pop[1] = hex"02";
        bytes memory b = _operation(1, 1, abi.encode(ID, VERSION, uint16(0x0101), keccak256(pk), pk, pop));
        (bytes32 digestA,) = this.decodePoP(a);
        (bytes32 digestB,) = this.decodePoP(b);
        assertEq(digestA, digestB);
        assertNotEq(keccak256(a), keccak256(b));
    }

    function testHeaderAndExecutionRejectDirtyAbi() public {
        bytes memory payload = abi.encode(ACCOUNT, uint256(9), hex"1234");
        bytes memory callData = _operation(0, 1, payload);
        (address to, uint256 value, bytes memory data) = this.decodeExecution(callData);
        assertEq(to, ACCOUNT);
        assertEq(value, 9);
        assertEq(data, hex"1234");

        vm.expectRevert(Codec.InvalidSelector.selector);
        this.decodeExecution(hex"010203");
        vm.expectRevert(abi.encodeWithSelector(Codec.UnknownOperation.selector, uint8(6)));
        this.decodeExecution(_operation(6, 1, payload));
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodeExecution(bytes.concat(callData, hex"00"));

        _writeWord(callData, 132, 161);
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodeExecution(callData);
        _writeWord(payload, 0, uint256(1) << 160);
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodeExecution(_operation(0, 1, payload));
    }

    function testManagementRejectsWrongLengthsAlgorithmOverlapPaddingAndTrailingBytes() public {
        bytes memory pk = _material(1312);
        bytes memory pop = _material(2420);
        bytes32 pkHash = keccak256(pk);
        vm.expectRevert(Codec.InvalidManagementPayload.selector);
        this.decodePoP(_operation(1, 1, abi.encode(ID, VERSION, uint16(1), pkHash, pk, pop)));
        vm.expectRevert(Codec.InvalidManagementPayload.selector);
        this.decodePoP(
            _operation(3, 2, abi.encode(uint8(1), PRIOR_HASH, VERSION, uint16(1), pkHash, pk, new bytes(64)))
        );
        bytes memory good = abi.encode(ID, VERSION, uint16(0x0101), pkHash, pk, pop);
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodePoP(_operation(1, 1, bytes.concat(good, new bytes(32))));
        good[good.length - 1] = hex"01";
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodePoP(_operation(1, 1, good));
        good[good.length - 1] = hex"00";
        _writeWord(good, 160, 192);
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodePoP(_operation(1, 1, good));
    }

    function testFuzzRejectsRegisterTailOffset(uint256 offset) public {
        vm.assume(offset != 192);
        bytes memory payload = abi.encode(ID, VERSION, uint16(0x0101), PRIOR_HASH, new bytes(1312), new bytes(2420));
        _writeWord(payload, 128, offset);
        vm.expectRevert(ABI.NonCanonicalABI.selector);
        this.decodePoP(_operation(1, 1, payload));
    }

    function _assertPoP(
        uint8 op,
        uint8 mode,
        bytes memory payload,
        bytes memory pop,
        string memory domainLabel,
        bytes32 keyHash,
        bytes32 targetKeyId,
        uint64 version,
        uint256 expectedLength
    ) private view {
        bytes memory callData = _operation(op, mode, payload);
        (bytes32 digest, bytes memory decoded) = this.decodePoP(callData);
        bytes memory digestEncoding =
            abi.encode(keccak256(bytes(domainLabel)), CHAIN_ID, ACCOUNT, keyHash, targetKeyId, version, EPOCH);
        assertEq(digestEncoding.length, 224);
        assertEq(digest, keccak256(digestEncoding));
        assertEq(decoded, pop);
        assertEq(callData.length, expectedLength);
    }

    function _operation(uint8 op, uint8 mode, bytes memory payload) private pure returns (bytes memory) {
        return bytes.concat(
            IAccountExecute.executeUserOp.selector, abi.encode(op, mode, mode == 1 ? bytes32(0) : ID, EPOCH, payload)
        );
    }

    function _material(uint256 size) private pure returns (bytes memory data) {
        data = new bytes(size);
        data[0] = hex"01";
        data[size - 1] = hex"ff";
    }

    function _writeWord(bytes memory data, uint256 offset, uint256 value) private pure {
        assembly ("memory-safe") {
            mstore(add(add(data, 32), offset), value)
        }
    }
}
