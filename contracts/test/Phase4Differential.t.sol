// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {MLDSA} from "mldsa-solidity/MLDSA.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {MLDSAVerifier} from "mldsa-solidity/MLDSAVerifier.sol";
import {IMLDSAVerifier, ML_DSA_44} from "mldsa-solidity/IMLDSAVerifier.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {MLDSAFixtures as Fixtures} from "./helpers/MLDSAFixtures.sol";
import {MLDSAPreparation as Prep} from "./helpers/MLDSAPreparation.sol";

contract Phase4DifferentialTest is Test {
    MLDSAKeyFactory private factory;
    MLDSAValidator private validator;
    IMLDSAVerifier private slow;

    function setUp() public {
        factory = new MLDSAKeyFactory();
        validator = new MLDSAValidator(address(factory));
        slow = new MLDSAVerifier(address(new MLDSAKeyFactory()));
    }

    function testGoldenDeterministicDigestKeyAndSignature() public {
        _golden(".deterministicSignature");
    }

    function testGoldenHedgedDigestKeyAndSignature() public {
        _golden(".hedgedSignature");
    }

    function testGoldenDeterministicContextDoublePrefixAndHexText() public {
        _goldenEncodingNegatives(".deterministicSignature");
    }

    function testGoldenHedgedContextDoublePrefixAndHexText() public {
        _goldenEncodingNegatives(".hedgedSignature");
    }

    function testACVPSigGenEmptyContextPositives() public {
        _acvp(true);
    }

    function testACVPSigVerEmptyContextNegatives() public {
        _acvp(false);
    }

    function testIndependentRustCryptoHedgedAndContextSignedVectors() public {
        string memory json = vm.readFile("./test/fixtures/phase4-cross.json");
        _publicVector(json, ".rustCryptoHedged", true);
        _publicVector(json, ".nonEmptyContext", false);
    }

    function _golden(string memory signaturePath) private {
        string memory json = Fixtures.golden();
        bytes memory pk = Fixtures.hexField(json, ".publicKey");
        bytes memory msgBytes = Fixtures.hexField(json, ".digest");
        bytes memory sig = Fixtures.hexField(json, signaturePath);
        _prepare(pk);
        _both(pk, msgBytes, sig, true);
        msgBytes[0] ^= 0x01;
        _both(pk, msgBytes, sig, false);
        msgBytes[0] ^= 0x01;
        sig[0] ^= 0x01;
        _both(pk, msgBytes, sig, false);
        sig[0] ^= 0x01;
        pk[0] ^= 0x01;
        _prepare(pk);
        _both(pk, msgBytes, sig, false);
    }

    function _goldenEncodingNegatives(string memory signaturePath) private {
        string memory json = Fixtures.golden();
        bytes memory pk = Fixtures.hexField(json, ".publicKey");
        bytes memory msgBytes = Fixtures.hexField(json, ".digest");
        bytes memory sig = Fixtures.hexField(json, signaturePath);
        _prepare(pk);
        // Deliberately wrong encodings from the Phase 3 negative vectors.
        _both(pk, bytes.concat(hex"0000", msgBytes), sig, false);
        _both(pk, bytes(vm.parseJsonString(json, ".digest")), sig, false);
        assertFalse(factory.verifyWithContext(ML_DSA_44, keccak256(pk), hex"01", msgBytes, sig));
        assertFalse(MLDSA.verifyWithContext(ML_DSA_44, pk, hex"01", msgBytes, sig));
    }

    function _acvp(bool expected) private {
        string memory json = vm.readFile("./test/fixtures/phase4-acvp.json");
        string[] memory cases = vm.parseJsonKeys(json, "$");
        uint256 count;
        bytes32 prefix = keccak256(bytes(expected ? "sigGen" : "sigVer"));
        for (uint256 i; i < cases.length; ++i) {
            bytes memory id = bytes(cases[i]);
            bytes32 suite;
            assembly ("memory-safe") { suite := keccak256(add(id, 32), 6) }
            if (suite != prefix) continue;
            _publicVector(json, string.concat(".", cases[i]), expected);
            ++count;
        }
        assertEq(count, 2);
    }

    function _publicVector(string memory json, string memory path, bool expected) private {
        bytes memory pk = Fixtures.hexField(json, string.concat(path, ".pk"));
        bytes memory msgBytes = Fixtures.hexField(json, string.concat(path, ".msg"));
        bytes memory sig = Fixtures.hexField(json, string.concat(path, ".sig"));
        assertEq(vm.parseJsonBool(json, string.concat(path, ".expected")), expected);
        _prepare(pk);
        _both(pk, msgBytes, sig, expected);
    }

    function _prepare(bytes memory pk) private {
        assertEq(pk.length, 1312);
        Prep.prepareA(factory, pk);
        Prep.prepareT(factory, pk);
    }

    function _both(bytes memory pk, bytes memory msgBytes, bytes memory sig, bool expected) private view {
        assertEq(sig.length, 2420);
        bytes32 pkHash = keccak256(pk);
        // The public adapter accepts only bytes32. ACVP and wrong-encoding cases retain their original byte lengths.
        bool fast;
        if (msgBytes.length == 32) {
            // The 32-byte length check above makes this cast lossless.
            // forge-lint: disable-next-line(unsafe-typecast)
            fast = validator.verifyRegistered(pkHash, bytes32(msgBytes), sig);
        } else {
            fast = factory.verify(ML_DSA_44, pkHash, msgBytes, sig);
        }
        assertEq(fast, expected);
        assertEq(slow.verify(ML_DSA_44, pk, msgBytes, sig), expected);
    }
}
