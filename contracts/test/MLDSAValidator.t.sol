// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {MLDSAKeyFactory, MLDSAKeys} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {ML_DSA_44} from "mldsa-solidity/IMLDSAVerifier.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {MLDSAFixtures as Fixtures} from "./helpers/MLDSAFixtures.sol";
import {MLDSAPreparation as Prep} from "./helpers/MLDSAPreparation.sol";

contract MLDSAValidatorTest is Test {
    MLDSAKeyFactory private factory;
    MLDSAValidator private validator;
    bytes private pk;
    bytes private sig;
    bytes32 private digest;
    bytes32 private pkHash;

    function setUp() public {
        factory = new MLDSAKeyFactory();
        validator = new MLDSAValidator(address(factory));
        string memory json = Fixtures.golden();
        pk = Fixtures.hexField(json, ".publicKey");
        sig = Fixtures.hexField(json, ".deterministicSignature");
        digest = bytes32(Fixtures.hexField(json, ".digest"));
        pkHash = keccak256(pk);
    }

    function testInspectsAndVerifiesReadyKey() public {
        address expectedA = Prep.prepareA(factory, pk);
        address expectedT = Prep.prepareT(factory, pk);
        (address a, address t, bytes32 aHash, bytes32 tHash) = validator.inspectPrecomputed(pkHash);
        assertEq(a, expectedA);
        assertEq(t, expectedT);
        assertEq(aHash, a.codehash);
        assertEq(tHash, t.codehash);
        assertTrue(validator.verifyRegistered(pkHash, digest, sig));
    }

    function testRejectsTamperedDigestSignatureAndPreparedKey() public {
        Prep.prepareA(factory, pk);
        Prep.prepareT(factory, pk);
        assertFalse(validator.verifyRegistered(pkHash, digest ^ (bytes32(bytes1(0x01))), sig));
        bytes memory wrongSignature = sig;
        wrongSignature[0] ^= 0x01;
        assertFalse(validator.verifyRegistered(pkHash, digest, wrongSignature));
        bytes memory wrongKey = pk;
        wrongKey[0] ^= 0x01;
        Prep.prepareA(factory, wrongKey);
        Prep.prepareT(factory, wrongKey);
        assertFalse(validator.verifyRegistered(keccak256(wrongKey), digest, sig));
    }

    function testRejectsMissingAAndTIncludingPartialDeployment() public {
        (address a, address t) = MLDSAKeys.addressesOf(address(factory), ML_DSA_44, pkHash);
        _expectMissing(a);
        Prep.prepareT(factory, pk);
        _expectMissing(a);
        Prep.prepareA(factory, pk);
        vm.etch(t, "");
        _expectMissing(t);
    }

    function testRejectsWrongSizeAndNonStopRuntime() public {
        (address a, address t) = MLDSAKeys.addressesOf(address(factory), ML_DSA_44, pkHash);
        vm.etch(a, hex"00");
        _expectMissing(a);
        bytes memory runtime = new bytes(12289);
        runtime[0] = 0x01;
        vm.etch(a, runtime);
        _expectMissing(a);
        vm.etch(a, new bytes(12289));
        vm.etch(t, hex"00");
        _expectMissing(t);
        runtime = new bytes(3137);
        runtime[0] = 0x01;
        vm.etch(t, runtime);
        _expectMissing(t);
    }

    function testRejectsIllegalSignatureLengthsAndZeroFactory() public {
        uint256[3] memory invalidLengths = [uint256(0), 2419, 2421];
        for (uint256 i; i < invalidLengths.length; ++i) {
            bytes memory invalid = new bytes(invalidLengths[i]);
            vm.expectRevert(MLDSAValidator.InvalidSignatureLength.selector);
            validator.verifyRegistered(pkHash, digest, invalid);
        }
        vm.expectRevert(MLDSAValidator.InvalidKeyFactory.selector);
        new MLDSAValidator(address(0));
    }

    function _expectMissing(address data) private {
        bytes memory reason = abi.encodeWithSelector(MLDSAValidator.InvalidPrecomputedData.selector, data);
        vm.expectRevert(reason);
        validator.inspectPrecomputed(pkHash);
        bytes memory signature = sig;
        vm.expectRevert(reason);
        validator.verifyRegistered(pkHash, digest, signature);
    }
}
