// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {MLDSAKeyFactory, MLDSAKeys} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {MLDSAVerifier} from "mldsa-solidity/MLDSAVerifier.sol";
import {IMLDSAVerifier, ML_DSA_44, ParamSet} from "mldsa-solidity/IMLDSAVerifier.sol";
import {MLDSAFixtures as Fixtures} from "./helpers/MLDSAFixtures.sol";
import {MLDSAPreparation as Prep} from "./helpers/MLDSAPreparation.sol";

contract MLDSAFactoryBaselineTest is Test {
    MLDSAKeyFactory private factory;
    bytes private pk;
    bytes32 private pkHash;

    function setUp() public {
        factory = new MLDSAKeyFactory();
        string memory json = Fixtures.golden();
        pk = Fixtures.hexField(json, ".publicKey");
        pkHash = keccak256(pk);
        assertEq(pkHash, bytes32(Fixtures.hexField(json, ".pkHash")));
        assertEq(ParamSet.unwrap(ML_DSA_44), 0);
    }

    function testPreparationAndVerifierBaseline() public {
        (address expectedA, address expectedT) = MLDSAKeys.addressesOf(address(factory), ML_DSA_44, pkHash);
        bytes memory publicKey = pk;
        bytes memory registerA = abi.encodeCall(factory.registerA, (ML_DSA_44, publicKey));
        bytes memory registerT = abi.encodeCall(factory.registerT, (ML_DSA_44, publicKey));
        vm.cool(address(factory));
        address a = abi.decode(_measure(address(factory), registerA, "registerA"), (address));
        vm.cool(address(factory));
        address t = abi.decode(_measure(address(factory), registerT, "registerT"), (address));
        assertEq(a, expectedA);
        assertEq(t, expectedT);
        assertEq(a.code.length, 12289);
        assertEq(t.code.length, 3137);
        assertEq(a.code[0], bytes1(0));
        assertEq(t.code[0], bytes1(0));
        emit log_named_bytes32("golden A codehash", a.codehash);
        emit log_named_bytes32("golden T codehash", t.codehash);

        string memory json = Fixtures.golden();
        bytes memory message = Fixtures.hexField(json, ".digest");
        bytes memory sig = Fixtures.hexField(json, ".deterministicSignature");
        bytes memory fast = abi.encodeCall(factory.verify, (ML_DSA_44, pkHash, message, sig));
        bytes memory slow = abi.encodeCall(IMLDSAVerifier.verify, (ML_DSA_44, publicKey, message, sig));
        address unprepared = address(new MLDSAKeyFactory());
        address verifier = address(new MLDSAVerifier(unprepared));
        vm.cool(a);
        vm.cool(t);
        vm.cool(address(factory));
        assertTrue(abi.decode(_measure(address(factory), fast, "SKALE fast verify"), (bool)));
        vm.cool(verifier);
        assertTrue(abi.decode(_measure(verifier, slow, "SKALE slow verify"), (bool)));
    }

    function testCommitAndStoreControl() public {
        bytes memory publicKey = pk;
        address referenceA = Prep.prepareA(new MLDSAKeyFactory(), publicKey);
        bytes memory aHat = new bytes(12288);
        assembly ("memory-safe") {
            extcodecopy(referenceA, add(aHat, 32), 1, 12288)
        }
        bytes memory commitA = abi.encodeCall(factory.commitA, (ML_DSA_44, publicKey));
        bytes memory storeA = abi.encodeCall(factory.storeA, (ML_DSA_44, pkHash, aHat));
        vm.cool(address(factory));
        bytes32 commitment = abi.decode(_measure(address(factory), commitA, "commitA"), (bytes32));
        assertEq(commitment, keccak256(aHat));
        (address a,) = MLDSAKeys.addressesOf(address(factory), ML_DSA_44, pkHash);
        assertEq(a.code.length, 0);
        vm.cool(address(factory));
        vm.coolSlot(address(factory), keccak256(abi.encode(keccak256(abi.encode(ML_DSA_44, pkHash)), uint256(0))));
        assertEq(abi.decode(_measure(address(factory), storeA, "storeA"), (address)), a);
        assertEq(a.codehash, referenceA.codehash);
    }

    function testPreparationSkipsReadyAndRejectsUnexpectedLength() public {
        bytes memory publicKey = pk;
        address a = Prep.prepareA(factory, publicKey);
        address t = Prep.prepareT(factory, publicKey);
        vm.expectCall(address(factory), abi.encodeCall(factory.registerA, (ML_DSA_44, publicKey)), 0);
        vm.expectCall(address(factory), abi.encodeCall(factory.registerT, (ML_DSA_44, publicKey)), 0);
        assertEq(Prep.prepareA(factory, publicKey), a);
        assertEq(Prep.prepareT(factory, publicKey), t);
        vm.etch(a, hex"00");
        vm.etch(t, hex"00");
        vm.expectRevert(abi.encodeWithSelector(Prep.UnexpectedDataSize.selector, a, 1));
        this.prepareA(publicKey);
        vm.expectRevert(abi.encodeWithSelector(Prep.UnexpectedDataSize.selector, t, 1));
        this.prepareT(publicKey);
    }

    function prepareA(bytes memory publicKey) external {
        Prep.prepareA(factory, publicKey);
    }

    function prepareT(bytes memory publicKey) external {
        Prep.prepareT(factory, publicKey);
    }

    function _measure(address target, bytes memory input, string memory label) private returns (bytes memory output) {
        uint256 before = gasleft();
        (bool success, bytes memory result) = target.call(input);
        uint256 used = before - gasleft();
        assertTrue(success);
        emit log_named_uint(string.concat(label, " call gas"), used);
        emit log_named_uint(string.concat(label, " calldata bytes"), input.length);
        return result;
    }
}
