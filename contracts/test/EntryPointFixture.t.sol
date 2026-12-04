// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {EntryPointFixture} from "./helpers/EntryPointFixture.sol";

contract EntryPointFixtureTest is Test {
    IEntryPoint private ep;

    function setUp() public {
        ep = EntryPointFixture.mount();
    }

    function testCanonicalCodeAndEntryPointHash() public view {
        assertEq(address(ep), 0x0000000071727De22E5E9d8BAf0edAc6f37da032);
        assertGt(address(ep).code.length, 0);
        // Historical address is checked only to catch a misplaced v0.7 fixture.
        assertEq(address(0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789).code.length, 0);
        PackedUserOperation memory op = PackedUserOperation({
            sender: address(0x1234),
            nonce: 19,
            initCode: hex"0102",
            callData: hex"030405",
            accountGasLimits: bytes32(uint256(46)),
            preVerificationGas: 47,
            gasFees: bytes32(uint256(48)),
            paymasterAndData: hex"0607",
            signature: hex"08"
        });
        bytes32 inner = keccak256(
            abi.encode(op.sender, 19, keccak256(hex"0102"), keccak256(hex"030405"), 46, 47, 48, keccak256(hex"0607"))
        );
        bytes32 expected = keccak256(abi.encode(inner, address(ep), block.chainid));
        assertEq(ep.getUserOpHash(op), expected);
        op.signature = hex"0910";
        assertEq(ep.getUserOpHash(op), expected);
    }

    function testTwoDimensionalNonce() public {
        uint192 key = type(uint192).max;
        uint256 prefix = uint256(key) << 64;
        assertEq(ep.getNonce(address(this), key), prefix);
        ep.incrementNonce(key);
        ep.incrementNonce(key);
        assertEq(ep.getNonce(address(this), key), prefix | 2);
        assertEq(ep.getNonce(address(this), 0), 0);
        assertEq(ep.getNonce(address(0x1234), key), prefix);
    }
}
