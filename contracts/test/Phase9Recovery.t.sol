// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {IRecoveryManager as R} from "../src/recovery/IRecoveryManager.sol";
import {QuantumSafeAccount} from "../src/account/QuantumSafeAccount.sol";
import {StorageMode} from "../src/registry/AccountPolicy.sol";
import {IMLDSAValidator} from "../src/validators/IMLDSAValidator.sol";

contract Phase9RecoveryTest is Test {
    QuantumSafeAccount internal account;

    function setUp() public {
        account = new QuantumSafeAccount(
            address(1), IEntryPoint(address(2)), StorageMode.B, bytes32(uint256(1)), IMLDSAValidator(address(3))
        );
    }

    function _stubs(address sender, bytes memory proof) internal {
        R.RecoveryRequest memory r;
        R.RecoveryCancelRequest memory c;
        bytes32 beforeHash = keccak256(abi.encode(account.registryState(), account.guardianSetVersion()));
        vm.recordLogs();
        vm.startPrank(sender);
        vm.expectRevert(R.RecoveryNotImplemented.selector);
        account.approvePQRecovery(r, 0, proof);
        vm.expectRevert(R.RecoveryNotImplemented.selector);
        account.finalizePQRecovery(r, "", proof);
        vm.expectRevert(R.RecoveryNotImplemented.selector);
        account.approveRecoveryCancellation(c, 0, proof);
        vm.expectRevert(R.RecoveryNotImplemented.selector);
        account.expireRecovery(r);
        vm.expectRevert(R.RecoveryNotImplemented.selector);
        account.recoveryState();
        vm.stopPrank();
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(keccak256(abi.encode(account.registryState(), account.guardianSetVersion())), beforeHash);
    }

    // N-01: Reject empty and garbage approvals, PoPs and cancellations. Rejection leaves state unchanged.
    function test_N01_EmptyOrGarbage() public {
        _stubs(address(100), "");
        _stubs(address(100), hex"abcd");
    }

    // N-02: Reject guardian, EntryPoint and self without proof. Rejection leaves state unchanged.
    function test_N02_SenderOnly() public {
        _stubs(address(4), "");
        _stubs(address(account.entryPoint()), "");
        _stubs(address(account), "");
    }

    // N-03: Reject a valid signature for another digest. Rejection leaves state unchanged.
    function test_N03_OtherDigest() public {
        vm.skip(true, "M1");
    }

    // N-04: Reject a foreign chain signature. Rejection leaves state unchanged.
    function test_N04_CrossChain() public {
        vm.skip(true, "M1");
    }

    // N-05: Reject a foreign account signature. Rejection leaves state unchanged.
    function test_N05_CrossAccount() public {
        vm.skip(true, "M1");
    }

    // N-06: Reject a foreign EntryPoint signature. Rejection leaves state unchanged.
    function test_N06_CrossEntryPoint() public {
        vm.skip(true, "M1");
    }

    // N-07: Reject each of 17 mutated words with the original signature. Rejection leaves state unchanged.
    function test_N07_AllWords() public {
        vm.skip(true, "M1");
    }

    // N-08: Reject bad version, mode, target or algorithm. Rejection leaves state unchanged.
    function test_N08_Structure() public {
        vm.skip(true, "M1");
    }

    // N-09: Reject future, past, oversized or insufficient queue windows and retain vote one. Rejection leaves state unchanged.
    function test_N09_Window() public {
        vm.skip(true, "M1");
    }

    // N-10: Reject out-of-range and unconfigured guardians. Rejection leaves state unchanged.
    function test_N10_GuardianIndex() public {
        vm.skip(true, "M1");
    }

    // N-11: Reject a second vote by one identity. Rejection leaves state unchanged.
    function test_N11_Duplicate() public {
        vm.skip(true, "M1");
    }

    // N-12: Reject the same public key at another index. Rejection leaves state unchanged.
    function test_N12_MovedIdentity() public {
        vm.skip(true, "M1");
    }

    // N-13: Reject ECDSA or other non-PQ guardians. Rejection leaves state unchanged.
    function test_N13_GuardianAlgorithm() public {
        vm.skip(true, "M1");
    }

    // N-14: Reject empty, 2419 and 2421 byte signatures. Rejection leaves state unchanged.
    function test_N14_ProofLength() public {
        vm.skip(true, "M1");
    }

    // N-15: Invalidate votes and queue completion even after same-key reconfiguration. Rejection leaves state unchanged.
    function test_N15_Reconfigure() public {
        vm.skip(true, "M1");
    }

    // N-16: Reject a pre-rotation snapshot. Rejection leaves state unchanged.
    function test_N16_Rotation() public {
        vm.skip(true, "M1");
    }

    // N-17: Reject a stale mode. Rejection leaves state unchanged.
    function test_N17_ModeChange() public {
        vm.skip(true, "M1");
    }

    // N-18: Reject all entries for a consumed nonce. Rejection leaves state unchanged.
    function test_N18_Consumed() public {
        vm.skip(true, "M1");
    }

    // N-19: Reject wrong current key hash or version. Rejection leaves state unchanged.
    function test_N19_KeySnapshot() public {
        vm.skip(true, "M1");
    }

    // N-20: Reject further and competing votes after queueing. Rejection leaves state unchanged.
    function test_N20_Competing() public {
        vm.skip(true, "M1");
    }

    // N-21: Reject completion, cancellation and expiry when idle. Rejection leaves state unchanged.
    function test_N21_NoQueue() public {
        vm.skip(true, "M1");
    }

    // N-22: Reject one second early and allow exactly at executeAfter. Rejection leaves state unchanged.
    function test_N22_Delay() public {
        vm.skip(true, "M1");
    }

    // N-23: Prevent relayers from choosing executeAfter. Rejection leaves state unchanged.
    function test_N23_RelayTiming() public {
        vm.skip(true, "M1");
    }

    // N-24: Allow completion through validUntil and only expiry thereafter. Rejection leaves state unchanged.
    function test_N24_Deadline() public {
        vm.skip(true, "M1");
    }

    // N-25: Reject expiry before and at validUntil. Rejection leaves state unchanged.
    function test_N25_EarlyExpiry() public {
        vm.skip(true, "M1");
    }

    // N-26: Reject mismatched material hash and length. Rejection leaves state unchanged.
    function test_N26_Material() public {
        vm.skip(true, "M1");
    }

    // N-27: Reject invalid, old-key and other-digest PoPs. Rejection leaves state unchanged.
    function test_N27_Possession() public {
        vm.skip(true, "M1");
    }

    // N-28: Retain queue until A/T deployment and allow retry. Rejection leaves state unchanged.
    function test_N28_Precomputation() public {
        vm.skip(true, "M1");
    }

    // N-29: Reject zero, current and guardian key at approval and completion. Rejection leaves state unchanged.
    function test_N29_NewKey() public {
        vm.skip(true, "M1");
    }

    // N-30: Reject a guardian collision introduced after queueing. Rejection leaves state unchanged.
    function test_N30_LateCollision() public {
        vm.skip(true, "M1");
    }

    // N-31: Block nested approval, completion, cancellation and expiry. Rejection leaves state unchanged.
    function test_N31_Reentry() public {
        vm.skip(true, "M1");
    }

    // N-32: Reject duplicate, mutated, expired and consumed cancellation votes and require two keys. Rejection leaves state unchanged.
    function test_N32_Cancellation() public {
        vm.skip(true, "M1");
    }

    // N-33: Retain queue on wrong envelope, stale epoch or mismatched payload. Rejection leaves state unchanged.
    function test_N33_PolicyCancel() public {
        vm.skip(true, "M1");
    }

    // N-34: Consume once in every ordering of terminal actions. Rejection leaves state unchanged.
    function test_N34_Exclusion() public {
        vm.skip(true, "M1");
    }

    // N-35: Reject malformed calldata and checked epoch, version and nonce overflow. Rejection leaves state unchanged.
    function test_N35_MalformedAndOverflow() public {
        vm.skip(true, "M1");
    }
}
