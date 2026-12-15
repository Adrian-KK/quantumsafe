// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IRecoveryManager as R} from "../src/recovery/IRecoveryManager.sol";
import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {AccountFactory} from "../src/account/AccountFactory.sol";
import {QuantumSafeAccount} from "../src/account/QuantumSafeAccount.sol";
import {StorageMode, INITIAL_POLICY_EPOCH} from "../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage} from "../src/registry/KeyRegistryStorage.sol";
import {IMLDSAValidator} from "../src/validators/IMLDSAValidator.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {EntryPointFixture} from "./helpers/EntryPointFixture.sol";

contract AccountFactoryTest is Test {
    IMLDSAValidator private validator;

    function setUp() public {
        validator = new MLDSAValidator(address(new MLDSAKeyFactory()));
    }

    function testCreate2IdempotencyAndNoFactoryStorageAccess() public {
        IEntryPoint ep = IEntryPoint(EntryPointFixture.CANONICAL);
        AccountFactory factory = new AccountFactory(ep, StorageMode.B, validator, 48 hours);
        address owner = address(0xCAFE);
        bytes32 salt = keccak256("account salt");
        address predicted = factory.getAddress(owner, salt);
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(
                type(QuantumSafeAccount).creationCode,
                abi.encode(owner, address(ep), uint8(1), salt, address(validator), uint48(48 hours))
            )
        );
        assertEq(predicted, vm.computeCreate2Address(salt, initCodeHash, address(factory)));
        assertNotEq(factory.getAddress(address(0xFACE), salt), predicted);
        assertNotEq(factory.getAddress(owner, bytes32(0)), predicted);
        assertEq(predicted.code.length, 0);

        vm.record();
        QuantumSafeAccount account = factory.createAccount(owner, salt);
        assertEq(address(account), predicted);
        assertEq(address(factory.createAccount(owner, salt)), predicted);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(factory));
        assertEq(reads.length, 0);
        assertEq(writes.length, 0);

        KeyRegistryStorage.State memory state = account.registryState();
        assertEq(state.ecdsaSigner, owner);
        assertEq(state.mode, 1);
        assertEq(state.policyEpoch, INITIAL_POLICY_EPOCH);
        assertEq(state.policyEpoch, 1);
        assertEq(state.keyId, bytes32(0));
        assertEq(state.publicKeyHash, bytes32(0));
        assertFalse(state.ready);
        assertEq(address(account.entryPoint()), address(ep));
        assertEq(address(factory.mldsaValidator()), address(validator));
        assertEq(address(account.mldsaValidator()), address(validator));
        assertEq(uint8(account.storageMode()), uint8(StorageMode.B));
        assertEq(account.keySalt(), salt);
        assertEq(account.derivedKeyId(), keccak256(abi.encode(predicted, salt)));
        assertEq(account.publicKeyCopy().length, 0);
    }

    function testRecoveryDelayBounds() public {
        IEntryPoint ep = IEntryPoint(EntryPointFixture.CANONICAL);
        uint48[2] memory limits = [uint48(1 days), uint48(29 days)];
        uint48[4] memory bad = [uint48(1 days - 1), uint48(29 days + 1), uint48(30 days), uint48(30 days + 1)];
        for (uint256 i; i < 2; ++i) {
            AccountFactory f = new AccountFactory(ep, StorageMode.B, validator, limits[i]);
            assertEq(f.recoveryDelay(), limits[i]);
            assertEq(f.createAccount(address(this), 0).recoveryDelay(), limits[i]);
        }
        for (uint256 i; i < bad.length; ++i) {
            vm.expectRevert(R.InvalidRecoveryDelay.selector);
            new AccountFactory(ep, StorageMode.B, validator, bad[i]);
            vm.expectRevert(R.InvalidRecoveryDelay.selector);
            new QuantumSafeAccount(address(this), ep, StorageMode.A, 0, validator, bad[i]);
        }
    }

    function testRejectsZeroOwnerAndEntryPoint() public {
        IEntryPoint ep = IEntryPoint(EntryPointFixture.CANONICAL);
        AccountFactory factory = new AccountFactory(ep, StorageMode.A, validator, 48 hours);
        vm.expectRevert(QuantumSafeAccount.InvalidOwner.selector);
        factory.getAddress(address(0), bytes32(0));
        vm.expectRevert(QuantumSafeAccount.InvalidOwner.selector);
        factory.createAccount(address(0), bytes32(0));
        vm.expectRevert(QuantumSafeAccount.InvalidOwner.selector);
        new QuantumSafeAccount(address(0), ep, StorageMode.A, bytes32(0), validator, 48 hours);
        vm.expectRevert(QuantumSafeAccount.InvalidEntryPoint.selector);
        new AccountFactory(IEntryPoint(address(0)), StorageMode.A, validator, 48 hours);
        vm.expectRevert(QuantumSafeAccount.InvalidMLDSAValidator.selector);
        new AccountFactory(ep, StorageMode.A, IMLDSAValidator(address(0)), 48 hours);
        vm.expectRevert(QuantumSafeAccount.InvalidMLDSAValidator.selector);
        new QuantumSafeAccount(address(this), ep, StorageMode.A, bytes32(0), IMLDSAValidator(address(0)), 48 hours);
    }
}
