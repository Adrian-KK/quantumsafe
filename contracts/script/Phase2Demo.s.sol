// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script} from "forge-std/Script.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {MLDSAKeyFactory} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {AccountFactory} from "../src/account/AccountFactory.sol";
import {StorageMode} from "../src/registry/AccountPolicy.sol";
import {MLDSAValidator} from "../src/validators/MLDSAValidator.sol";
import {EntryPointFixture} from "../test/helpers/EntryPointFixture.sol";
import {AnvilTestKeys} from "../test/helpers/AnvilTestKeys.sol";
import {LegacyUserOp as Ops} from "../test/helpers/LegacyUserOp.sol";

contract Phase2Demo is Script {
    // Public Anvil default account #1, used only as the local recipient.
    address private constant RECIPIENT = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    uint256 private constant TRANSFER_VALUE = 0.01 ether;
    // v0.7 checks the remaining outer gas before forwarding the full callGasLimit.
    uint256 private constant HANDLE_OPS_TX_GAS = 2_500_000;
    uint256 private constant CREATION_TX_GAS = 5_500_000;

    function run() external {
        IEntryPoint ep = IEntryPoint(EntryPointFixture.CANONICAL);
        require(block.chainid == 31337 && address(ep).code.length != 0, "use the local Anvil fixture");
        // 仅测试密钥. Caller and wallet owner use public Anvil default account #0.
        address owner = vm.addr(AnvilTestKeys.FIRST);
        uint256 previousRecipientBalance = RECIPIENT.balance;
        vm.startBroadcast(AnvilTestKeys.FIRST);
        MLDSAValidator validator = new MLDSAValidator(address(new MLDSAKeyFactory()));
        AccountFactory factory = new AccountFactory(ep, StorageMode.A, validator, 48 hours);
        bytes32 salt = keccak256("QuantumSafe Phase 2 local demo");
        address sender = factory.getAddress(owner, salt);
        require(sender.code.length == 0 && ep.balanceOf(sender) == 0, "account must be counterfactual");
        (bool funded,) = sender.call{value: 1 ether}("");
        require(funded, "sender funding failed");

        PackedUserOperation memory initOp = Ops.make(sender, ep.getNonce(sender, 0), RECIPIENT, TRANSFER_VALUE, "");
        initOp.accountGasLimits = bytes32((uint256(4_500_000) << 128) | 250_000);
        initOp.initCode =
            bytes.concat(bytes20(address(factory)), abi.encodeCall(AccountFactory.createAccount, (owner, salt)));
        initOp.signature = Ops.sign(ep, initOp, 0, 0);
        ep.handleOps{gas: CREATION_TX_GAS}(Ops.batch(initOp), payable(owner));
        require(sender.code.length != 0 && ep.getNonce(sender, 0) == 1, "initCode UserOp failed");

        PackedUserOperation memory ordinaryOp = Ops.make(sender, ep.getNonce(sender, 0), RECIPIENT, TRANSFER_VALUE, "");
        ordinaryOp.signature = Ops.sign(ep, ordinaryOp, 0, 0);
        ep.handleOps{gas: HANDLE_OPS_TX_GAS}(Ops.batch(ordinaryOp), payable(owner));
        require(ep.getNonce(sender, 0) == 2, "ordinary UserOp failed");
        require(RECIPIENT.balance == previousRecipientBalance + 2 * TRANSFER_VALUE, "unexpected recipient balance");
        vm.stopBroadcast();
    }
}
