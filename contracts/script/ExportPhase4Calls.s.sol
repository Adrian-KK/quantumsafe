// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script} from "forge-std/Script.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {EntryPointFixture} from "../test/helpers/EntryPointFixture.sol";
import {LegacyUserOp as Ops} from "../test/helpers/LegacyUserOp.sol";
import {Phase4Operations as Phase4} from "../test/helpers/Phase4Operations.sol";

/// @dev Signs the outer UserOp authorization with Anvil's existing public test key.
///      The only output is public handleOps calldata. This script never broadcasts.
contract ExportPhase4Calls is Script {
    function run(address accountA, address accountB) external {
        vm.chainId(Phase4.CHAIN_ID);
        IEntryPoint ep = EntryPointFixture.mount();
        string memory object = "phase4";
        vm.serializeBytes(object, "aFirst", _call(ep, accountA, 0, Phase4.proof("aFirst")));
        vm.serializeBytes(object, "aReplacement", _call(ep, accountA, 1, Phase4.proof("aReplacement")));
        vm.serializeBytes(object, "bFirst", _call(ep, accountB, 0, Phase4.proof("bFirst")));
        vm.serializeBytes(object, "bReplacement", _call(ep, accountB, 1, Phase4.proof("bReplacement")));
        string memory json = vm.serializeBytes(object, "aWrongPoP", _call(ep, accountA, 2, Phase4.proof("aFirst")));
        vm.writeJson(json, "./cache/phase4-calls.json");
    }

    function _call(IEntryPoint ep, address account, uint64 version, Phase4.Proof memory proof)
        private
        view
        returns (bytes memory)
    {
        // For version 2 the reused version-0 ML-DSA PoP is invalid under the new epoch.
        PackedUserOperation memory op =
            Phase4.registerOp(ep, account, version, version + 1, Phase4.payload(account, version, proof));
        return abi.encodeCall(ep.handleOps, (Ops.batch(op), payable(Phase4.OWNER)));
    }
}
