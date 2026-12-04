// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script} from "forge-std/Script.sol";
import {EntryPointFixture} from "../test/helpers/EntryPointFixture.sol";

/// @dev Exports local VM data for anvil_setCode and anvil_setStorageAt on a fresh node.
contract ExportEntryPointFixture is Script {
    function run() external {
        EntryPointFixture.Deployment memory fixture = EntryPointFixture.deployTemplate();
        string memory key = "fixture";
        vm.serializeAddress(key, "entryPoint", EntryPointFixture.CANONICAL);
        vm.serializeBytes(key, "entryPointCode", fixture.template.code);
        vm.serializeAddress(key, "senderCreator", fixture.senderCreator);
        vm.serializeBytes(key, "senderCreatorCode", fixture.senderCreator.code);
        vm.serializeBytes32(key, "guardSlot", fixture.guardSlot);
        string memory json = vm.serializeBytes32(key, "guardValue", fixture.guardValue);
        vm.writeJson(json, "./cache/phase2-entrypoint.json");
    }
}
