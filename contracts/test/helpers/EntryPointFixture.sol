// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {EntryPoint} from "@account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";

library EntryPointFixture {
    address internal constant CANONICAL = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct Deployment {
        address template;
        address senderCreator;
        bytes32 guardSlot;
        bytes32 guardValue;
    }

    function deployTemplate() internal returns (Deployment memory fixture) {
        VM.record();
        fixture.template = address(new EntryPoint());
        (, bytes32[] memory writes) = VM.accesses(fixture.template);
        fixture.senderCreator = VM.computeCreateAddress(fixture.template, 1);
        require(fixture.template.code.length != 0 && fixture.senderCreator.code.length != 0, "fixture missing code");
        require(writes.length == 1, "unexpected EntryPoint constructor storage");
        fixture.guardSlot = writes[0];
        fixture.guardValue = VM.load(fixture.template, fixture.guardSlot);
        require(fixture.guardValue == bytes32(uint256(1)), "unexpected EntryPoint guard value");
    }

    function mount() internal returns (IEntryPoint entryPoint) {
        require(CANONICAL.code.length == 0, "fixture address occupied");
        Deployment memory fixture = deployTemplate();
        VM.etch(CANONICAL, fixture.template.code);
        VM.store(CANONICAL, fixture.guardSlot, fixture.guardValue);
        require(CANONICAL.codehash == fixture.template.codehash, "fixture code mismatch");
        return IEntryPoint(CANONICAL);
    }
}
