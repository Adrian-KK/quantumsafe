// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Vm} from "forge-std/Vm.sol";

library MLDSAFixtures {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function golden() internal view returns (string memory) {
        return VM.readFile("../crypto/ml-dsa-rs/tests/fixtures/phase4-golden.json");
    }

    function hexField(string memory json, string memory path) internal pure returns (bytes memory) {
        return VM.parseBytes(string.concat("0x", VM.parseJsonString(json, path)));
    }
}
