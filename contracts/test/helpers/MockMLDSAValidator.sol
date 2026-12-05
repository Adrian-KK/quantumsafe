// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IMLDSAValidator} from "../../src/validators/IMLDSAValidator.sol";

/// @dev Stateful invariant suite only. Binds the modeled signature to its key and message.
contract MockMLDSAValidator is IMLDSAValidator {
    function inspectPrecomputed(bytes32 pkHash) external pure returns (address, address, bytes32, bytes32) {
        return (address(10), address(11), pkHash, keccak256(abi.encode(pkHash)));
    }

    function verifyRegistered(bytes32 pkHash, bytes32 digest, bytes calldata sig) external pure returns (bool) {
        return sig.length == 2420 && bytes32(sig[:32]) == keccak256(abi.encode(pkHash, digest));
    }
}
