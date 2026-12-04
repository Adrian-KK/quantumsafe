// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

library ECDSAValidator {
    uint256 internal constant SIGNATURE_LENGTH = 65;

    function isCanonicalV(bytes1 v) internal pure returns (bool) {
        return v == bytes1(uint8(27)) || v == bytes1(uint8(28));
    }

    function isValid(address expectedSigner, bytes32 digest, bytes memory signature) internal pure returns (bool) {
        if (signature.length != SIGNATURE_LENGTH || !isCanonicalV(signature[64])) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, signature);
        return err == ECDSA.RecoverError.NoError && recovered != address(0) && recovered == expectedSigner;
    }
}
