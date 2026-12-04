// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {MLDSAKeyFactory, MLDSAKeys} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {ML_DSA_44} from "mldsa-solidity/IMLDSAVerifier.sol";

library MLDSAPreparation {
    error UnexpectedDataSize(address data, uint256 size);

    function prepareA(MLDSAKeyFactory factory, bytes memory pk) internal returns (address a) {
        (a,) = MLDSAKeys.addressesOf(address(factory), ML_DSA_44, keccak256(pk));
        if (_needsDeployment(a, 12289)) factory.registerA(ML_DSA_44, pk);
    }

    function prepareT(MLDSAKeyFactory factory, bytes memory pk) internal returns (address t) {
        (, t) = MLDSAKeys.addressesOf(address(factory), ML_DSA_44, keccak256(pk));
        if (_needsDeployment(t, 3137)) factory.registerT(ML_DSA_44, pk);
    }

    function _needsDeployment(address data, uint256 expected) private view returns (bool) {
        uint256 size = data.code.length;
        if (size == expected) return false;
        if (size != 0) revert UnexpectedDataSize(data, size);
        return true;
    }
}
