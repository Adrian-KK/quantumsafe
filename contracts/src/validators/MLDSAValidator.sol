// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {MLDSAKeys} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {ML_DSA_44} from "mldsa-solidity/IMLDSAVerifier.sol";
import {IMLDSAValidator} from "./IMLDSAValidator.sol";

contract MLDSAValidator is IMLDSAValidator {
    error InvalidKeyFactory();
    error InvalidSignatureLength();
    error InvalidPrecomputedData(address data);

    address public immutable mldsaKeyFactory;

    constructor(address mldsaKeyFactory_) {
        if (mldsaKeyFactory_ == address(0)) revert InvalidKeyFactory();
        mldsaKeyFactory = mldsaKeyFactory_;
    }

    function inspectPrecomputed(bytes32 pkHash)
        public
        view
        returns (address aAddr, address tAddr, bytes32 aCodeHash, bytes32 tCodeHash)
    {
        (aAddr, tAddr) = MLDSAKeys.addressesOf(mldsaKeyFactory, ML_DSA_44, pkHash);
        aCodeHash = _checkData(aAddr, 12289);
        tCodeHash = _checkData(tAddr, 3137);
    }

    function verifyRegistered(bytes32 pkHash, bytes32 digest, bytes calldata signature) external view returns (bool) {
        if (signature.length != 2420) revert InvalidSignatureLength();
        inspectPrecomputed(pkHash);
        return MLDSAKeys.verify(mldsaKeyFactory, ML_DSA_44, pkHash, abi.encodePacked(digest), signature);
    }

    function _checkData(address data, uint256 expectedSize) private view returns (bytes32 codeHash) {
        if (data.code.length != expectedSize) revert InvalidPrecomputedData(data);
        codeHash = data.codehash;
        uint256 firstByte;
        assembly ("memory-safe") {
            extcodecopy(data, 0, 0, 1)
            firstByte := byte(0, mload(0))
        }
        if (firstByte != 0 || codeHash == bytes32(0) || codeHash == keccak256("")) {
            revert InvalidPrecomputedData(data);
        }
    }
}
