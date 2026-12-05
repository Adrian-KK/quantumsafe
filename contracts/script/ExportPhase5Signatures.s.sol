// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Script} from "forge-std/Script.sol";
import {console2} from "forge-std/console2.sol";
import {ManagementCodec as Management} from "../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../src/codec/SignatureEnvelopeCodec.sol";
import {AnvilTestKeys} from "../test/helpers/AnvilTestKeys.sol";
import {EntryPointFixture} from "../test/helpers/EntryPointFixture.sol";
import {Phase4Operations as Phase4} from "../test/helpers/Phase4Operations.sol";

contract ExportPhase5Signatures is Script {
    struct Request {
        uint8 operation;
        address account;
        bytes32 userOpHash;
        uint8 mode;
        bytes32 keyId;
        uint64 epoch;
        uint48 validAfter;
        uint48 validUntil;
    }

    function run(Request[] calldata requests) external pure {
        for (uint256 i; i < requests.length; ++i) {
            Request calldata request = requests[i];
            Signature.Envelope memory envelope = Signature.Envelope(
                1, request.mode, request.keyId, request.epoch, request.validAfter, request.validUntil, "", ""
            );
            bytes32 digest = Signature.signingDigest(
                Management.domain(request.operation),
                Phase4.CHAIN_ID,
                request.account,
                EntryPointFixture.CANONICAL,
                request.userOpHash,
                envelope
            );
            if (request.mode == 3) {
                console2.logBytes(abi.encodePacked(digest));
            } else {
                // Public Anvil default account #0, for local tests only.
                (uint8 v, bytes32 r, bytes32 s) = vm.sign(AnvilTestKeys.FIRST, digest);
                console2.logBytes(abi.encodePacked(digest, r, s, v));
            }
        }
    }
}
