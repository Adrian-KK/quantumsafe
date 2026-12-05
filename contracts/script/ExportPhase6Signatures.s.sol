// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {console2} from "forge-std/console2.sol";
import {ManagementCodec as Management} from "../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../src/codec/SignatureEnvelopeCodec.sol";
import {EntryPointFixture} from "../test/helpers/EntryPointFixture.sol";
import {Phase4Operations} from "../test/helpers/Phase4Operations.sol";

contract ExportPhase6Signatures {
    function run(address account, bytes calldata callData, bytes32 userOpHash) external pure {
        (Management.Header memory h, bytes calldata payload) = Management.decodeHeader(callData);
        Signature.Envelope memory env =
            Signature.Envelope(1, h.expectedMode, h.expectedKeyId, h.expectedEpoch, 0, 0, "", "");
        bytes32 digest = Signature.signingDigest(
            Management.domain(h.operation),
            Phase4Operations.CHAIN_ID,
            account,
            EntryPointFixture.CANONICAL,
            userOpHash,
            env
        );
        bytes32 pop;
        if (h.operation != Management.EXECUTE && !(h.operation == Management.MIGRATE && h.expectedMode == 2)) {
            pop = Management.managementPopDigest(h, payload, Phase4Operations.CHAIN_ID, account);
        }
        console2.logBytes(abi.encodePacked(digest, pop));
    }
}
