// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {IAccountExecute} from "@account-abstraction/interfaces/IAccountExecute.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {SignatureEnvelopeCodec as Signature} from "../../src/codec/SignatureEnvelopeCodec.sol";
import {AnvilTestKeys} from "./AnvilTestKeys.sol";

library LegacyUserOp {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function make(address sender, uint256 nonce, address target, uint256 value, bytes memory data)
        internal
        pure
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = route(0, 1, bytes32(0), 1, abi.encode(target, value, data));
        op.accountGasLimits = bytes32((uint256(1_500_000) << 128) | 250_000);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    function route(uint8 operation, uint8 mode, bytes32 keyId, uint64 epoch, bytes memory payload)
        internal
        pure
        returns (bytes memory)
    {
        return bytes.concat(IAccountExecute.executeUserOp.selector, abi.encode(operation, mode, keyId, epoch, payload));
    }

    function envelope(uint48 validAfter, uint48 validUntil) internal pure returns (Signature.Envelope memory) {
        return Signature.Envelope(1, 1, bytes32(0), 1, validAfter, validUntil, bytes(""), bytes(""));
    }

    function sign(IEntryPoint ep, PackedUserOperation memory op, uint48 validAfter, uint48 validUntil)
        internal
        view
        returns (bytes memory)
    {
        return signFor(envelope(validAfter, validUntil), op.sender, address(ep), ep.getUserOpHash(op));
    }

    function signFor(Signature.Envelope memory env, address account, address entryPoint, bytes32 userOpHash)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = keccak256(
            abi.encode(
                keccak256("QuantumSafe.UserOp.v1"),
                block.chainid,
                account,
                entryPoint,
                userOpHash,
                env.version,
                env.mode,
                env.keyId,
                env.policyEpoch,
                env.validAfter,
                env.validUntil
            )
        );
        // 仅测试密钥. Sign the raw digest using public Anvil default account #0.
        (uint8 v, bytes32 r, bytes32 s) = VM.sign(AnvilTestKeys.FIRST, digest);
        env.ecdsaSignature = abi.encodePacked(r, s, v);
        return abi.encode(env);
    }

    function batch(PackedUserOperation memory op) internal pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = op;
    }
}
