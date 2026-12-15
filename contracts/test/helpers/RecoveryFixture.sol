// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {IRecoveryManager as R} from "../../src/recovery/IRecoveryManager.sol";
import {QuantumSafeAccount as QSAccount} from "../../src/account/QuantumSafeAccount.sol";
import {StorageMode, LEGACY, PQ} from "../../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Keys} from "../../src/registry/KeyRegistryStorage.sol";
import {GuardianStorage as G} from "../../src/registry/GuardianStorage.sol";
import {IMLDSAValidator} from "../../src/validators/IMLDSAValidator.sol";
import {MockMLDSAValidator} from "./MockMLDSAValidator.sol";
import {LegacyUserOp as Ops} from "./LegacyUserOp.sol";
import {ManagementCodec as M} from "../../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Sig} from "../../src/codec/SignatureEnvelopeCodec.sol";

abstract contract RecoveryFixture is Test {
    QSAccount internal account;
    address internal constant EP = address(0x1007);
    address internal constant RELAY = address(0xA01);
    uint256 internal constant OWNER_KEY = 10;
    uint8 internal target = 2;
    uint256 internal k;
    uint256 internal g;
    uint256 internal base;
    bytes32 internal constant DOMAIN = keccak256("QuantumSafe.Recover.v1");
    bytes32 internal constant CANCEL = keccak256("QuantumSafe.RecoverCancel.v1");

    // Start at the post-migration PQ boundary. Phase 6 covers the migration itself.
    function _seed(IMLDSAValidator validator, StorageMode storageMode, bytes32 main, bytes32[3] memory guardians)
        internal
    {
        vm.chainId(31337);
        vm.warp(1 days);
        vm.prank(address(0x123456));
        account = new QSAccount(address(1), IEntryPoint(EP), storageMode, bytes32(uint256(7)), validator, 48 hours);
        k = uint256(Keys.baseSlot(address(account)));
        g = uint256(G.baseSlot(address(account)));
        base = uint256(keccak256(abi.encode(address(account), keccak256("QuantumSafe.Recovery.v1"))));
        _store(k, 0);
        _store(k + 1, bytes32((uint256(8) << 8) | PQ));
        _store(k + 2, account.derivedKeyId());
        _store(k + 3, main);
        _store(k + 4, bytes32(uint256(1 << 72 | 1)));
        _store(g, bytes32(uint256(3)));
        for (uint256 i; i < 3; ++i) {
            _store(g + 1 + 4 * i, guardians[i]);
            _store(g + 2 + 4 * i, bytes32(uint256(0x10101)));
        }
    }

    function _mockSetup() internal {
        _mockMode(PQ, 2, StorageMode.A);
    }

    function _mockMode(uint8 mode, uint8 slot, StorageMode storageMode) internal {
        _seed(
            new MockMLDSAValidator(),
            storageMode,
            keccak256(_key(10)),
            [keccak256(_key(0)), keccak256(_key(1)), keccak256(_key(2))]
        );
        target = slot;
        _store(k + 1, bytes32((uint256(8) << 8) | mode));
        if (mode != PQ) _store(k, bytes32(uint256(uint160(vm.addr(OWNER_KEY)))));
        if (storageMode == StorageMode.A) _store(k + 5, keccak256(abi.encode(uint256(10))));
        _store(k + 46, _load(k + 3));
        _store(k + 47, keccak256(abi.encode(_load(k + 3))));
    }

    function _store(uint256 slot, bytes32 value) internal {
        vm.store(address(account), bytes32(slot), value);
    }

    function _load(uint256 slot) internal view returns (bytes32) {
        return vm.load(address(account), bytes32(slot));
    }

    function _key(uint256 tag) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(tag)), new bytes(1280));
    }

    function _request(bytes32 replacement) internal view returns (R.RecoveryRequest memory) {
        Keys.State memory s = account.registryState();
        (uint64 n,,,) = account.recoveryState();
        return R.RecoveryRequest(
            1,
            s.mode,
            s.mode == LEGACY ? bytes32(0) : s.keyId,
            s.policyEpoch,
            account.guardianSetVersion(),
            n,
            target,
            target == 1 ? keccak256(abi.encodePacked(s.ecdsaSigner)) : s.publicKeyHash,
            s.keyVersion,
            target == 1 ? M.ECDSA : M.MLDSA_44,
            replacement,
            uint48(block.timestamp),
            uint48(block.timestamp + 7 days)
        );
    }

    function _r() internal view returns (R.RecoveryRequest memory) {
        return _request(keccak256(_material(target, 11)));
    }

    function _material(uint8 slot, uint256 tag) internal pure returns (bytes memory) {
        return slot == 1 ? abi.encodePacked(vm.addr(tag)) : _key(tag);
    }

    function _ecdsa(uint256 tag, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 x, bytes32 y) = vm.sign(tag, digest);
        return abi.encodePacked(x, y, v);
    }

    function _pop(uint8 slot, uint256 tag, bytes32 digest) internal pure returns (bytes memory) {
        return slot == 1 ? _ecdsa(tag, digest) : _sig(keccak256(_key(tag)), digest);
    }

    function _digest(R.RecoveryRequest memory r) internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(account), EP, r));
    }

    function _cancel(R.RecoveryRequest memory r) internal view returns (R.RecoveryCancelRequest memory) {
        Keys.State memory s = account.registryState();
        return R.RecoveryCancelRequest(
            1,
            s.mode,
            s.mode == LEGACY ? bytes32(0) : s.keyId,
            s.policyEpoch,
            account.guardianSetVersion(),
            r.recoveryNonce,
            _digest(r),
            r.validAfter,
            r.validUntil
        );
    }

    function _cd(R.RecoveryCancelRequest memory c) internal view returns (bytes32) {
        return keccak256(abi.encode(CANCEL, block.chainid, address(account), EP, c));
    }

    function _sig(bytes32 key, bytes32 digest) internal pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(key, digest)), new bytes(2388));
    }

    function _proof(uint8 index, bytes32 digest) internal view returns (bytes memory) {
        return _sig(account.guardianState(index).pkHash, digest);
    }

    function _vote(R.RecoveryRequest memory r, uint8 i) internal view returns (bytes memory) {
        return abi.encodeCall(R.approvePQRecovery, (r, i, _proof(i, _digest(r))));
    }

    function _veto(R.RecoveryCancelRequest memory c, uint8 i) internal view returns (bytes memory) {
        return abi.encodeCall(R.approveRecoveryCancellation, (c, i, _proof(i, _cd(c))));
    }

    function _finish(R.RecoveryRequest memory r) internal view returns (bytes memory) {
        return _finishWith(r, 11);
    }

    function _finishWith(R.RecoveryRequest memory r, uint256 tag) internal view returns (bytes memory) {
        return
            abi.encodeCall(R.finalizePQRecovery, (r, _material(r.targetSlot, tag), _pop(r.targetSlot, tag, _digest(r))));
    }

    function _expire(R.RecoveryRequest memory r) internal pure returns (bytes memory) {
        return abi.encodeCall(R.expireRecovery, (r));
    }

    function _send(bytes memory data) internal {
        vm.prank(RELAY);
        (bool ok, bytes memory result) = address(account).call(data);
        if (!ok) assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
    }

    function _queue(R.RecoveryRequest memory r) internal {
        _send(_vote(r, 0));
        _send(_vote(r, 1));
        (, bytes32 d, uint48 when, uint48 end) = account.recoveryState();
        assertEq(d, _digest(r));
        assertEq(when, block.timestamp + 48 hours);
        assertEq(end, r.validUntil);
    }

    function _idle(uint64 expected) internal view {
        (uint64 n, bytes32 d, uint48 when, uint48 end) = account.recoveryState();
        assertEq(n, expected);
        assertEq(d, 0);
        assertEq(when, 0);
        assertEq(end, 0);
    }

    function _first(bytes32 digest, bool cancellation) internal view returns (bytes32) {
        return vm.load(address(account), keccak256(abi.encode(digest, base + (cancellation ? 3 : 2))));
    }

    // Include the full registry (including Mode A and A/T), all guardian slots, both packed
    // queue words and the winning/pending vote slots addressed by the attempted call.
    function _snapshot(bytes32 digest, bytes32 cancellation) internal view returns (bytes32) {
        bytes32[63] memory slots;
        for (uint256 i; i < 48; ++i) {
            slots[i] = _load(k + i);
        }
        for (uint256 i; i < 13; ++i) {
            slots[48 + i] = _load(g + i);
        }
        slots[61] = _load(base);
        slots[62] = _load(base + 1);
        return keccak256(
            abi.encode(
                slots,
                _first(slots[62], false),
                _first(digest, false),
                _first(cancellation, true),
                address(account).balance
            )
        );
    }

    function _tuple(bytes memory data, uint256 size) private pure returns (bytes memory result) {
        result = new bytes(size);
        assembly ("memory-safe") { mcopy(add(result, 32), add(data, 36), size) }
    }

    function _rejectAs(address sender, bytes memory data, bytes4 reason) internal returns (uint256 used) {
        bytes32 digest;
        bytes32 cancellation;
        // Only the first four bytes identify a call or revert.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes4 selector = bytes4(data);
        if (
            data.length >= 4 + 13 * 32
                && (selector == R.approvePQRecovery.selector
                    || selector == R.finalizePQRecovery.selector
                    || selector == R.expireRecovery.selector)
        ) {
            digest = keccak256(
                bytes.concat(abi.encode(DOMAIN, block.chainid, address(account), EP), _tuple(data, 13 * 32))
            );
        }
        if (data.length >= 4 + 9 * 32 && selector == R.approveRecoveryCancellation.selector) {
            cancellation =
                keccak256(bytes.concat(abi.encode(CANCEL, block.chainid, address(account), EP), _tuple(data, 9 * 32)));
        }
        bytes32 beforeHash = _snapshot(digest, cancellation);
        vm.recordLogs();
        if (sender != address(this)) vm.prank(sender);
        uint256 start = gasleft();
        (bool ok, bytes memory ret) = address(account).call(data);
        used = start - gasleft();
        assertFalse(ok);
        if (reason == 0) {
            // Solidity's dispatcher rejects truncated tuples and unknown selectors with empty data.
            assertEq(ret.length, 0);
        } else {
            assertGe(ret.length, 4);
            // forge-lint: disable-next-line(unsafe-typecast)
            assertEq(bytes4(ret), reason);
            if (reason == 0x4e487b71) assertEq(ret, abi.encodeWithSelector(reason, uint256(0x11)));
        }
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(_snapshot(digest, cancellation), beforeHash);
    }

    function _reject(bytes memory data, bytes4 reason) internal {
        _rejectAs(RELAY, data, reason);
    }

    function _op(uint8 operation, bytes memory payload) internal view returns (PackedUserOperation memory op) {
        return _signedOp(operation, payload, OWNER_KEY);
    }

    function _signedOp(uint8 operation, bytes memory payload, uint256 owner)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        Keys.State memory s = account.registryState();
        op = Ops.make(address(account), 0, address(9), 0, "");
        bytes32 id = s.mode == LEGACY ? bytes32(0) : s.keyId;
        op.callData = Ops.route(operation, s.mode, id, s.policyEpoch, payload);
        Sig.Envelope memory env = Sig.Envelope(1, s.mode, id, s.policyEpoch, 0, 0, "", "");
        bytes32 h =
            Sig.signingDigest(M.domain(operation), block.chainid, address(account), EP, keccak256(op.callData), env);
        if (s.mode != PQ) env.ecdsaSignature = _ecdsa(owner, h);
        if (s.mode != LEGACY) env.mldsaSignature = _sig(s.publicKeyHash, h);
        op.signature = abi.encode(env);
    }

    function _execute(PackedUserOperation memory op) internal {
        bytes32 h = keccak256(op.callData);
        vm.startPrank(EP);
        assertEq(account.validateUserOp(op, h, 0), 0);
        account.executeUserOp(op, h);
        vm.stopPrank();
    }
}
