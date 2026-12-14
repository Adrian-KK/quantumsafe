// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IEntryPoint} from "@account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/interfaces/PackedUserOperation.sol";
import {MLDSAKeyFactory, MLDSAKeys} from "mldsa-solidity/MLDSAKeyFactory.sol";
import {ML_DSA_44} from "mldsa-solidity/IMLDSAVerifier.sol";
import {AccountFactory} from "../../src/account/AccountFactory.sol";
import {QuantumSafeAccount} from "../../src/account/QuantumSafeAccount.sol";
import {ManagementCodec as Management} from "../../src/codec/ManagementCodec.sol";
import {SignatureEnvelopeCodec as Signature} from "../../src/codec/SignatureEnvelopeCodec.sol";
import {StorageMode} from "../../src/registry/AccountPolicy.sol";
import {KeyRegistryStorage as Registry} from "../../src/registry/KeyRegistryStorage.sol";
import {GuardianStorage as Guardians} from "../../src/registry/GuardianStorage.sol";
import {MLDSAValidator} from "../../src/validators/MLDSAValidator.sol";
import {AnvilTestKeys} from "./AnvilTestKeys.sol";
import {EntryPointFixture} from "./EntryPointFixture.sol";
import {LegacyUserOp as Ops} from "./LegacyUserOp.sol";
import {MLDSAPreparation as Prep} from "./MLDSAPreparation.sol";
import {Phase4Operations as Phase4} from "./Phase4Operations.sol";

abstract contract Phase6Operations is Test {
    string private constant FIXTURE = "./test/fixtures/phase6-migration.json";
    IEntryPoint internal ep;
    MLDSAKeyFactory internal keyFactory;
    MLDSAValidator internal validator;
    QuantumSafeAccount internal accountA;
    QuantumSafeAccount internal accountB;
    address internal constant RECIPIENT = address(0xBEEF);
    bytes32 internal constant OP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    bytes32 internal constant OP_REVERT = keccak256("UserOperationRevertReason(bytes32,address,uint256,bytes)");

    // Foundry's JSON cheatcode orders tuple fields alphabetically.
    struct PublicCase {
        bytes callData;
        uint256 callGas;
        uint256 epoch;
        string expected;
        uint256 guardianVersionBefore;
        uint256 keyVersionBefore;
        uint256 materialBytes;
        uint256 mode;
        uint256 nonce;
        uint256 operation;
        uint256 popBytes;
        bytes32 popDigest;
        uint256 preVerificationGas;
        bytes signature;
        bytes32 signingDigest;
        bytes32 userOpHash;
        uint256 verificationGas;
    }

    function setUp() public virtual {
        vm.chainId(Phase4.CHAIN_ID);
        vm.fee(1 gwei);
        vm.txGasPrice(2 gwei);
        ep = EntryPointFixture.mount();
        vm.startBroadcast(Phase4.OWNER);
        keyFactory = new MLDSAKeyFactory();
        validator = new MLDSAValidator(address(keyFactory));
        AccountFactory factoryA = new AccountFactory(ep, StorageMode.A, validator, 48 hours);
        AccountFactory factoryB = new AccountFactory(ep, StorageMode.B, validator, 48 hours);
        vm.stopBroadcast();
        accountA = _deploy(factoryA, ".accounts.A");
        accountB = _deploy(factoryB, ".accounts.B");
    }

    function _deploy(AccountFactory factory, string memory path) private returns (QuantumSafeAccount account) {
        account = factory.createAccount(Phase4.OWNER, Phase4.SALT);
        vm.pauseGasMetering();
        address fixtureAddress = this.fixtureAccount(path);
        vm.resumeGasMetering();
        assertEq(address(account), fixtureAddress);
        vm.deal(address(this), 2 ether);
        ep.depositTo{value: 1 ether}(address(account));
        vm.deal(address(account), 1 ether);
    }

    function fixtureAccount(string calldata path) external view returns (address) {
        return vm.parseJsonAddress(vm.readFile(FIXTURE), string.concat(path, ".address"));
    }

    function _prefix(QuantumSafeAccount account) internal view returns (string memory) {
        return account == accountA ? ".accounts.A" : ".accounts.B";
    }

    function _case(QuantumSafeAccount account, string memory label) internal returns (PackedUserOperation memory op) {
        bytes32 hash;
        // Exclude host-file JSON decoding from test EVM gas. All account and EntryPoint frames are metered.
        vm.pauseGasMetering();
        (op, hash) = this.fixtureOp(address(account), string.concat(_prefix(account), ".cases.", label));
        vm.resumeGasMetering();
        assertEq(ep.getUserOpHash(op), hash, label);
    }

    function fixtureOp(address sender, string calldata path)
        external
        view
        returns (PackedUserOperation memory op, bytes32 hash)
    {
        PublicCase memory entry = abi.decode(vm.parseJson(vm.readFile(FIXTURE), path), (PublicCase));
        op.sender = sender;
        op.nonce = entry.nonce;
        op.callData = entry.callData;
        op.signature = entry.signature;
        op.preVerificationGas = entry.preVerificationGas;
        op.accountGasLimits = bytes32((entry.verificationGas << 128) | entry.callGas);
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
        hash = entry.userOpHash;
    }

    function _publicKey(string memory label) internal returns (bytes memory material) {
        vm.pauseGasMetering();
        material = this.fixtureKey(label);
        vm.resumeGasMetering();
    }

    function fixtureKey(string calldata label) external view returns (bytes memory) {
        return vm.parseJsonBytes(vm.readFile(FIXTURE), string.concat(".keys.", label, ".material"));
    }

    function fixtureSteps(string calldata prefix) external view returns (string[] memory) {
        return vm.parseJsonStringArray(vm.readFile(FIXTURE), string.concat(prefix, ".journey"));
    }

    function _steps(QuantumSafeAccount account) internal returns (string[] memory journey) {
        vm.pauseGasMetering();
        journey = this.fixtureSteps(_prefix(account));
        vm.resumeGasMetering();
    }

    function _prepare(string memory label) internal {
        bytes memory material = _publicKey(label);
        Prep.prepareA(keyFactory, material);
        Prep.prepareT(keyFactory, material);
        // A/T preparation is a separate transaction from the UserOps under test.
        vm.resetGasMetering();
    }

    function _prepareAll() internal {
        _prepare("key1");
        _prepare("key2");
        _prepare("key3");
        _prepare("g0");
        _prepare("g1");
        _prepare("g2");
        _prepare("g3");
    }

    function _handle(PackedUserOperation memory op) internal {
        // Each invocation models a fresh transaction budget within the multi-step test.
        vm.resetGasMetering();
        ep.handleOps(Ops.batch(op), payable(Phase4.OWNER));
    }

    function _nonce(QuantumSafeAccount account) internal view returns (uint256) {
        return ep.getNonce(address(account), 0);
    }

    function _runThrough(QuantumSafeAccount account, string memory finalCase) internal {
        string[] memory journey = _steps(account);
        uint256 start = _nonce(account);
        for (uint256 i = start; i < journey.length; ++i) {
            _run(account, journey[i]);
            if (keccak256(bytes(journey[i])) == keccak256(bytes(finalCase))) return;
        }
        fail("Journey checkpoint not found");
    }

    function _run(QuantumSafeAccount account, string memory label) internal {
        PackedUserOperation memory op = _case(account, label);
        vm.recordLogs();
        _handle(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        _assertResult(logs, op, true);
    }

    function _assertResult(Vm.Log[] memory logs, PackedUserOperation memory op, bool success)
        internal
        view
        returns (uint256 cost)
    {
        bytes32 hash = ep.getUserOpHash(op);
        uint256 matched;
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory entry = logs[i];
            if (entry.emitter != address(ep) || entry.topics[0] != OP_EVENT || entry.topics[1] != hash) continue;
            assertEq(entry.topics[2], bytes32(uint256(uint160(op.sender))));
            (uint256 nonce, bool ok, uint256 actualCost, uint256 gasUsed) =
                abi.decode(entry.data, (uint256, bool, uint256, uint256));
            assertEq(nonce, op.nonce);
            assertEq(ok, success);
            assertGt(gasUsed, 0);
            cost = actualCost;
            ++matched;
        }
        assertEq(matched, 1);
    }

    function _assertRevertLog(Vm.Log[] memory logs, PackedUserOperation memory op, bytes memory reason) internal view {
        bytes32 hash = ep.getUserOpHash(op);
        uint256 matched;
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory entry = logs[i];
            if (entry.emitter != address(ep) || entry.topics[0] != OP_REVERT || entry.topics[1] != hash) continue;
            (uint256 nonce, bytes memory data) = abi.decode(entry.data, (uint256, bytes));
            assertEq(nonce, op.nonce);
            assertEq(data, reason);
            ++matched;
        }
        assertEq(matched, 1);
    }

    function decodeRoute(bytes calldata callData) external pure returns (Management.Header memory, bytes memory) {
        return Management.decodeHeader(callData);
    }

    function _stateHash(QuantumSafeAccount account) internal view returns (bytes32) {
        address sender = address(account);
        uint256 base = uint256(Registry.baseSlot(sender));
        uint256 gBase = uint256(Guardians.baseSlot(sender));
        bytes32[61] memory slots;
        for (uint256 i; i < 48; ++i) {
            slots[i] = vm.load(sender, bytes32(base + i));
        }
        for (uint256 i; i < 13; ++i) {
            slots[48 + i] = vm.load(sender, bytes32(gBase + i));
        }
        return keccak256(abi.encode(slots, sender.balance, RECIPIENT.balance));
    }

    function _ecdsaKey(string memory label) internal pure returns (uint256) {
        if (keccak256(bytes(label)) == keccak256("owner1")) return AnvilTestKeys.FIRST;
        return uint256(keccak256(bytes(string.concat("QuantumSafe Phase 6 public test-only ", label))));
    }

    function _ecdsaSign(bytes32 digest, string memory label) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_ecdsaKey(label), digest);
        return abi.encodePacked(r, s, v);
    }

    function _signLegacy(PackedUserOperation memory op, string memory label) internal view returns (bytes memory) {
        (Management.Header memory h,) = this.decodeRoute(op.callData);
        Signature.Envelope memory env = Signature.Envelope(1, 1, bytes32(0), h.expectedEpoch, 0, 0, "", "");
        bytes32 digest = Signature.signingDigest(
            Management.domain(h.operation), block.chainid, op.sender, address(ep), ep.getUserOpHash(op), env
        );
        env.ecdsaSignature = _ecdsaSign(digest, label);
        return abi.encode(env);
    }

    function _keyData(bytes32 pkHash) internal view returns (address a, address t) {
        return MLDSAKeys.addressesOf(address(keyFactory), ML_DSA_44, pkHash);
    }
}
