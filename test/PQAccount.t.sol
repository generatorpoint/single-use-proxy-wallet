// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {MockEntryPoint} from "../src/MockEntryPoint.sol";
import {UserOperation} from "../src/UserOperation.sol";
import {PQSignature} from "../src/PQSignature.sol";

/// Core lifecycle + digest-binding tests. The adversarial suite is Attacks.t.sol.
contract PQAccountTest is Test {
    MockEntryPoint ep;
    PQAccount account;
    bytes32 root0;

    uint256 constant LEAF_NONE = type(uint256).max;

    function setUp() public {
        ep = new MockEntryPoint();
        root0 = pqRoot(0);
        account = new PQAccount(address(ep), root0);
        vm.deal(address(account), 1 ether);
    }

    // ---- signer plumbing (ffi into scripts/signer.mjs) ----

    function pqRoot(uint256 epoch) internal returns (bytes32) {
        string[] memory cmd = new string[](4);
        cmd[0] = "node"; cmd[1] = "scripts/signer.mjs"; cmd[2] = "root"; cmd[3] = vm.toString(epoch);
        return abi.decode(vm.ffi(cmd), (bytes32));
    }

    function pqSign(uint256 epoch, bytes32 digest, uint256 leaf) internal returns (bytes memory) {
        string[] memory cmd = new string[](6);
        cmd[0] = "node"; cmd[1] = "scripts/signer.mjs"; cmd[2] = "sign";
        cmd[3] = vm.toString(epoch); cmd[4] = vm.toString(digest); cmd[5] = vm.toString(leaf);
        return vm.ffi(cmd);
    }

    function buildOp(uint256 nonce, address to, uint256 value, bytes memory data)
        internal view returns (UserOperation.PackedUserOperation memory op)
    {
        op.sender = address(account);
        op.nonce = nonce;
        op.callData = abi.encodeCall(PQAccount.execute, (to, value, data));
        op.accountGasLimits = bytes32(abi.encodePacked(uint128(10_000_000), uint128(10_000_000)));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32(abi.encodePacked(uint128(1 gwei), uint128(1 gwei)));
    }

    function opDigest(UserOperation.PackedUserOperation memory op) internal view returns (bytes32) {
        // same construction as PQAccount.validateUserOp
        return sha256(abi.encodePacked(bytes4(0x55504F50), ep.getUserOpHash(op)));
    }

    function finalize(UserOperation.PackedUserOperation memory op, uint256 leaf)
        internal returns (UserOperation.PackedUserOperation memory)
    {
        op.signature = pqSign(0, opDigest(op), leaf);
        return op;
    }

    // ---- happy path ----

    function test_KAT_validUserOp_executesTransfer() public {
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = finalize(buildOp(0, bob, 0.1 ether, ""), 0);

        ep.handle(op);

        assertEq(bob.balance, 0.1 ether);
        assertEq(account.usedLeaves(), 1);
    }

    function test_memory_signatureIs1348Bytes() public pure {
        // sanity on layout: 4 + 34*32 + 8*32
        assertEq(PQSignature.SIG_LEN, 1348);
    }

    // ---- digest completeness: every raceable field is bound ----

    function test_tamperRecipient_fails() public {
        address payable bob = payable(makeAddr("bob"));
        address payable mallory = payable(makeAddr("mallory"));

        // honest user signs a userOp paying bob
        UserOperation.PackedUserOperation memory op = finalize(buildOp(0, bob, 0.1 ether, ""), 0);

        // attacker (armed with unlimited compute and the visible signature) swaps in a new
        // recipient. New callData => new userOpHash => signature no longer binds. With ECDSA,
        // "unlimited compute" here would mean key recovery; with hash-based sigs it buys nothing.
        op.callData = abi.encodeCall(PQAccount.execute, (mallory, 0.1 ether, ""));

        vm.expectRevert(PQSignature.BadSignature.selector);
        ep.handle(op);
        assertEq(mallory.balance, 0);
    }

    function test_tamperNonce_fails() public {
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = finalize(buildOp(0, bob, 0.1 ether, ""), 0);
        op.nonce = 1; // griefing double-send attempt
        vm.expectRevert(PQSignature.BadSignature.selector);
        ep.handle(op);
    }

    function test_tamperGas_fails() public {
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = finalize(buildOp(0, bob, 0.1 ether, ""), 0);
        op.gasFees = bytes32(abi.encodePacked(uint128(2 gwei), uint128(1 gwei)));
        vm.expectRevert(PQSignature.BadSignature.selector);
        ep.handle(op);
    }

    function test_crossAccountReplay_fails() public {
        // Second account with the SAME root: a signature is still bound to its sender via hash.
        PQAccount twin = new PQAccount(address(ep), root0);
        vm.deal(address(twin), 1 ether);

        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = finalize(buildOp(0, bob, 0.1 ether, ""), 0);
        op.sender = address(twin); // same root, different account
        vm.expectRevert(PQSignature.BadSignature.selector);
        ep.handle(op);
    }

    // ---- one-time key discipline (on-chain reuse guard) ----

    function test_replay_exactTx_fails() public {
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = finalize(buildOp(0, bob, 0.1 ether, ""), 0);
        ep.handle(op);
        vm.expectRevert(PQAccount.BadLeaf.selector); // leaf 0 < usedLeaves (the nonce guard would fire too)
        ep.handle(op);
    }

    function test_leafSkip_burnsSkippedLeaves() public {
        // A signer may skip ahead (e.g. past leaves whose signatures went public without landing);
        // everything skipped is burned and can never be used again.
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = buildOp(0, bob, 0.1 ether, "");
        op.signature = pqSign(0, opDigest(op), 5); // skipping leaves 0..4
        ep.handle(op);
        assertEq(account.usedLeaves(), 6);

        UserOperation.PackedUserOperation memory back = buildOp(1, bob, 0.1 ether, "");
        back.signature = pqSign(0, opDigest(back), 3); // a burned leaf
        vm.expectRevert(PQAccount.BadLeaf.selector);
        ep.handle(back);
    }

    // ---- last leaf reserved for rotation (no lockout by exhaustion) ----

    function test_lastLeaf_refusedForSpends() public {
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = buildOp(0, bob, 0.1 ether, "");
        op.signature = pqSign(0, opDigest(op), PQSignature.LEAVES - 1);
        vm.expectRevert(PQAccount.LeafReservedForRotation.selector);
        ep.handle(op);
    }

    function test_lastLeaf_alwaysLeavesRotationPossible() public {
        // Spend up to the last spendable leaf, then rotate out with the reserved one.
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = buildOp(0, bob, 0.1 ether, "");
        op.signature = pqSign(0, opDigest(op), PQSignature.LEAVES - 2);
        ep.handle(op);
        assertEq(account.usedLeaves(), account.ROTATION_LEAF());

        bytes32 root1 = pqRoot(1);
        bytes32 rotaDigest = sha256(abi.encodePacked(
            bytes4(0x524F5441), block.chainid, address(account), account.rotationEpoch(), root1
        ));
        account.rotateRoot(root1, pqSign(0, rotaDigest, account.ROTATION_LEAF()));
        assertEq(account.merkleRoot(), root1);
        assertEq(account.usedLeaves(), 0);
    }

    // ---- rotation: ERC-8403-style root swap signed by the old root ----

    function test_rotateRoot_thenOldSigsDeadNewSigsLive() public {
        // Authorize a new tree (epoch 1) with leaf 0 of the current tree (epoch 0).
        bytes32 root1 = pqRoot(1);
        bytes32 rotaDigest = sha256(abi.encodePacked(
            bytes4(0x524F5441), block.chainid, address(account), account.rotationEpoch(), root1
        ));
        account.rotateRoot(root1, pqSign(0, rotaDigest, 0));
        assertEq(account.merkleRoot(), root1);
        assertEq(account.usedLeaves(), 0);
        assertEq(account.rotationEpoch(), 1);

        // Old-epoch spend signatures are dead at the new root: sign a spend with leaf 1 of
        // the OLD tree (leaf 0 was consumed authorizing the rotation) — Merkle root mismatch.
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory stale = buildOp(0, bob, 0.1 ether, "");
        stale.signature = pqSign(0, opDigest(stale), 1);
        vm.expectRevert(PQSignature.BadSignature.selector);
        ep.handle(stale);

        // New spend under the new root works (leaf 0 of epoch 1 tree). Nonce 0: the stale op
        // never landed, and nonces are strictly sequential.
        UserOperation.PackedUserOperation memory op = buildOp(0, bob, 0.1 ether, "");
        op.signature = pqSign(1, opDigest(op), 0);
        ep.handle(op);
        assertEq(bob.balance, 0.1 ether);
    }

    function test_rotateReplay_fails() public {
        bytes32 root1 = pqRoot(1);
        bytes32 rotaDigest = sha256(abi.encodePacked(
            bytes4(0x524F5441), block.chainid, address(account), account.rotationEpoch(), root1
        ));
        bytes memory sig = pqSign(0, rotaDigest, 0);
        account.rotateRoot(root1, sig);
        // replaying the rotation authorization must fail (leaf consumed under old epoch AND
        // epoch counter changed)
        vm.expectRevert();
        account.rotateRoot(root1, sig);
    }

    // ---- gas reality check ----
    // Honest measurement of a NAIVE Solidity hash-based verifier: 34 chains x ~127 avg chain
    // steps = ~4300 SHA-256 compressions in an EVM loop => ~5M gas total. The memo's
    // ~150-200k figure for leanSPHINCS assumes a dedicated SHA precompile (~90 gas/hash =>
    // ~390k for the hashes alone) plus optimized implementations, and ultimately recursive
    // STARK aggregation (EIP-8288) for near-ecrecover cost. This test pins the gap between
    // "works today on an L2" (yes, ~5M) and "roadmap cost" (still future work).

    function test_gas_validationAndExecution() public {
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = finalize(buildOp(0, bob, 0.1 ether, ""), 0);

        uint256 gasBefore = gasleft();
        ep.handle(op);
        uint256 used = gasBefore - gasleft();
        console2.log("handle(validUserOp) gas used (naive Solidity verifier):", used);
        assertTrue(used < 6_000_000, "fits an L2 tx / eth_call-class gas budget, but far above roadmap numbers");
    }
}
