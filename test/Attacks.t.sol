// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {PQAccount} from "../src/PQAccount.sol";
import {MockEntryPoint} from "../src/MockEntryPoint.sol";
import {UserOperation} from "../src/UserOperation.sol";
import {BootstrapSweep} from "../src/BootstrapSweep.sol";
import {IERC20Minimal} from "../src/BootstrapSweep.sol";
import {PQSignature} from "../src/PQSignature.sol";
import {MockToken} from "../src/test-helpers/MockToken.sol";

/// Attacks.t.sol — the deliverable that matters: mechanically attempt the races the memo
/// says are eliminated, and show them fail. Comments map each test to the memo's threat model.
contract AttacksTest is Test {
    MockEntryPoint ep;
    PQAccount account;
    bytes32 root0;

    function setUp() public {
        ep = new MockEntryPoint();
        root0 = pqRoot(0);
        account = new PQAccount(address(ep), root0);
        vm.deal(address(account), 1 ether);
    }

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

    function buildOp(uint256 nonce, address to, uint256 value)
        internal view returns (UserOperation.PackedUserOperation memory op)
    {
        op.sender = address(account);
        op.nonce = nonce;
        op.callData = abi.encodeCall(PQAccount.execute, (to, value, ""));
        op.accountGasLimits = bytes32(abi.encodePacked(uint128(10_000_000), uint128(10_000_000)));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32(abi.encodePacked(uint128(1 gwei), uint128(1 gwei)));
    }

    function opDigest(UserOperation.PackedUserOperation memory op) internal view returns (bytes32) {
        return sha256(abi.encodePacked(bytes4(0x55504F50), ep.getUserOpHash(op)));
    }

    /// ATTACK 1 — "mempool race" (memo §2 Limitation 1), with a hypothetical CRQC.
    /// Adversary sees the in-flight signature (all 1348 bytes of revealed hash-chain values),
    /// "recovers" nothing (there is nothing algebraic to recover), and tries to front-run a
    /// competing transaction to themselves. Every mutation of the raced transaction changes
    /// the signed digest; a re-forgery would require SHA-256 preimages.
    function test_attack_mempoolRace_withQuantumFrontRunner() public {
        address payable victim = payable(makeAddr("victim"));
        address payable attacker = payable(makeAddr("attacker"));

        // Honest tx: pay `victim`, published to the "mempool" (i.e., visible to everyone).
        UserOperation.PackedUserOperation memory op = buildOp(0, victim, 0.5 ether);
        op.signature = pqSign(0, opDigest(op), 0);

        // Attacker races a modified copy: same signature, redirect the funds.
        UserOperation.PackedUserOperation memory raced = op;
        raced.callData = abi.encodeCall(PQAccount.execute, (attacker, 0.5 ether, ""));

        vm.expectRevert(PQSignature.BadSignature.selector);
        ep.handle(raced);
        assertEq(attacker.balance, 0, "quantum front-runner stole funds");
        console2.log("race attack blocked: attacker sees signature, still cannot redirect");
    }

    /// ATTACK 2 — cross-context forgery. A signature from one context (spend) replayed in
    /// another (root rotation). Domain separators ("UPOP" vs "ROTA") must separate contexts.
    function test_attack_spendSignatureReplayedAsRootRotation() public {
        address payable bob = payable(makeAddr("bob"));
        UserOperation.PackedUserOperation memory op = buildOp(0, bob, 0.001 ether);
        bytes memory spendSig = pqSign(0, opDigest(op), 0);

        bytes32 evilRoot = bytes32(uint256(0xdead));
        vm.expectRevert(PQSignature.BadSignature.selector);
        account.rotateRoot(evilRoot, spendSig);
    }


    /// ATTACK 3 — restore/rollback. User restores a stale phone: signer state is behind.
    /// On-chain guard: monotonic leaf consumption. The stale leaf was already spent => revert.
    /// (Off-chain twin: scripts/demo_state_safety.mjs refuses double-use BEFORE signing.)
    function test_attack_staleWalletRestore_hitsOnChainGuard() public {
        address payable bob = payable(makeAddr("bob"));
        address payable carol = payable(makeAddr("carol"));

        // Two spends from two devices (correctly sequenced): leaf 0, leaf 1.
        UserOperation.PackedUserOperation memory op1 = buildOp(0, bob, 0.1 ether);
        op1.signature = pqSign(0, opDigest(op1), 0);
        ep.handle(op1);

        UserOperation.PackedUserOperation memory op2 = buildOp(1, carol, 0.1 ether);
        op2.signature = pqSign(0, opDigest(op2), 1);
        ep.handle(op2);

        // Stale device (restored, still thinks leaf 1 is next) signs a THIRD spend with leaf 1.
        UserOperation.PackedUserOperation memory stale = buildOp(2, bob, 0.9 ether);
        stale.signature = pqSign(0, opDigest(stale), 1); // stale leaf — its secrets were leaked
        vm.expectRevert(PQAccount.BadLeaf.selector);
        ep.handle(stale);
    }

    /// ATTACK 4 — bootstrap sweep abuse. The bridge must be owner-only and must be gone.
    function test_attack_bootstrapSweep_accessControlAndBurn() public {
        address alice = makeAddr("alice");
        address mallory = makeAddr("mallory");
        vm.deal(alice, 1 ether);

        MockToken token = new MockToken();
        BootstrapSweep sweep;
        vm.prank(alice);
        sweep = new BootstrapSweep(address(ep));

        IERC20Minimal[] memory tokens = new IERC20Minimal[](1);
        tokens[0] = IERC20Minimal(address(token));

        vm.startPrank(mallory);
        vm.expectRevert(BootstrapSweep.NotOwner.selector);
        sweep.bootstrap(root0, payable(mallory), tokens);
        vm.stopPrank();

        // Legit ceremony: alice funds the bridge and burns it. The PQ account address is
        // known in advance (CREATE2) — the counterfactual-funding property of the original idea.
        address pqAddr = sweep.predict(root0);

        vm.startPrank(alice);
        token.mint(alice, 1000 ether);
        token.transfer(address(sweep), 1000 ether);
        (bool ok, ) = address(sweep).call{value: 0.5 ether}("");
        require(ok);
        sweep.bootstrap(root0, payable(alice), tokens); // ends in SELFDESTRUCT (no return data)
        vm.stopPrank();

        assertEq(address(pqAddr).balance, 0.5 ether);
        assertGt(pqAddr.code.length, 0, "PQ account was not deployed");
        assertEq(token.balanceOf(pqAddr), 1000 ether);
        assertEq(address(sweep).balance, 0, "bridge still holds ether");

        // EIP-6780: selfdestruct drains rather than erases. The real invariant is that the
        // bridge can NEVER hold value again: a second ceremony collides on the CREATE2 address.
        vm.prank(alice);
        vm.expectRevert(); // CREATE2 collision: address already has code
        sweep.bootstrap(root0, payable(alice), tokens);

        console2.log("bootstrap: funds now in PQ account; the only secp256k1 exposure is a drained, abandoned EOA");
    }

    /// ATTACK 5 — forced one-time-key reuse after a failed op. The failed op's signature is
    /// public, so its leaf must never sign again: two signatures from one Winternitz key let
    /// anyone forge a third with modest classical compute. The old rule (leaf == usedLeaves)
    /// left only two choices: re-sign the exposed leaf, or be stuck forever. Monotonic
    /// consumption lets the retry take a fresh leaf.
    function test_attack_failedOpRetry_usesFreshLeaf() public {
        address payable bob = payable(makeAddr("bob"));

        UserOperation.PackedUserOperation memory failed = buildOp(0, bob, 5 ether); // > balance
        failed.signature = pqSign(0, opDigest(failed), 0);
        vm.expectRevert();
        ep.handle(failed);
        assertEq(account.usedLeaves(), 0); // leaf 0 not consumed on chain, but its signature is public

        UserOperation.PackedUserOperation memory retry = buildOp(0, bob, 0.5 ether);
        retry.signature = pqSign(0, opDigest(retry), 1); // fresh leaf; leaf 0 never signs again
        ep.handle(retry);
        assertEq(bob.balance, 0.5 ether);
        assertEq(account.usedLeaves(), 2); // leaf 0 burned

        // Stand-in for a forgery at the exposed leaf: dead once the retry lands.
        UserOperation.PackedUserOperation memory forged = buildOp(1, payable(makeAddr("attacker")), 0.5 ether);
        forged.signature = pqSign(0, opDigest(forged), 0);
        vm.expectRevert(PQAccount.BadLeaf.selector);
        ep.handle(forged);
    }

    /// ATTACK 6 — fee bump. Raising the fee means re-signing (gas fields are in the digest).
    /// The bump keeps the nonce and takes a fresh leaf, so both versions can sit in the
    /// mempool at once without any key signing twice, and at most one of them can land.
    function _feeBumpPair(address to)
        internal
        returns (UserOperation.PackedUserOperation memory original, UserOperation.PackedUserOperation memory bumped)
    {
        original = buildOp(0, to, 0.5 ether);
        original.signature = pqSign(0, opDigest(original), 0);

        bumped = buildOp(0, to, 0.5 ether); // same nonce
        bumped.gasFees = bytes32(abi.encodePacked(uint128(3 gwei), uint128(3 gwei)));
        bumped.signature = pqSign(0, opDigest(bumped), 1); // fresh leaf
    }

    function test_attack_feeBump_originalLandsFirst_bumpRejected() public {
        address payable bob = payable(makeAddr("bob"));
        (UserOperation.PackedUserOperation memory original, UserOperation.PackedUserOperation memory bumped) =
            _feeBumpPair(bob);

        ep.handle(original);
        vm.expectRevert(bytes("bad nonce"));
        ep.handle(bumped);
        assertEq(bob.balance, 0.5 ether, "paid exactly once");
    }

    function test_attack_feeBump_bumpLandsFirst_originalRejected() public {
        address payable bob = payable(makeAddr("bob"));
        (UserOperation.PackedUserOperation memory original, UserOperation.PackedUserOperation memory bumped) =
            _feeBumpPair(bob);

        ep.handle(bumped);
        vm.expectRevert(PQAccount.BadLeaf.selector);
        ep.handle(original);
        assertEq(bob.balance, 0.5 ether, "paid exactly once");
    }

    /// ATTACK 7 — reordering pipelined ops. Because leaves can be skipped, landing a later op
    /// first would burn an earlier op's leaf and silently drop it. Sequential nonces prevent that.
    function test_attack_reorderPipelinedOps_rejected() public {
        address payable bob = payable(makeAddr("bob"));
        address payable carol = payable(makeAddr("carol"));

        UserOperation.PackedUserOperation memory first = buildOp(0, bob, 0.1 ether);
        first.signature = pqSign(0, opDigest(first), 0);
        UserOperation.PackedUserOperation memory second = buildOp(1, carol, 0.1 ether);
        second.signature = pqSign(0, opDigest(second), 1);

        vm.expectRevert(bytes("bad nonce"));
        ep.handle(second);

        ep.handle(first);
        ep.handle(second);
        assertEq(bob.balance, 0.1 ether);
        assertEq(carol.balance, 0.1 ether);
    }
}