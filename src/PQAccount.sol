// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PQSignature} from "./PQSignature.sol";
import {UserOperation} from "./UserOperation.sol";

interface IEntryPointLike {
    function getUserOpHash(UserOperation.PackedUserOperation calldata op) external view returns (bytes32);
}

/// @title PQAccount — a persistent smart-account whose ONLY signing authority is a hash-based
///        (post-quantum) Merkle root. secp256k1 never enters the authority chain: the account
///        is factory-deployed (see BootstrapSweep), and every spend is verified with
///        PQSignature over a fully binding digest.
/// @notice Identity is permanent (assets, allowances, DeFi positions never move);
///       "key rotation" is bookkeeping (swap the Merkle root), not an asset migration.
/// @dev Prototype simplifications (see README):
///      * MockEntryPoint trust model; no deposits/aggregator/gas economics.
///      * Monotonic leaf consumption: any leaf >= usedLeaves is accepted, and every leaf below
///        the one used is burned. Old leaves are refused, so a stale signer gets a revert. And a
///        signer can always move past a leaf whose signature went public without landing (failed,
///        dropped or fee-bumped op) instead of signing with it again. A second signature from
///        one Winternitz key is what enables forgery; skipping a key costs nothing. The other
///        half of the rule is off-chain: never sign twice with a leaf (scripts/demo_state_safety.mjs).
///      * 256 signatures per root (HEIGHT=8) => rotation cadence is forced by design. The last
///        leaf is reserved for rotateRoot, so spending can never exhaust a tree into a lockout.
contract PQAccount {
    address public immutable entryPoint;
    bytes32 public merkleRoot;      // THE public key. Public, and safe to be.
    uint32 public usedLeaves;       // lowest leaf still accepted; every leaf below it is spent or burned
    uint256 public rotationEpoch;   // monotonic rotation counter, bound into rotation digests

    /// @notice Spends may never use this leaf; only rotateRoot may.
    uint32 public constant ROTATION_LEAF = uint32(PQSignature.LEAVES - 1);

    event RootRotated(bytes32 indexed oldRoot, bytes32 indexed newRoot, uint256 epoch);
    error NotEntryPoint();
    error BadLeaf();
    error LeafReservedForRotation();
    error CallFailed(bytes ret);

    constructor(address entryPoint_, bytes32 root_) {
        entryPoint = entryPoint_;
        merkleRoot = root_;
    }

    receive() external payable {}

    /// @notice Called by the entry point during validation. Signs userOpHash under its own
    ///         domain separator so a signature can never cross contexts.
    function validateUserOp(
        UserOperation.PackedUserOperation calldata op,
        bytes32 userOpHash,
        uint256 /* missingAccountFunds */
    ) external returns (uint256 validationData) {
        if (msg.sender != entryPoint) revert NotEntryPoint();

        // Digest completeness: userOpHash already binds sender/nonce/calldata/gas/chainid/
        // entryPoint (see MockEntryPoint). Domain-separate so PQ sigs here are never valid
        // for root rotations or any other purpose.
        bytes32 digest = sha256(abi.encodePacked(bytes4(0x55504F50), userOpHash)); // "UPOP"

        uint32 leaf = PQSignature.verify(merkleRoot, digest, op.signature);
        if (leaf == ROTATION_LEAF) revert LeafReservedForRotation();
        if (leaf < usedLeaves) revert BadLeaf(); // monotonic: gaps allowed, never backwards
        usedLeaves = leaf + 1;                   // burns every skipped leaf

        return 0; // SIG_VALIDATION_SUCCESS
    }

    function execute(address to, uint256 value, bytes calldata data) external {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        (bool ok, bytes memory ret) = to.call{value: value}(data);
        if (!ok) assembly { revert(add(ret, 32), mload(ret)) }
    }

    /// @notice ERC-8403-style root rotation, signed by the CURRENT root (authorizing the next).
    ///         The authorization signature itself is hash-based and consumes one leaf of the
    ///         old tree; after rotation, old-tree signatures can no longer validate anything.
    function rotateRoot(bytes32 newRoot, bytes calldata sig) external {
        bytes32 digest = sha256(abi.encodePacked(
            bytes4(0x524F5441),        // "ROTA" — distinct context from "UPOP"
            block.chainid,
            address(this),
            rotationEpoch,             // prevents rotation replay across epochs
            newRoot
        ));
        uint32 leaf = PQSignature.verify(merkleRoot, digest, sig);
        if (leaf < usedLeaves) revert BadLeaf(); // may use ROTATION_LEAF; the whole tree retires here

        emit RootRotated(merkleRoot, newRoot, rotationEpoch);
        merkleRoot = newRoot;
        usedLeaves = 0;
        rotationEpoch += 1;
    }
}
