// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {UserOperation} from "./UserOperation.sol";
import {PQAccount} from "./PQAccount.sol";

/// @title MockEntryPoint — minimal ERC-4337-flavored entry point for the prototype.
/// @notice Stands in for the future native VERIFY frame (EIP-8141): the piece that matters
///         is that a trusted injector computes the binding hash and calls account validation;
///         secp256k1 transaction signatures are irrelevant to account security here.
/// @dev No deposits, no aggregation, no gas charging, no reputation. Prototype only.
contract MockEntryPoint {
    mapping(address => uint256) public nextNonce;

    /// @dev Binds EVERYTHING a front-runner might want to change: sender, nonce, calldata,
    ///      gas params, chain id, and this entry point's address.
    function getUserOpHash(UserOperation.PackedUserOperation calldata op) public view returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes4(0x48415348), // "HASH"
            op.sender,
            op.nonce,
            keccak256(op.callData),
            op.accountGasLimits,
            op.preVerificationGas,
            op.gasFees,
            block.chainid,
            address(this)
        ));
    }

    function handle(UserOperation.PackedUserOperation calldata op) external {
        bytes32 hash = getUserOpHash(op);

        uint256 validationData = PQAccount(payable(op.sender)).validateUserOp(op, hash, 0);
        require(validationData == 0, "signature validation failed");

        // Strictly sequential, as in ERC-4337. A retry reuses its op's nonce with a fresh leaf, so
        // at most one of the two can land. It also stops reordering: since leaves can be skipped,
        // landing a later op first would otherwise burn an earlier op's leaf and silently drop it.
        require(op.nonce == nextNonce[op.sender], "bad nonce");
        nextNonce[op.sender] = op.nonce + 1;

        (bool ok, bytes memory ret) = op.sender.call(op.callData);
        if (!ok) assembly { revert(add(ret, 32), mload(ret)) }
    }
}
