// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PQAccount} from "./PQAccount.sol";

interface IERC20Minimal {
    function balanceOf(address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
}

/// @title BootstrapSweep — the ORIGINAL single-use proxy-sweep idea, demoted to its correct
///        role: a one-time on-ramp from the leaky secp256k1 world into the PQ smart account.
/// @notice Ceremony:
///           1. User receives funds at a virgin EOA (pubkey never broadcast).
///           2. From that EOA: deploy this contract, then call bootstrap().
///           3. This deploys a PQAccount (CREATE2, counterfactual), sweeps ALL ETH + listed
///              ERC-20s into it, and selfdestructs.
///           4. The EOA's pubkey is now exposed — but it holds nothing, forever. Abandoned.
/// @dev Note on selfdestruct under EIP-6780: the bridge is DRAINED, not erased (unless created
///      in the same tx). The durable invariant is "empty and can never hold value again":
///      re-running bootstrap() collides on the CREATE2 address and reverts. That is why
///      bootstrap() returns nothing (SELFDESTRUCT yields no return data) — the PQ account
///      address is known in advance via predict(), exactly as in counterfactual funding.
/// @dev The single moment secp256k1 ever touches the user's funds is this sweep. Every future
///      spend is authorized by hash-based keys. This is where burn-after-spending earns its keep.
contract BootstrapSweep {
    address public immutable owner;
    address public immutable entryPoint;
    address public pqAccount;

    event Bootstrapped(address indexed account, uint256 ethSwept);

    error NotOwner();

    constructor(address entryPoint_) {
        owner = msg.sender;
        entryPoint = entryPoint_;
    }

    receive() external payable {}

    /// @notice Deterministic PQAccount address for a given root — known BEFORE the ceremony.
    function predict(bytes32 rootEpoch0) public view returns (address) {
        // CREATE2 hashes the FULL init code: creation bytecode ++ encoded constructor args.
        bytes memory initCode = abi.encodePacked(type(PQAccount).creationCode, abi.encode(entryPoint, rootEpoch0));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), rootEpoch0, keccak256(initCode))))));
    }

    /// @dev Void by necessity: the ceremony ends in SELFDESTRUCT, which returns no data.
    function bootstrap(bytes32 rootEpoch0, address payable refund, IERC20Minimal[] calldata tokens) external {
        if (msg.sender != owner) revert NotOwner();

        address account = address(new PQAccount{salt: rootEpoch0}(entryPoint, rootEpoch0));
        pqAccount = account;

        uint256 eth = address(this).balance;
        (bool ok, ) = account.call{value: eth}("");
        require(ok, "eth sweep failed");

        for (uint256 i = 0; i < tokens.length; ++i) {
            uint256 bal = tokens[i].balanceOf(address(this));
            if (bal > 0) {
                // best-effort: skip weird tokens rather than brick the ceremony
                try tokens[i].transfer(account, bal) {} catch {}
            }
        }

        emit Bootstrapped(account, eth);

        // Burn the bridge. Refund sends any dust (and its gas compensation) onward.
        selfdestruct(refund);
    }
}
