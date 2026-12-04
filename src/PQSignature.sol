// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title PQSignature — reduced-parameter hash-based ("post-quantum") signature verification
/// @notice A deliberately small XMSS-style construction built ONLY from SHA-256:
///           - Winternitz-256 one-time signature (OTS) chains (WOTS-like; no bitmask randomization)
///           - a binary Merkle tree of OTS public keys (the long-lived public key = 32-byte root)
///         This mirrors the structure of WOTS+ / SPHINCS+ / leanSPHINCS closely enough to
///         prototype the SECURITY PROPERTIES (one-time use, Merkle-root identity, hash-only
///         in-flight exposure) at readable gas. It is NOT production cryptography:
///           * no WOTS+ index bitmasks (real W-OTS+ uses per-chain random masks),
///           * fewer hash iterations per step than SPHINCS+ (no tweak/pk-seed randomization),
///           * tiny tree (256 leaves) => a root is good for 256 signatures, then rotate.
/// @dev Domain separators:
///          chain step   : 0xC0 || v || uint8(chainIdx) || uint16(stepIdx)
///          leaf seed    : "SEED"(0x5E3D1CE7) || uint32(epoch) || uint32(leaf) || baseSeed
///          chain secret : "WTS\0"(0x57370000) || uint8(chainIdx) || leafSeed
///          OTS pubkey   : "OTPK" || e_0 || ... || e_33
///          Merkle leaf  : 0x00 || otPk          Merkle node: 0x01 || L || R
///        Signature layout: uint32 leafIndex || y_0..y_33 (34*32 bytes) || auth path (8*32 bytes)
library PQSignature {
    uint256 public constant CHAINS = 34;      // 32 message-byte chains + 2 checksum chains
    uint256 public constant HEIGHT = 8;       // 256 one-time keys per Merkle root
    uint256 public constant LEAVES = 1 << HEIGHT;
    uint256 public constant SIG_LEN = 4 + CHAINS * 32 + HEIGHT * 32; // 1348 bytes

    error BadSignature();

    /// @dev Read a 32-byte word at byte offset `off` (memory signatures are 32-byte aligned payloads).
    function _load(bytes memory b, uint256 off) private pure returns (bytes32 v) {
        assembly { v := mload(add(add(b, 32), off)) }
    }

    /// @dev One chain step. Chain index + step index are inside the hash so values cannot be
    ///      shifted between chains or positions.
    function _step(bytes32 v, uint8 chainIdx, uint16 stepIdx) private pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0xC0), v, chainIdx, stepIdx));
    }

    /// @dev Walk a Winternitz chain from step `from` to step `to`.
    function _chain(bytes32 v, uint8 chainIdx, uint16 from, uint16 to) private pure returns (bytes32) {
        for (uint16 i = from; i < to; ++i) {
            v = _step(v, chainIdx, i);
        }
        return v;
    }

    /// @notice Verify a signature `sig` on a 32-byte `digest` against Merkle `root`.
    /// @return leafIdx The one-time key index consumed by this signature.
    function verify(bytes32 root, bytes32 digest, bytes memory sig) internal pure returns (uint32 leafIdx) {
        if (sig.length != SIG_LEN) revert BadSignature();

        leafIdx = uint32(uint256(_load(sig, 0)) >> 224);
        if (leafIdx >= LEAVES) revert BadSignature();

        // Recompute OTS chain endpoints by walking each revealed partial value forward.
        // Revealed values y_t are hash outputs of chain steps 0..v_t; the endpoints (steps 255)
        // cannot be computed by anyone who saw only y-values — that is the whole one-way trick.
        bytes32[CHAINS] memory es;
        uint256 cs = 0;
        unchecked {
            for (uint256 t = 0; t < 32; ++t) {
                uint8 v = uint8(digest[t]);
                cs += 255 - v;
                es[t] = _chain(_load(sig, 4 + t * 32), uint8(t), v, 255);
            }
        }

        // Checksum chains: make the scheme strictly one-time per leaf even for an attacker who
        // can pick digests. cs = sum(255 - digest byte); v_32 = low byte, v_33 = high byte.
        es[32] = _chain(_load(sig, 4 + 32 * 32), 32, uint8(cs & 0xff), 255);
        es[33] = _chain(_load(sig, 4 + 33 * 32), 33, uint8(cs >> 8), 255);

        bytes memory buf = new bytes(4 + CHAINS * 32);
        assembly {
            mstore(add(buf, 32), 0x4F54504B00000000000000000000000000000000000000000000000000000000) // "OTPK"
            let dst := add(buf, 36)
            for { let i := 0 } lt(i, CHAINS) { i := add(i, 1) } {
                mstore(dst, mload(add(es, mul(32, i))))
                dst := add(dst, 32)
            }
        }
        bytes32 otPk = sha256(buf);

        // Fold the Merkle authentication path.
        bytes32 node = sha256(abi.encodePacked(bytes1(0x00), otPk));
        uint256 off = 4 + CHAINS * 32;
        for (uint256 l = 0; l < HEIGHT; ++l) {
            bytes32 sib = _load(sig, off + l * 32);
            if ((leafIdx >> l) & 1 == 0) node = sha256(abi.encodePacked(bytes1(0x01), node, sib));
            else node = sha256(abi.encodePacked(bytes1(0x01), sib, node));
        }
        if (node != root) revert BadSignature();
    }
}
