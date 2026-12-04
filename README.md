# pq-sweep-prototype

> [!WARNING]
> **Proof of concept only.** Unaudited, toy cryptography, never reviewed. This is a thought
> experiment, not a product. **Never use it, or anything derived from it, to protect real funds.**

## Purpose

**The problem:** to use Ethereum, you have to show a piece of your wallet's secret
that lets anyone do the math to get your public key. Today that is fine. But scientists
expect future quantum computers to be able to do that math *for free* — so information you
published in the past could become an open door later, and the time you have while sending
a transaction could become long enough for a thief to act. This project is an experiment in
building a wallet that publishes nothing a quantum computer can exploit.

Formally: Ethereum accounts are secured by `secp256k1`, an elliptic-curve group whose
security assumption is *not* believed to survive a sufficiently powerful quantum computer
(Shor's algorithm). This creates two concrete, timing-distinct threats to any wallet:

1. **Harvest now, decrypt later.** An EOA's public key is only revealed on-chain when it
   *sends*. An attacker can record every exposed public key today and crack them years
   later, once a quantum computer exists — draining funds that were resting safely in the
   meantime. Resting funds behind a never-spent address are hidden behind a hash and are
   safe; funds behind any address that has ever transacted are pre-compromised.
2. **The 12-second race.** A *fast* attacker (quantum or otherwise) can recover a public
   key from a signature sitting in the mempool and front-run the sender with a forged
   transaction, all inside one block interval. This hits every ECDSA send, no matter how
   clean the wallet's history.

This prototype explores the answer from the accompanying memo: stop trying to *hide* leaky
keys and instead use keys that have nothing to leak. A persistent smart account authorizes
every spend with a **hash-based signature** — built only from one-way SHA-256 hashes, which
quantum computers cannot invert algebraically. Revealing a signature reveals nothing about
the signing secret, which eliminates the mempool race; the public key is a 32-byte Merkle
root that is safe to keep public, which eliminates the exposure the original
single-use-EOA-sweeping idea was invented to manage. The original sweeping idea survives
here in its demoted role: a one-time bootstrap ceremony (`BootstrapSweep.sol`) that moves
funds from the legacy ECDSA world into the post-quantum account and abandons the old
address, emptied, forever.

The deliverable is not "SPHINCS in Solidity"; it is the **attack simulations**: mechanical
attempts at the races the memo claims are eliminated, shown failing.

```
src/
├── PQSignature.sol      reduced-param Winternitz+Merkle verifier (SHA-256 only)
├── PQAccount.sol        ERC-4337-style account; authority = 32-byte Merkle root, nothing else
├── MockEntryPoint.sol   stand-in for the EIP-8141 VERIFY frame (binding hash + validation)
└── BootstrapSweep.sol   THE ORIGINAL IDEA: virgin EOA deploys account, sweeps all funds,
                         selfdestructs. The only secp256k1 exposure ever, on an empty wallet.
scripts/
├── signer.mjs           stateless-signing lib (mirror of the Solidity verifier, KAT'd)
└── demo_state_safety.mjs  fresh leaf for every signature (retries and fee bumps too),
                           burned in a crash-safe journal before signing
test/
├── PQAccount.t.sol      lifecycle, digest completeness, leaf rules, gas reality
└── Attacks.t.sol        the mempool race with a "quantum front-runner", cross-context
                         forgery, stale-restore reuse, retry/fee-bump reuse, bootstrap abuse
```

## Run

```bash
./script/test.sh                        # 21 tests (sandboxed HOME; see note below)
node scripts/signer.mjs selftest        # JS sign/verify round-trips
node scripts/demo_state_safety.mjs      # one-time-key discipline demo
```

Note: this machine's `~/.foundry/foundry.toml` sets `eth_rpc_url`, which forges *every*
test. `script/test.sh` runs forge with a sandboxed `HOME`; use it, or remove the global RPC.

## What each threat maps to

| Threat (memo) | Mechanism that kills it | Test |
| --- | --- | --- |
| Harvest-now on resting funds | Authority is a Merkle root; root is public and *safe to be* — no algebraic trapdoor to invert | architecture |
| 12s mempool race / real-time key recovery | Signature reveals only forward-walkable hash-chain values; tampering recipient/nonce/gas/sender changes the signed digest; re-forging needs SHA-256 preimages | `test_attack_mempoolRace_withQuantumFrontRunner`, `test_tamper*`, `test_crossAccountReplay_fails` |
| Cross-context forgery (spend sig reused to rotate root) | Domain separators `UPOP` vs `ROTA`, chainid+account+epoch bound into rotation digests | `test_attack_spendSignatureReplayedAsRootRotation` |
| Wallet restore/replay leaking a one-time key | On-chain monotonic leaf consumption (`leaf < usedLeaves` ⇒ revert, not drain; skipped leaves are burned) + off-chain journal that burns each leaf before signing and skips ahead after a restore | `test_attack_staleWalletRestore_hitsOnChainGuard`, `test_leafSkip_burnsSkippedLeaves`, `demo_state_safety.mjs` |
| Retry or fee bump forcing a one-time key to sign twice | A failed, dropped or fee-bumped op's signature is public, so its leaf never signs again: the retry keeps the nonce and takes a fresh leaf. Sequential nonces let only one version land and stop reordering | `test_attack_failedOpRetry_usesFreshLeaf`, `test_attack_feeBump_*`, `test_attack_reorderPipelinedOps_rejected` |
| The proxy being a honeypot | No proxy holds value; funds live only in the user's own account. The bridge is owner-only, single-use (CREATE2 collision on re-run), and drained | `test_attack_bootstrapSweep_accessControlAndBurn` |
| Signature exhaustion per root | 256 sigs/root (H=8): rotation cadence is *forced by design*, ERC-8403-style swap signed by the old root. The last leaf is reserved for rotation, so spending can't lock the account | `test_rotateRoot_thenOldSigsDeadNewSigsLive`, `test_lastLeaf_*` |

## Honest numbers & limitations

- **Gas: ~5.0M** for naive Solidity verification (34 chains × ~127 avg steps ≈ 4,300 SHA-256
  in an EVM loop). The memo's 150–200k assumes a dedicated SHA precompile and, ultimately,
  recursive STARK aggregation (EIP-8288). Works today on an L2 / `eth_call` budgets; not L1-cheap.
- **NOT production crypto**: no WOTS+ bitmasks, no SPHINCS+ tweak randomization, tiny tree,
  fixed master seed. A faithful reduced-parameter *structure* of WOTS+/XMSS, for prototyping
  properties and UX, labeled as such everywhere.
- **Mock entry point**: no deposits/aggregation/gas economics. The property being prototyped
  (non-secp256k1 root of authority) is what EIP-8141 will provide natively.
- **selfdestruct under EIP-6780 drains, doesn't erase** — the invariant that matters is
  "the bridge can never hold value again" (second `bootstrap()` collides on the CREATE2
  address), which is what the test asserts.
- **Not tested here** (next steps): multi-device signing (devices need disjoint leaf ranges),
  enforcing the restore margin (a cap on pending signatures), rotation mid-flight ordering, recovery paths (must be
  PQ-signed too — a secp256k1 guardianship escape hatch re-imports the whole threat model),
  real SPHINCS+ parameter sets against reference KATs, ERC-4337 v0.7 bundler integration.
