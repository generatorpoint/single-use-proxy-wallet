# pq-sweep-prototype

Prototype of the memo's target architecture — **persistent smart account + hash-based
(post-quantum) signatures + Merkle-root key rotation** — with the original
**single-use proxy-sweep idea demoted to its correct role: a one-time bootstrap on-ramp**.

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
└── demo_state_safety.mjs  write-ahead journal refuses one-time-leaf double-use
test/
├── PQAccount.t.sol      lifecycle, digest completeness, gas reality
└── Attacks.t.sol        the mempool race with a "quantum front-runner", cross-context
                         forgery, stale-restore reuse, bootstrap abuse
```

## Run

```bash
./script/test.sh                        # 15 tests (sandboxed HOME; see note below)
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
| Wallet restore/replay leaking a one-time key | On-chain dense leaf consumption (`leaf == usedLeaves` ⇒ revert, not drain) + off-chain write-ahead journal (refuse before signing) | `test_attack_staleWalletRestore_hitsOnChainGuard`, `test_leafSkip_fails`, `demo_state_safety.mjs` |
| The proxy being a honeypot | No proxy holds value; funds live only in the user's own account. The bridge is owner-only, single-use (CREATE2 collision on re-run), and drained | `test_attack_bootstrapSweep_accessControlAndBurn` |
| Signature exhaustion per root | 256 sigs/root (H=8): rotation cadence is *forced by design*, ERC-8403-style swap signed by the old root | `test_rotateRoot_thenOldSigsDeadNewSigsLive` |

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
- **Not tested here** (next steps): rotation mid-flight ordering, recovery paths (must be
  PQ-signed too — a secp256k1 guardianship escape hatch re-imports the whole threat model),
  real SPHINCS+ parameter sets against reference KATs, ERC-4337 v0.7 bundler integration.

## Design decision, in one paragraph

The original proposal ("rotate the *address* on every spend") and this architecture
("rotate the *key material* under a fixed address") are the same policy at two layers:
*exposure must never outlive the transaction that creates it*. With secp256k1 the policy can
only be applied at the address layer, and it fails in-flight (the signature leaks the
trapdoor). With hash-based signatures the policy is intrinsic to the signature itself —
every signature consumes throwaway one-time keys — so the address rotation becomes
redundant. It survives only as the bootstrap ceremony: one virgin EOA, one exposure, swept
into a PQ account, abandoned empty forever.
