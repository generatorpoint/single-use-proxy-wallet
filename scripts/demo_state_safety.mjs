// scripts/demo_state_safety.mjs — the signer-side half of one-time-key safety.
//
// A hash-based one-time key breaks if one leaf signs two different digests: from two
// signatures, anyone can forge a third with modest classical compute. So the signer has one rule:
//
//   every signature gets a fresh leaf, and the leaf is recorded as burned BEFORE it signs.
//
// That includes retrying a failed op and fee-bumping a stuck one. Those keep the op's nonce (so
// at most one version can land) but never its leaf. PQAccount accepts any leaf >= usedLeaves, so
// skipping a burned leaf is always possible. The journal is written durably (temp file, fsync,
// rename) before the signature exists: a crash can waste a leaf, but never reuse one.
//
//   node scripts/demo_state_safety.mjs
//
// Expected: no leaf ever signs twice, and the simulated chain (same acceptance rules as
// PQAccount + MockEntryPoint) lands exactly one version of each op.

import { createHash } from "node:crypto";
import {
  closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync,
} from "node:fs";
import { dirname } from "node:path";
import { LEAVES, fromHex, root, sign, verify } from "./signer.mjs";

const EPOCH = 99;
const ROTATION_LEAF = LEAVES - 1; // spends never use it (PQAccount.ROTATION_LEAF)
const RESTORE_MARGIN = 16;        // must exceed the most signatures that can be pending at once
const JOURNAL = new URL("../cache/demo-journal.json", import.meta.url).pathname;
mkdirSync(dirname(JOURNAL), { recursive: true });
if (existsSync(JOURNAL)) rmSync(JOURNAL); // fresh demo

// ---- journal: per-epoch high-water mark; every leaf below `next` is burned ----

const load = () => (existsSync(JOURNAL) ? JSON.parse(readFileSync(JOURNAL, "utf8")) : {});

function save(state) {
  const tmp = `${JOURNAL}.tmp`;
  const fd = openSync(tmp, "w");
  writeSync(fd, JSON.stringify(state));
  fsyncSync(fd);
  closeSync(fd);
  renameSync(tmp, JOURNAL);
  const dir = openSync(dirname(JOURNAL), "r");
  fsyncSync(dir);
  closeSync(dir);
}

/// Sign `digest` with a fresh leaf. `chainUsedLeaves` is the account's usedLeaves(): leaves
/// below it are dead on chain, so never sign there either.
function signFresh(digest, chainUsedLeaves) {
  const state = load();
  const leaf = Math.max(state[EPOCH]?.next ?? 0, chainUsedLeaves);
  if (leaf >= ROTATION_LEAF) throw new Error("only the rotation leaf is left: rotate the root");
  state[EPOCH] = { next: leaf + 1 };
  save(state);                                     // burn first...
  return { leaf, sig: sign(EPOCH, digest, leaf) }; // ...then sign
}

/// After a restore from backup, the journal can be missing signatures made since the backup,
/// some of them still pending. Jump past all of them. The margin is only safe if the wallet
/// never lets more than RESTORE_MARGIN signatures be pending at once (not enforced here).
function skipAhead(chainUsedLeaves) {
  const state = load();
  state[EPOCH] = { next: Math.max(state[EPOCH]?.next ?? 0, chainUsedLeaves + RESTORE_MARGIN) };
  save(state);
}

// ---- simulated chain: same checks, same order, as PQAccount.validateUserOp + MockEntryPoint ----

const chain = { usedLeaves: 0, nonce: 0 };

function submit(op, { executionFails = false } = {}) {
  let outcome;
  if (op.leaf === ROTATION_LEAF) outcome = "rejected: LeafReservedForRotation";
  else if (op.leaf < chain.usedLeaves) outcome = "rejected: BadLeaf";
  else if (op.nonce !== chain.nonce) outcome = "rejected: bad nonce";
  else if (executionFails) outcome = "reverted: execution failed, nothing consumed";
  else {
    chain.usedLeaves = op.leaf + 1;
    chain.nonce += 1;
    outcome = "landed";
  }
  console.log(`    ${outcome.padEnd(46)} <- ${op.label}`);
}

// ---- the wallet: every op goes through signFresh; `signed` is an omniscient audit log ----

const ROOT = fromHex(root(EPOCH));
const signed = new Map(); // leaf -> label

function signOp(label, nonce) {
  const digest = createHash("sha256").update(`${label}|nonce=${nonce}`).digest();
  const { leaf, sig } = signFresh(digest, chain.usedLeaves);
  if (signed.has(leaf)) {
    throw new Error(`DEMO FAILED: leaf ${leaf} signed twice ("${signed.get(leaf)}" and "${label}")`);
  }
  if (!verify(ROOT, digest, sig)) throw new Error("DEMO FAILED: signature does not verify");
  signed.set(leaf, label);
  console.log(`    signed  leaf ${String(leaf).padStart(3)}  nonce ${nonce}  ${label}`);
  return { label, nonce, leaf };
}

console.log("1. An op fails on chain. Its signature is public, so the retry takes a fresh leaf.");
const failed = signOp("pay bob 5 ETH (more than the balance)", 0);
submit(failed, { executionFails: true });
submit(signOp("pay bob 0.5 ETH (retry)", 0));

console.log("\n2. An op is stuck. The fee bump keeps the nonce and takes a fresh leaf; one version lands.");
const stuck = signOp("pay carol 0.1 ETH @ 1 gwei", 1);
const bumped = signOp("pay carol 0.1 ETH @ 3 gwei", 1);
submit(bumped);
submit(stuck);

console.log("\n3. The phone is restored from an old backup while one of its ops is still pending.");
const backup = load();
submit(signOp("pay dave 0.2 ETH", 2));
const pending = signOp("pay erin 0.3 ETH", 3);
save(backup); // the restore: the journal no longer knows about the last two signatures
const naive = Math.max(backup[EPOCH].next, chain.usedLeaves);
console.log(`    restored journal: next = ${backup[EPOCH].next}; chain: usedLeaves = ${chain.usedLeaves}`);
console.log(`    trusting both would pick leaf ${naive}, which already signed "${signed.get(naive)}" (pending)`);
skipAhead(chain.usedLeaves);
submit(signOp("pay frank 0.1 ETH", chain.nonce));
submit(pending);

console.log(`\nstate-safety demo OK: ${signed.size} signatures, ${signed.size} distinct leaves`);
