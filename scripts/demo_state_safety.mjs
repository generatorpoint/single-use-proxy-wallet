// scripts/demo_state_safety.mjs — demonstrates the write-ahead consumption journal:
// the #1 practical failure mode of hash-based wallets is signing TWICE with the same
// one-time leaf (phone restore, fork confusion, dual devices). That is key leakage, not
// a glitch. A real signer must journal consumption BEFORE returning a signature.
//
//   node demo_state_safety.mjs
//
// Expected: first sign OK, second sign of a DIFFERENT digest with the same leaf REFUSED.

import { createHash } from "node:crypto";
import { sign, fromHex, toHex } from "./signer.mjs";

const JOURNAL = new URL("../cache/demo-journal.json", import.meta.url).pathname;
const { readFileSync, writeFileSync, rmSync, existsSync } = await import("node:fs");
const { mkdirSync } = await import("node:fs");
mkdirSync(new URL("../cache/", import.meta.url).pathname, { recursive: true });
if (existsSync(JOURNAL)) rmSync(JOURNAL); // fresh demo

function journalSign(epoch, digestHex, leaf) {
  const state = existsSync(JOURNAL) ? JSON.parse(readFileSync(JOURNAL, "utf8")) : { consumed: [] };
  if (state.consumed.includes(leaf)) {
    throw new Error(`leaf ${leaf} already consumed — REFUSING to sign (would leak one-time key)`);
  }
  state.consumed.push(leaf);
  writeFileSync(JOURNAL, JSON.stringify(state)); // write-ahead: journal BEFORE the signature exists
  return toHex(sign(epoch, fromHex(digestHex), leaf)).slice(0, 34) + "…";
}

const d = (s) => createHash("sha256").update(s).digest("hex");

console.log("sign tx1 (leaf 0):", journalSign(99, d("tx1"), 0));
try {
  console.log("sign tx2 (leaf 0 again):", journalSign(99, d("tx2"), 0));
  console.log("DEMO FAILED — double-sign was not caught");
  process.exit(1);
} catch (e) {
  console.log("sign tx2 (leaf 0 again): REFUSED ->", e.message);
}
console.log("state-safety demo OK");
