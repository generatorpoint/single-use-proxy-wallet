// scripts/signer.mjs — off-chain hash-based signer for the PQ prototype.
//
// Mirrors src/PQSignature.sol exactly (SHA-256 domain separators, chain layout, checksum).
// Signing is a PURE function here (epoch, digest, leaf) and does no bookkeeping: signing two
// different digests with one leaf leaks that one-time key. The account refuses leaves below
// usedLeaves; the other half (a fresh leaf for every signature, retries and fee bumps
// included, burned in a crash-safe journal before signing) is the wallet's job, shown in
// scripts/demo_state_safety.mjs.
//
// CLI:
//   node signer.mjs root <epoch>                    -> 0x<root>
//   node signer.mjs sign <epoch> <digestHex> <leaf> -> 0x<signature>
//   node signer.mjs selftest                        -> JS sign/verify round-trips

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";

const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};
const u8 = (n) => Buffer.from([n & 0xff]);
const u16 = (n) => { const b = Buffer.allocUnsafe(2); b.writeUInt16BE(n); return b; };
const u32 = (n) => { const b = Buffer.allocUnsafe(4); b.writeUInt32BE(n >>> 0); return b; };
export const fromHex = (s) => Buffer.from(s.replace(/^0x/, ""), "hex");
export const toHex = (b) => "0x" + Buffer.from(b).toString("hex");

// ---- domain constants (MUST match PQSignature.sol) ----
const P_STEP = Buffer.from([0xc0]);
const P_SEED = Buffer.from([0x5e, 0x3d, 0x1c, 0xe7]); // "SEED"
const P_WTS  = Buffer.from([0x57, 0x37, 0x00, 0x00]); // "WTS\0"
const P_OTPK = Buffer.from([0x4f, 0x54, 0x50, 0x4b]); // "OTPK"
const P_LEAF = Buffer.from([0x00]);
const P_NODE = Buffer.from([0x01]);

export const CHAINS = 34, HEIGHT = 8, LEAVES = 1 << HEIGHT;
export const SIG_LEN = 4 + CHAINS * 32 + HEIGHT * 32;

// Fixed prototype master seed. Real wallets: generated randomly, stored in HSM / masked shares.
export const BASE_SEED = sha256(Buffer.from("pq-sweep-prototype/master-v1"));

const step = (v, t, i) => sha256(P_STEP, v, u8(t), u16(i));
export function chain(v, t, from, to) { for (let i = from; i < to; i++) v = step(v, t, i); return v; }

const leafSeed = (epoch, j) => sha256(P_SEED, u32(epoch), u32(j), BASE_SEED);
const chainSecret = (epoch, j, t) => sha256(P_WTS, u8(t), leafSeed(epoch, j));

function otPk(epoch, j) {
  const parts = [P_OTPK];
  for (let t = 0; t < CHAINS; t++) parts.push(chain(chainSecret(epoch, j, t), t, 0, 255));
  return sha256(...parts);
}

// ---- tree with on-disk cache (full keygen = 256 leaves x 34 chains x 255 hashes) ----
const CACHE_DIR = new URL("../cache/", import.meta.url).pathname;
export function tree(epoch) {
  const f = `${CACHE_DIR}tree-${epoch}.json`;
  if (existsSync(f)) return JSON.parse(readFileSync(f, "utf8")).levels.map((lv) => lv.map(fromHex));
  const l0 = [];
  for (let j = 0; j < LEAVES; j++) l0.push(sha256(P_LEAF, otPk(epoch, j)));
  const levels = [l0];
  for (let l = 0; l < HEIGHT; l++) {
    const prev = levels[l], next = [];
    for (let i = 0; i < prev.length; i += 2) next.push(sha256(P_NODE, prev[i], prev[i + 1]));
    levels.push(next);
  }
  mkdirSync(CACHE_DIR, { recursive: true });
  writeFileSync(f, JSON.stringify({ levels: levels.map((lv) => lv.map(toHex)) }));
  return levels;
}

export const root = (epoch) => toHex(tree(epoch)[HEIGHT][0]);

function digestValues(digest) {
  const v = new Array(CHAINS);
  let cs = 0;
  for (let t = 0; t < 32; t++) { v[t] = digest[t]; cs += 255 - digest[t]; }
  v[32] = cs & 0xff;
  v[33] = (cs >> 8) & 0xff;
  return v;
}

export function sign(epoch, digest /* 32-byte Buffer */, leaf) {
  if (leaf >= LEAVES) throw new Error("leaf out of range");
  const lv = tree(epoch);
  const vs = digestValues(digest);
  const out = [u32(leaf)];
  for (let t = 0; t < CHAINS; t++) out.push(chain(chainSecret(epoch, leaf, t), t, 0, vs[t]));
  for (let l = 0; l < HEIGHT; l++) out.push(lv[l][(leaf >> l) ^ 1]);
  return Buffer.concat(out);
}

/// JS mirror of PQSignature.verify — selftest only.
export function verify(rootBuf, digest, sig) {
  if (sig.length !== SIG_LEN) return false;
  const leaf = sig.readUInt32BE(0);
  if (leaf >= LEAVES) return false;
  const vs = digestValues(digest);
  const parts = [P_OTPK];
  for (let t = 0; t < CHAINS; t++) {
    parts.push(chain(sig.subarray(4 + t * 32, 4 + t * 32 + 32), t, vs[t], 255));
  }
  let node = sha256(P_LEAF, sha256(...parts));
  for (let l = 0; l < HEIGHT; l++) {
    const sib = sig.subarray(4 + CHAINS * 32 + l * 32, 4 + CHAINS * 32 + l * 32 + 32);
    node = (leaf >> l) & 1 ? sha256(P_NODE, sib, node) : sha256(P_NODE, node, sib);
  }
  return Buffer.compare(node, rootBuf) === 0;
}

// ---- CLI ----
if (import.meta.url === `file://${process.argv[1]}`) {
  const [cmd, a, b, c] = process.argv.slice(2);
  if (cmd === "root") {
    console.log(root(Number(a)));
  } else if (cmd === "sign") {
    const digest = fromHex(b);
    if (digest.length !== 32) throw new Error("digest must be 32 bytes");
    console.log(toHex(sign(Number(a), digest, Number(c))));
  } else if (cmd === "selftest") {
    const r = fromHex(root(99));
    const d1 = sha256(Buffer.from("tx one"));
    const d2 = sha256(Buffer.from("tx two"));
    const s1 = sign(99, d1, 0), s2 = sign(99, d2, 1);
    const ok =
      verify(r, d1, s1) &&
      verify(r, d2, s2) &&
      verify(r, sha256(Buffer.from("tampered")), s1) === false &&
      (() => { const t = Buffer.from(s1); t[4] ^= 1; return verify(r, d1, t) === false; })() &&
      sign(98, d1, 0).length === SIG_LEN;
    console.log(ok ? "selftest OK" : "selftest FAILED");
    process.exit(ok ? 0 : 1);
  } else {
    console.error("usage: signer.mjs [root <epoch> | sign <epoch> <digestHex> <leaf> | selftest]");
    process.exit(1);
  }
}
