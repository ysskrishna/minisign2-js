// minisign2: Minisign 1 (Ed25519) and Minisign 2 (SLH-DSA-SHA2-128s) for JavaScript.
// Format: https://jedisct1.github.io/minisign/
import { slh_dsa_sha2_128s as slh } from "@noble/post-quantum/slh-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { blake2b } from "@noble/hashes/blake2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { scrypt } from "@noble/hashes/scrypt.js";

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });
const TRUSTED_PREFIX = "trusted comment: ";
const UNTRUSTED_PREFIX = "untrusted comment: ";
const SLH_CONTEXT = enc.encode("minisign");
export const SLH_SIGNATURE_SIZE = 7856;

export class MinisignError extends Error { constructor(m) { super("minisign: " + m); this.name = "MinisignError"; } }

const ascii = (b) => String.fromCharCode(b[0], b[1]);
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const toBytes = (m) => (typeof m === "string" ? enc.encode(m) : m instanceof Uint8Array ? m : (() => { throw new MinisignError("message must be a string or Uint8Array"); })());
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("").toUpperCase();
function b64d(s) {
  s = s.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s) || s.length % 4) throw new MinisignError("invalid base64");
  const bin = atob(s); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o;
}
function b64e(b) { let s = ""; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(s); }
const lines = (text) => text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n").filter((l, i, a) => !(l === "" && i === a.length - 1));
// minisign key ids are stored little-endian and printed as big-endian hex
const keyIdHex = (id) => hex(Uint8Array.from(id).reverse());

/** Parse a public key: the full .pub file text, or the bare base64 line (as passed with -P). */
export function parsePublicKey(text) {
  const ls = lines(String(text)).filter((l) => l.trim() !== "");
  const line = ls.length === 1 ? ls[0] : ls[1];
  if (ls.length > 2 || (ls.length === 2 && !ls[0].startsWith(UNTRUSTED_PREFIX))) throw new MinisignError("unexpected public key format");
  const raw = b64d(line ?? "");
  if (raw.length !== 42) throw new MinisignError("invalid public key length");
  const algorithm = ascii(raw);
  if (algorithm !== "Ed" && algorithm !== "SL") throw new MinisignError("unknown public key algorithm " + JSON.stringify(algorithm));
  return { algorithm, keyId: raw.slice(2, 10), keyIdHex: keyIdHex(raw.slice(2, 10)), publicKey: raw.slice(10, 42), untrustedComment: ls.length === 2 ? ls[0].slice(UNTRUSTED_PREFIX.length) : undefined };
}

/** Parse a .minisig (Ed25519, 4 lines) or .minisig2 (SLH-DSA, 3 lines) signature file. */
export function parseSignature(text) {
  const ls = lines(String(text));
  if (ls.length < 3 || !ls[0].startsWith(UNTRUSTED_PREFIX)) throw new MinisignError("unexpected signature format");
  const raw = b64d(ls[1]);
  const algorithm = ascii(raw);
  if (!["Ed", "ED", "SL"].includes(algorithm)) throw new MinisignError("unknown signature algorithm " + JSON.stringify(algorithm));
  const sigLen = algorithm === "SL" ? SLH_SIGNATURE_SIZE : 64;
  if (raw.length !== 10 + sigLen) throw new MinisignError("invalid signature length");
  if (!ls[2].startsWith(TRUSTED_PREFIX)) throw new MinisignError("unexpected format for the trusted comment");
  const out = { algorithm, keyId: raw.slice(2, 10), keyIdHex: keyIdHex(raw.slice(2, 10)), signature: raw.slice(10), untrustedComment: ls[0].slice(UNTRUSTED_PREFIX.length), trustedComment: ls[2].slice(TRUSTED_PREFIX.length) };
  if (algorithm === "SL") { if (ls.length !== 3) throw new MinisignError("SLH-DSA signatures have exactly three lines"); return out; }
  if (ls.length !== 4) throw new MinisignError("Ed25519 signatures have exactly four lines");
  const g = b64d(ls[3]); if (g.length !== 64) throw new MinisignError("invalid global signature length");
  return { ...out, globalSignature: g };
}

const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Verify a message against a signature and public key. Returns { trustedComment, algorithm, keyIdHex } or throws MinisignError.
 * Legacy (unhashed "Ed") signatures are rejected unless { allowLegacy: true }, matching minisign's default.
 */
export function verify(message, signature, publicKey, opts = {}) {
  const sig = typeof signature === "string" ? parseSignature(signature) : signature;
  const pk = typeof publicKey === "string" ? parsePublicKey(publicKey) : publicKey;
  const msg = toBytes(message);
  if (!eq(sig.keyId, pk.keyId)) throw new MinisignError("signature key id " + sig.keyIdHex + " does not match public key id " + pk.keyIdHex);
  const tc = enc.encode(sig.trustedComment);
  if (sig.algorithm === "SL") {
    if (pk.algorithm !== "SL") throw new MinisignError("this is an SLH-DSA signature, but the public key isn't an SLH-DSA key");
    if (!slh.verify(sig.signature, concat(sha256(msg), tc), pk.publicKey, { context: SLH_CONTEXT })) throw new MinisignError("signature verification failed");
  } else {
    if (pk.algorithm !== "Ed") throw new MinisignError("this is an Ed25519 signature, but the public key isn't an Ed25519 key");
    if (sig.algorithm === "Ed" && !opts.allowLegacy) throw new MinisignError("legacy (non-prehashed) signature rejected; pass { allowLegacy: true } to accept it");
    const signed = sig.algorithm === "ED" ? blake2b(msg, { dkLen: 64 }) : msg;
    if (!ed25519.verify(sig.signature, signed, pk.publicKey)) throw new MinisignError("signature verification failed");
    if (!ed25519.verify(sig.globalSignature, concat(sig.signature, tc), pk.publicKey)) throw new MinisignError("trusted comment verification failed");
  }
  return { trustedComment: sig.trustedComment, algorithm: sig.algorithm, keyIdHex: sig.keyIdHex };
}

/** Boolean wrapper around verify(). */
export function isValid(message, signature, publicKey, opts) { try { verify(message, signature, publicKey, opts); return true; } catch { return false; } }

const le64 = (b) => { let v = 0n; for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; };
// libsodium crypto_pwhash_scryptsalsa208sha256 parameter selection (pickparams)
export function scryptParams(opslimit, memlimit) {
  if (opslimit < 32768n) opslimit = 32768n;
  const r = 8n; let p, logN = 1n;
  if (opslimit < memlimit / 32n) { p = 1n; const maxN = opslimit / (r * 4n); for (logN = 1n; logN < 63n; logN++) if ((1n << logN) > maxN / 2n) break; }
  else { const maxN = memlimit / (r * 128n); for (logN = 1n; logN < 63n; logN++) if ((1n << logN) > maxN / 2n) break;
    let maxrp = opslimit / 4n / (1n << logN); if (maxrp > 0x3fffffffn) maxrp = 0x3fffffffn; p = maxrp / r; }
  return { N: Number(1n << logN), r: Number(r), p: Number(p) };
}

/** Parse (and decrypt, if needed) a secret key file. Encrypted keys need { password }. */
export function parseSecretKey(text, opts = {}) {
  const ls = lines(String(text)).filter((l) => l.trim() !== "");
  if (ls.length !== 2 || !ls[0].startsWith(UNTRUSTED_PREFIX)) throw new MinisignError("unexpected secret key format");
  const raw = b64d(ls[1]);
  if (raw.length !== 2 + 2 + 2 + 32 + 8 + 8 + 104) throw new MinisignError("invalid secret key length");
  const algorithm = ascii(raw), kdf = raw.slice(2, 4), cksum = ascii(raw.slice(4, 6));
  if (algorithm !== "Ed" && algorithm !== "SL") throw new MinisignError("unknown secret key algorithm");
  if (cksum !== "B2") throw new MinisignError("unsupported checksum algorithm");
  const salt = raw.slice(6, 38), ops = le64(raw.slice(38, 46)), mem = le64(raw.slice(46, 54));
  let keynum = raw.slice(54);
  const encrypted = !(kdf[0] === 0 && kdf[1] === 0);
  if (encrypted) {
    if (ascii(kdf) !== "Sc") throw new MinisignError("unsupported key derivation function");
    if (opts.password === undefined) throw new MinisignError("this secret key is encrypted; a password is required");
    const { N, r, p } = scryptParams(ops, mem);
    const stream = scrypt(toBytes(opts.password), salt, { N, r, p, dkLen: 104, maxmem: 128 * N * r * p + 1024 * 1024 * 64 });
    keynum = keynum.map((x, i) => x ^ stream[i]);
  }
  const keyId = keynum.slice(0, 8), sk = keynum.slice(8, 40), pk = keynum.slice(40, 72), chk = keynum.slice(72, 104);
  // Like minisign: old unencrypted Ed25519 keys carry no checksum; SLH-DSA and encrypted keys always do.
  const skipChecksum = !encrypted && algorithm === "Ed";
  if (!skipChecksum && !eq(blake2b(concat(raw.slice(0, 2), keyId, sk, pk), { dkLen: 32 }), chk)) throw new MinisignError(encrypted ? "wrong password for that key" : "secret key checksum mismatch");
  return { algorithm, keyId, keyIdHex: keyIdHex(keyId), secretKey: sk, publicKey: pk, encrypted };
}

/** Public key file text for a parsed secret key. */
export function publicKeyFromSecretKey(sk) {
  const label = sk.algorithm === "SL" ? "minisign2" : "minisign";
  return UNTRUSTED_PREFIX + label + " public key " + sk.keyIdHex + "\n" + b64e(concat(enc.encode(sk.algorithm), sk.keyId, sk.publicKey)) + "\n";
}

/**
 * Sign a message. Returns the signature file text (.minisig2 for SLH-DSA keys, .minisig for Ed25519 keys).
 * The trusted comment defaults to "timestamp:<unix seconds>".
 */
export function sign(message, secretKey, opts = {}) {
  const sk = typeof secretKey === "string" ? parseSecretKey(secretKey, opts) : secretKey;
  const msg = toBytes(message);
  const trusted = opts.trustedComment ?? "timestamp:" + Math.floor(Date.now() / 1000);
  if (/[\r\n]/.test(trusted) || /[\r\n]/.test(opts.untrustedComment ?? "")) throw new MinisignError("comments must be a single line");
  const untrusted = opts.untrustedComment ?? "signature from " + (sk.algorithm === "SL" ? "minisign2" : "minisign") + " secret key";
  const tc = enc.encode(trusted);
  if (sk.algorithm === "SL") {
    const s = slh.sign(concat(sha256(msg), tc), concat(sk.secretKey, sk.publicKey), { context: SLH_CONTEXT });
    return UNTRUSTED_PREFIX + untrusted + "\n" + b64e(concat(enc.encode("SL"), sk.keyId, s)) + "\n" + TRUSTED_PREFIX + trusted + "\n";
  }
  const edsk = sk.secretKey; // 32-byte Ed25519 seed
  const s = ed25519.sign(blake2b(msg, { dkLen: 64 }), edsk);
  const g = ed25519.sign(concat(s, tc), edsk);
  return UNTRUSTED_PREFIX + untrusted + "\n" + b64e(concat(enc.encode("ED"), sk.keyId, s)) + "\n" + TRUSTED_PREFIX + trusted + "\n" + b64e(g) + "\n";
}

/** Generate an unencrypted key pair (like minisign -G -W). algorithm "SL" (default, Minisign 2) or "Ed". */
export function generateKeyPair(algorithm = "SL") {
  const keyId = crypto.getRandomValues(new Uint8Array(8));
  let secretKey, publicKey;
  if (algorithm === "SL") { const kp = slh.keygen(); secretKey = kp.secretKey.slice(0, 32); publicKey = kp.publicKey; }
  else if (algorithm === "Ed") { secretKey = crypto.getRandomValues(new Uint8Array(32)); publicKey = ed25519.getPublicKey(secretKey); }
  else throw new MinisignError("algorithm must be SL or Ed");
  const sk = { algorithm, keyId, keyIdHex: keyIdHex(keyId), secretKey, publicKey, encrypted: false };
  const chk = blake2b(concat(enc.encode(algorithm), keyId, secretKey, publicKey), { dkLen: 32 });
  const raw = concat(enc.encode(algorithm), new Uint8Array(2), enc.encode("B2"), new Uint8Array(48), keyId, secretKey, publicKey, chk);
  const label = algorithm === "SL" ? "minisign2" : "minisign";
  return { secretKey: sk, secretKeyText: UNTRUSTED_PREFIX + label + " encrypted secret key\n" + b64e(raw) + "\n", publicKeyText: publicKeyFromSecretKey(sk) };
}
