import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as m from "../index.js";

const v = (f) => readFileSync(new URL("./vectors/" + f, import.meta.url), "utf8");
// Vectors copied from jedisct1/go-minisign (made by minisign 2.0 / minizign); passphrase "testpass".
const SL_UNENC_SK = "untrusted comment: minisign2 encrypted secret key\nU0wAAEIyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0N1fJoj/wjehpro8UPGCc4OlSbjhWFiZzRQYQIpQ1Z/EKs3L+STpxLuKLDCa2cJ1ScxTakhH4tqCVPvaGZUOyGi0c90LvDNkX7RR533sjolauZPtX1G5Rpw0LEqk1bmePi9hQIzWNpA=\n";
const SL_UNENC_PK = "untrusted comment: minisign2 public key 37C2FF88265FDDD0\nU0zQ3V8miP/CN7uKLDCa2cJ1ScxTakhH4tqCVPvaGZUOyGi0c90LvDNk\n";
const SL_ENC_SK = "untrusted comment: minisign2 encrypted secret key\nU0xTY0IyTH0zWhQ+FrqHlpBldtghMKTI6JRI9YsBYkk+lGuw4KoAAAACAAAAAAAAAEAAAAAAHZ9sC8tuRbojMPOGxVZljIr/crkB8D/44pCjPAn1akVuI0PW6kHpAy24xuRIQkNh//gj6qppNsQ7bdNiqHP2ugXHB0MEV70qrhw/Bk32oCcve1zVz1I9b0gLtDzXtvrfKSg1A7GtCDA=\n";
const SL_ENC_PK = "untrusted comment: minisign2 public key 02B82E60609FF00F\nU0wP8J9gYC64AuwHQ6cR6e7fIqAmp4XY/Vj0pxUj9DGSMojSN/xBt/qz\n";
const MINIZIGN_PK = "untrusted comment: minizign test key\nU0wBI0VniavN7yAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVM\n";
const ED_PK = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
const ED_LEGACY_SIG = "untrusted comment: signature from minisign secret key\nRWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=\ntrusted comment: timestamp:1635442742\tfile:test\n0YteLgV960ia80vnA/fHbvkyjl/IoP/HNOCaZfrF0CdhAlp7ok+Tpkya+VpWPX5C/Is3q8a/kEDSY7fBmmgJCg==\n";
const ED_HASHED_SIG = "untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1635443258\tfile:test\thashed\n/cj37GK60vryibFn+ftOgbCvW9NKhKYgjVpFFQUcWPAnjO23wrvVDTt7cloNC06maoBli9q6qwZDXXoaxweICQ==\n";
const ED_UNENC_SK = "untrusted comment: minisign encrypted secret key\nRWQAAEIyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAOItWpGuGQbG4C9WXaxEYLgZ2xxuqfbuZmDgAhQ8Unot8t7SyxZ0nVh0gESesJ6Ay57fGFJ9T1ajVmanT7MFMCCDbPZ8uqDcSAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
const ED_UNENC_PK = "untrusted comment: minisign public key B141866BA4568B38\nRWQ4i1aka4ZBsR0gESesJ6Ay57fGFJ9T1ajVmanT7MFMCCDbPZ8uqDcS\n";

for (const [name, file, pk] of [["minisign 2.0", "minisign.minisig2", SL_ENC_PK], ["minizign", "minizign.minisig2", MINIZIGN_PK]]) {
  test("verifies real Minisign 2 signature from " + name, () => {
    const sig = v(file);
    const r = m.verify("test", sig, pk);
    assert.equal(r.algorithm, "SL");
    assert.ok(m.isValid(new TextEncoder().encode("test"), sig.replace(/\n/g, "\r\n"), pk), "CRLF");
    assert.ok(m.isValid("test", sig.trimEnd(), pk), "no trailing newline");
    assert.equal(m.isValid("test\n", sig, pk), false, "other message");
    const p = m.parseSignature(sig); p.trustedComment += "x";
    assert.equal(m.isValid("test", p, pk), false, "tampered trusted comment");
  });
}

test("verifies Ed25519 prehashed signature; legacy only on opt-in", () => {
  assert.equal(m.verify("test", ED_HASHED_SIG, ED_PK).trustedComment, "timestamp:1635443258\tfile:test\thashed");
  assert.throws(() => m.verify("test", ED_LEGACY_SIG, ED_PK), /legacy/);
  assert.ok(m.isValid("test", ED_LEGACY_SIG, ED_PK, { allowLegacy: true }));
  assert.equal(m.isValid("tesT", ED_HASHED_SIG, ED_PK), false);
});

test("rejects mismatched algorithms and key ids", () => {
  const sl = m.parseSignature(v("minisign.minisig2"));
  const ed = m.parsePublicKey(ED_PK);
  assert.throws(() => m.verify("test", { ...sl, keyId: ed.keyId }, ed), /SLH-DSA signature/);
  const edSig = m.parseSignature(ED_HASHED_SIG);
  const slpk = m.parsePublicKey(SL_UNENC_PK);
  assert.throws(() => m.verify("test", { ...edSig, keyId: slpk.keyId }, slpk), /Ed25519 signature/);
  assert.throws(() => m.verify("test", v("minisign.minisig2"), SL_UNENC_PK), /key id/);
});

test("rejects malformed input", () => {
  assert.throws(() => m.parsePublicKey("WFh" + SL_UNENC_PK.split("\n")[1].slice(3)), /algorithm|base64/);
  assert.throws(() => m.parseSignature("untrusted comment: x\nU0w=\ntrusted comment: y\n"), /length/);
  const sig = v("minisign.minisig2").split("\n");
  assert.throws(() => m.parseSignature(sig[0] + "\n" + sig[1] + "\n" + "not trusted\n"), /trusted comment/);
});

test("parses unencrypted keys and key ids match minisign's printed ids", () => {
  const sk = m.parseSecretKey(SL_UNENC_SK);
  assert.equal(sk.algorithm, "SL"); assert.equal(sk.keyIdHex, "37C2FF88265FDDD0");
  assert.deepEqual(m.parsePublicKey(m.publicKeyFromSecretKey(sk)).publicKey, m.parsePublicKey(SL_UNENC_PK).publicKey);
  const ek = m.parseSecretKey(ED_UNENC_SK);
  assert.equal(ek.keyIdHex, "B141866BA4568B38");
  assert.deepEqual(ek.publicKey, m.parsePublicKey(ED_UNENC_PK).publicKey);
  const bad = SL_UNENC_SK.replace("U0wAAEIy", "U0wAAEIz");
  assert.throws(() => m.parseSecretKey(bad));
});

test("SLH-DSA sign with minisign 2.0 key verifies against its public key", () => {
  const sig = m.sign("hello minisign2", SL_UNENC_SK, { trustedComment: "timestamp:1765000000\tfile:hello" });
  assert.equal(sig.split("\n").length, 4); // 3 lines + trailing newline
  assert.ok(sig.startsWith("untrusted comment: signature from minisign2 secret key\nU0"));
  assert.equal(m.verify("hello minisign2", sig, SL_UNENC_PK).trustedComment, "timestamp:1765000000\tfile:hello");
});

test("Ed25519 sign round trip with minisign key", () => {
  const sig = m.sign("x", ED_UNENC_SK, { trustedComment: "t" });
  assert.ok(m.isValid("x", sig, ED_UNENC_PK));
});

test("generated key pairs round trip", () => {
  for (const alg of ["SL", "Ed"]) {
    const kp = m.generateKeyPair(alg);
    const again = m.parseSecretKey(kp.secretKeyText);
    assert.equal(again.keyIdHex, kp.secretKey.keyIdHex);
    assert.ok(m.isValid("data", m.sign("data", kp.secretKeyText), kp.publicKeyText));
  }
  assert.throws(() => m.sign("d", m.generateKeyPair("Ed").secretKeyText, { trustedComment: "a\nb" }), /single line/);
});

test("libsodium scrypt parameter selection for minisign's SENSITIVE limits", () => {
  assert.deepEqual(m.scryptParams(33554432n, 1073741824n), { N: 1 << 20, r: 8, p: 1 });
});

test("decrypts real encrypted keys (scrypt N=2^20) and rejects a wrong password", { skip: process.env.SKIP_SLOW === "1" }, () => {
  const sk = m.parseSecretKey(SL_ENC_SK, { password: "testpass" });
  assert.deepEqual(sk.publicKey, m.parsePublicKey(SL_ENC_PK).publicKey);
  assert.throws(() => m.parseSecretKey(SL_ENC_SK, { password: "nope" }), /wrong password/);
  assert.throws(() => m.parseSecretKey(SL_ENC_SK), /password is required/);
});
