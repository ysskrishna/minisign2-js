import * as m from "../../index.js";
import { writeFileSync, readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
const dir = "./tmp"; import { mkdirSync } from "node:fs"; mkdirSync(dir, { recursive: true });
let pass = 0, fail = 0; const ok = (c, n) => { c ? pass++ : (fail++, console.log("FAIL", n)); };
const go = (...a) => { try { return execFileSync("./interop", a).toString().trim(); } catch (e) { return "ERR " + e.stdout?.toString(); } };
const sizes = [0, 1, 1000, 65537, 1 << 20];
for (const alg of ["SL", "Ed"]) for (let i = 0; i < 5; i++) {
  const kp = m.generateKeyPair(alg);
  writeFileSync(dir + "/k.pub", kp.publicKeyText); writeFileSync(dir + "/k.key", kp.secretKeyText);
  const msg = crypto.getRandomValues(new Uint8Array(Math.min(sizes[i], 65536))); const big = new Uint8Array(sizes[i]); big.set(msg);
  writeFileSync(dir + "/msg", big);
  // JS signs -> Go verifies
  writeFileSync(dir + "/js.sig", m.sign(big, kp.secretKeyText, { trustedComment: "timestamp:1\tfile:msg" }));
  ok(go("verify", dir + "/k.pub", dir + "/msg", dir + "/js.sig") === "OK", alg + " js->go " + i);
  // Go signs -> JS verifies
  ok(go("sign", dir + "/k.key", dir + "/msg", dir + "/go.sig") === "SIGNED", alg + " go sign " + i);
  const gs = readFileSync(dir + "/go.sig", "utf8");
  ok(m.isValid(big, gs, kp.publicKeyText), alg + " go->js " + i);
  // tamper: flip one byte of the message
  if (big.length) { const t = big.slice(); t[t.length - 1] ^= 1; ok(!m.isValid(t, gs, kp.publicKeyText), alg + " tamper " + i);
    writeFileSync(dir + "/msg2", t); ok(go("verify", dir + "/k.pub", dir + "/msg2", dir + "/js.sig").includes("FAIL"), alg + " go tamper " + i); }
}
console.log("interop pass", pass, "fail", fail);
