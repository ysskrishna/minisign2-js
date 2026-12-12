#!/usr/bin/env node
// minisign2 -Vm <file> (-p <pubkey file> | -P <base64 key>) [-x <sigfile>] [--allow-legacy]
import { readFileSync } from "node:fs";
import { verify, MinisignError } from "./index.js";
const a = process.argv.slice(2);
const get = (f) => { const i = a.indexOf(f); return i >= 0 ? a[i + 1] : undefined; };
if (!a.includes("-V") && !a.includes("-Vm")) {
  console.error("usage: minisign2 -Vm <file> (-p <key.pub> | -P <base64>) [-x <file.minisig2>] [--allow-legacy]");
  process.exit(2);
}
const file = get("-Vm") ?? get("-m");
if (!file) { console.error("missing -m <file>"); process.exit(2); }
const pk = get("-P") ?? readFileSync(get("-p") ?? "minisign2.pub", "utf8");
let sigPath = get("-x"), sigText;
if (!sigPath) { for (const ext of [".minisig2", ".minisig"]) { try { sigText = readFileSync(file + ext, "utf8"); sigPath = file + ext; break; } catch {} } }
else sigText = readFileSync(sigPath, "utf8");
if (!sigText) { console.error("no signature found (" + file + ".minisig2 or .minisig)"); process.exit(2); }
try {
  const r = verify(readFileSync(file), sigText, pk, { allowLegacy: a.includes("--allow-legacy") });
  console.log("Signature and comment signature verified\nTrusted comment: " + r.trustedComment);
} catch (e) {
  console.error(e instanceof MinisignError ? e.message : String(e));
  process.exit(1);
}
