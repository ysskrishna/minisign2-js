# Minisign2 for JavaScript

[![CI](https://github.com/ysskrishna/minisign2-js/actions/workflows/ci.yml/badge.svg)](https://github.com/ysskrishna/minisign2-js/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/ysskrishna/minisign2-js?style=flat-square)](https://github.com/ysskrishna/minisign2-js/releases)
[![npm version](https://img.shields.io/npm/v/minisign2.svg?style=flat-square)](https://www.npmjs.com/package/minisign2)
[![npm downloads](https://img.shields.io/npm/dm/minisign2.svg?style=flat-square)](https://www.npmjs.com/package/minisign2)
[![Context7](https://img.shields.io/badge/Context7-docs-18181B)](https://context7.com/ysskrishna/minisign2-js)
[![Ask DeepWiki](https://img.shields.io/badge/DeepWiki-ask-18181B)](https://deepwiki.com/ysskrishna/minisign2-js)
[![License: MIT](https://img.shields.io/github/license/ysskrishna/minisign2-js.svg?style=flat-square)](LICENSE)
[![Author site](https://img.shields.io/badge/author-ysskrishna.space-informational)](https://ysskrishna.space)

Verify and create [Minisign](https://jedisct1.github.io/minisign/) signatures in JavaScript and TypeScript, including **Minisign 2** post-quantum (SLH-DSA-SHA2-128s) `.minisig2` signatures.

Minisign 2 shipped on 4 Dec 2026, and `minisign -G` now makes SLH-DSA keys by default. Other npm packages only understand Ed25519 `.minisig` files, so they can't check anything signed with a new key. This package handles both formats, so a Node CLI, an Electron or Tauri updater, or a release pipeline keeps verifying downloads after the switch.

Also available for Python: [Minisign2 on PyPI](https://pypi.org/project/minisign2/) ([repository](https://github.com/ysskrishna/minisign2)).

## Features

- **Minisign 2 and 1**: verifies `.minisig2` (SLH-DSA) and `.minisig` (Ed25519, prehashed; legacy signatures only with `allowLegacy`)
- **Signing**: signs with minisign and minizign secret keys, including password-encrypted ones (scrypt, as in libsodium), and generates new key pairs
- **Strict checks**: the signature, the key id, the algorithm pair and the trusted comment must all match, or `verify()` throws `MinisignError`
- **Pure JavaScript** on audited [@noble](https://paulmillr.com/noble/) crypto. No native code. ESM with TypeScript types
- **CLI**: `minisign2 -Vm <file> -P <key>` verifies a download the same way `minisign -V` does
- **Tested against real vectors** from minisign 2.0 and minizign, with two-way interop against go-minisign

## Installation

```bash
npm install minisign2
```

Requires Node.js 20.19 or later.

## Usage

### Verify a download

```js
import { readFileSync } from "node:fs";
import { verify, isValid } from "minisign2";

const fileBytes = readFileSync("app.tar.gz");
const sigText = readFileSync("app.tar.gz.minisig2", "utf8");

const { trustedComment } = verify(fileBytes, sigText, "U0wP8J9gYC64AuwHQ6cR6e7fIqAmp4XY/Vj0pxUj9DGSMojSN/xBt/qz");
// throws MinisignError if the signature, key id or trusted comment doesn't match

isValid(fileBytes, sigText, "U0wP8J9gYC64AuwHQ6cR6e7fIqAmp4XY/Vj0pxUj9DGSMojSN/xBt/qz"); // true or false
```

The public key can be the base64 line or the whole `minisign.pub` file. Pass `{ allowLegacy: true }` to accept old non-prehashed Ed25519 signatures.

### Sign

```js
import { readFileSync, writeFileSync } from "node:fs";
import { sign, generateKeyPair } from "minisign2";

// A new unencrypted key pair, like `minisign -G -W` (SLH-DSA by default; "Ed" for Ed25519)
const { secretKeyText, publicKeyText } = generateKeyPair("SL");

const sig = sign(readFileSync("app.tar.gz"), secretKeyText, { trustedComment: "timestamp:1765000000\tfile:app.tar.gz" });
writeFileSync("app.tar.gz.minisig2", sig);
```

For a password-protected key made by `minisign -G`, pass its file text and `{ password: "..." }`.

### CLI (verify only)

```sh
npx minisign2 -Vm app.tar.gz -P U0wP8J9gYC64AuwHQ6cR6e7fIqAmp4XY/Vj0pxUj9DGSMojSN/xBt/qz
```

It looks for `app.tar.gz.minisig2`, then `app.tar.gz.minisig`. Use `-p minisign.pub` for a key file, `-x <file>` for another signature path and `--allow-legacy` for old Ed25519 signatures. It exits 0 when the signature verifies, 1 when it does not, and 2 on bad usage.

### Notes

- SLH-DSA signatures are 7,856 bytes, and verification takes milliseconds. Signing takes about 1.3 s in Node on a laptop-class CPU, which is fine for release signing but not for hot paths.
- Decrypting a password-protected key uses scrypt with N=2^20 (1 GiB), as minisign does.
- Generated key files are written unencrypted. Use the `minisign` CLI to make password-protected keys.

## Development

```bash
git clone https://github.com/ysskrishna/minisign2-js.git
cd minisign2-js
npm ci
npm test
```

`SKIP_SLOW=1 npm test` skips the scrypt key decryption test. See [CONTRIBUTING.md](CONTRIBUTING.md) for the go-minisign interop check and the release flow.

## Project links

- [npm package](https://www.npmjs.com/package/minisign2)
- [Python package](https://github.com/ysskrishna/minisign2)
- [Minisign](https://jedisct1.github.io/minisign/) and [go-minisign](https://github.com/jedisct1/go-minisign)
- [Report issues](https://github.com/ysskrishna/minisign2-js/issues)

## Built and maintained by

Minisign2 for JavaScript is built and maintained by:

| | Name | GitHub | Role |
|---|------|--------|------|
| <img src="https://github.com/ysskrishna.png?size=120" width="60" height="60" alt="Y. Siva Sai Krishna"> | **Y. Siva Sai Krishna** | [@ysskrishna](https://github.com/ysskrishna) | Creator |

## Changelog

See [CHANGELOG](CHANGELOG.md) for release history.

## Support

If you find this project helpful:

- ⭐ Star the repository
- 🐛 [Report issues](https://github.com/ysskrishna/minisign2-js/issues)
- 🔀 Submit pull requests
- 💝 [Sponsor on GitHub](https://github.com/sponsors/ysskrishna)

## License

MIT © [Y. Siva Sai Krishna](https://github.com/ysskrishna) - see [LICENSE](LICENSE) for details.

---

<p align="left">
  <a href="https://github.com/ysskrishna">Author's GitHub</a> •
  <a href="https://linkedin.com/in/ysskrishna">Author's LinkedIn</a> •
  <a href="https://ysskrishna.space">Author's site</a> •
  <a href="https://www.npmjs.com/package/minisign2">npm package</a> •
  <a href="https://github.com/ysskrishna/minisign2">Python package</a> •
  <a href="https://github.com/ysskrishna/minisign2-js">repository</a> •
  <a href="https://github.com/ysskrishna/minisign2-js/issues">Report Issues</a>
</p>
