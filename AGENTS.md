# AGENTS.md

Operating manual for AI agents working in this repository.

## Scope

`minisign2` verifies and creates Minisign signatures in JavaScript: Minisign 2 (`SL`, SLH-DSA-SHA2-128s, `.minisig2`) and Minisign 1 (`ED` prehashed and legacy `Ed` Ed25519, `.minisig`). It is published to npm as [`minisign2`](https://www.npmjs.com/package/minisign2). The Python port lives in [ysskrishna/minisign2](https://github.com/ysskrishna/minisign2).

## Stack

- **Runtime:** Node.js >= 20.19, ESM (`"type": "module"`), plain JavaScript with hand-written `index.d.ts`
- **Crypto:** `@noble/post-quantum`, `@noble/curves` and `@noble/hashes` only; no native code
- **Tests:** `node:test` with real vectors from minisign 2.0 and minizign, plus an optional two-way interop harness against go-minisign (`test/interop/`)
- **CI:** GitHub Actions on `pull_request` and `push` to `main`, Ubuntu and macOS, Node 20 and 24

## Architecture

| File | Purpose |
|------|---------|
| `index.js` | Parsing, verification, signing, key generation and scrypt key decryption |
| `index.d.ts` | Public TypeScript types; keep in step with `index.js` exports |
| `cli.js` | `minisign2 -Vm` verify-only CLI |
| `test/minisign2.test.js` | Unit tests and reference vectors |
| `test/vectors/` | `.minisig2` files made by minisign 2.0 and minizign |
| `test/interop/` | Go harness and `matrix.mjs` for interop with go-minisign |

## Commands

| Command | Purpose |
|---------|---------|
| `npm ci` | Install from lockfile (CI and clean installs) |
| `npm test` | Unit tests and vectors (`node --test test/*.test.js`, about 15 s) |
| `SKIP_SLOW=1 npm test` | Skip the scrypt N=2^20 key decryption test |
| `npm pack --dry-run` | Check the published file list |
| `bash scripts/validate-release.sh` | Check `package.json`, `package-lock.json` and `CHANGELOG.md` agree on the version |

Full checkpoint before merge:

```bash
npm ci && npm test && node --check cli.js && npm pack --dry-run
```

## Always

- Run `npm test` before committing.
- Keep the wire format byte-compatible with minisign, minizign and go-minisign; a format change needs a vector from one of them.
- Keep `index.d.ts` in step with the exports in `index.js`.
- Match existing code style and keep diffs minimal.

## Ask first

- Adding a runtime dependency.
- Following a change to the Minisign 2 format.
- Publishing to npm or changing the package name.

## Never

- Commit secrets, tokens, `.env` files or real secret keys (test keys only).
- Accept a signature when the key id, algorithm pair or trusted comment does not match.

See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, CI, and release workflow.

## Releases

When the owner asks to ship a release:

1. Bump `version` in `package.json` and run `npm install --package-lock-only`. Run `bash scripts/validate-release.sh`.
2. Add a `## [x.y.z] - YYYY-MM-DD` section to `CHANGELOG.md` with a footer link.
3. Run the full checkpoint locally.
4. Merge to `main`.
5. Tag and push: `make release` (creates `v$(package.json version)` and triggers GitHub Release + npm publish).

Do not create tags or GitHub releases unless the owner asks.
