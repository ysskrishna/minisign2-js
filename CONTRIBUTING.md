# Contributing

Guide for contributors and maintainers. End-user install and usage live in [README.md](README.md).

## Prerequisites

- **Node.js** >= 20.19
- **npm** (ships with Node)
- **Go** 1.25 or later, only for the optional go-minisign interop check

## Getting started

```bash
git clone https://github.com/ysskrishna/minisign2-js.git
cd minisign2-js
npm ci
npm test
```

Run the full checkpoint before opening a PR or cutting a release:

```bash
npm ci && npm test && node --check cli.js && npm pack --dry-run
```

## Commands

| Command | Purpose |
|---------|---------|
| `npm ci` | Install from lockfile (CI and clean installs) |
| `npm test` | Unit tests and reference vectors |
| `SKIP_SLOW=1 npm test` | Skip the scrypt N=2^20 key decryption test (about 7 s) |
| `make release` | Tag `v$(version)` from `package.json` and push (triggers CI publish) |
| `bash scripts/validate-release.sh` | Check `package.json`, `package-lock.json` and `CHANGELOG.md` agree on the version |

### Interop with go-minisign

`test/interop/` signs and verifies in both directions against go-minisign, for SLH-DSA and Ed25519 keys and messages from 0 B to 1 MiB, and checks that tampered messages are rejected on both sides:

```bash
git clone https://github.com/jedisct1/go-minisign test/interop/go-minisign
cd test/interop && go mod tidy && go build -o interop . && node matrix.mjs
```

## Conventions

- minisign, minizign and go-minisign are the reference. A change that alters the bytes of a key or signature needs a vector from one of them.
- Keep `index.d.ts` in step with `index.js`.
- No runtime dependencies beyond `@noble`.

AI agents working in this repo should also read [AGENTS.md](AGENTS.md).

## CI

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| `ci.yml` | PR and push to `main` | tests, CLI syntax check and pack check on Ubuntu and macOS, Node 20 and 24 |
| `create-release.yml` | push tag `v*.*.*` | GitHub Release from the matching `CHANGELOG.md` section using `ysskrishna/changelog-release-action@v1` |
| `publish-npm.yml` | push tag `v*`, release published, manual dispatch | validate, test, `npm publish` via OIDC |

Publish uses the GitHub **`prod`** environment and [npm trusted publishing](https://docs.npmjs.com/trusted-publishers), so there is no `NPM_TOKEN` secret in CI.

## Releasing

Package: [`minisign2`](https://www.npmjs.com/package/minisign2)

1. Bump `version` in `package.json`, run `npm install --package-lock-only`, and add a `## [x.y.z] - YYYY-MM-DD` section to `CHANGELOG.md` (required by **Create Release**).
2. Run `bash scripts/validate-release.sh` and the full checkpoint locally.
3. Merge to `main`.
4. Tag and push:

```bash
make release
```

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `Create Release` failed | Add a matching `## [x.y.z]` block in `CHANGELOG.md` |
| CI publish `403` | Trusted publisher must match `ysskrishna/minisign2-js`, `publish-npm.yml`, and `prod` |
| Tag != `package.json` | Version on the tagged commit must match the tag (`v1.0.1` -> `"1.0.1"`) |
| `npm publish` version exists | Bump the version before tagging; npm cannot republish a version |
