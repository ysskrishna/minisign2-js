# Changelog

All notable changes to `minisign2` are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Removed CLAUDE.md, which only pointed at AGENTS.md, so Claude Code loads the repository rules.

## [1.0.2] - 2026-12-22

### Added

- Add Context7 and DeepWiki documentation badges to the README.

## [1.0.1] - 2026-12-15

### Changed

- Use the product title in the README

## [1.0.0] - 2026-12-13

First release. Implements the Minisign 2 signature format (minisign 2.0, 2026-12-04) and the Minisign 1 Ed25519 format.

### Added

- `verify()` and `isValid()` for `.minisig2` (SLH-DSA-SHA2-128s) and `.minisig` (prehashed Ed25519) signatures, with legacy Ed25519 signatures behind `allowLegacy`
- `sign()` with minisign and minizign secret keys, including password-encrypted keys (scrypt)
- `generateKeyPair()` for unencrypted SLH-DSA and Ed25519 key pairs
- `parsePublicKey()`, `parseSignature()`, `parseSecretKey()`, `publicKeyFromSecretKey()` and `scryptParams()`
- `MinisignError` for every rejected key, signature or message
- `minisign2 -Vm` CLI to verify a file against a public key
- TypeScript types

[Unreleased]: https://github.com/ysskrishna/minisign2-js/compare/v1.0.2...HEAD
[1.0.2]: https://github.com/ysskrishna/minisign2-js/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/ysskrishna/minisign2-js/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/ysskrishna/minisign2-js/releases/tag/v1.0.0
