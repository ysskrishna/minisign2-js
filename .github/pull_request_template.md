## Why

<!-- What was wrong or missing, and who it affects. Link the issue: "Fixes #123". -->

## What changed

<!-- The changes a reviewer needs to know, in a few bullets. -->

## How I verified

<!--
- `npm test` result, and the interop run if the signing or parsing code changed.
- New or changed tests, and whether they fail without the change.
- What you checked by hand.
-->

## Merge Danger

**Door:** <!-- two-way: a revert fully undoes it.
one-way: a revert can't fully undo it (a published version, a key or signature
format change, a removed export, a raised minimum Node version). -->

**Blast Radius:** <!-- small: one function or rare path. medium: a common path
(one algorithm, the CLI). large: every verify or sign call. Say why. -->

## Checklist

- [ ] `npm test` passes
- [ ] `index.d.ts` matches the exports, for API changes
- [ ] CHANGELOG describes the change, for user-visible changes
- [ ] No AI tool, model or agent credited as an author or co-author
