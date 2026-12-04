# 0005. Source-only distribution, no CI

Date: 2026-12-04. Status: accepted. Supersedes the **Releases** bullet of
[ADR 0001](0001-fork-policy.md).

## Context

Round 1 shipped GitHub Actions workflows (tests, cross builds, a release job
that attached binaries). The v1.15.1 runs failed: the macOS jobs never got a
hosted runner. The fork has one user, who installs tools with mise and can
build from source. Upstream's Makefile publishes to crates.io, a Debian
repository signed with doy's minisign key, and GitHub; none of that applies
to this fork.

## Decision

- **No GitHub Actions.** `.github/workflows/` is deleted. The gate is local:
  prek runs fmt and clippy on commit, tests and cargo-deny on push, and
  `mise run ci` runs everything.
- **No binaries or packages.** Users build from a tag: mise's
  `cargo:DimkaGorhover/rbw` backend or `cargo install --git --tag`.
- **Releases are a tag plus notes.** `mise run release` runs `mise run ci`,
  checks that CHANGELOG.md has a section for the Cargo version and that the
  tag is new, tags `vX.Y.Z`, pushes it, and creates a GitHub release whose
  body is that CHANGELOG section, with no assets.
- **The Makefile is replaced by mise tasks** (`build`, `check`, `clean`,
  `completions`, `release`) on the host target. Upstream's publish targets
  are dropped.
- Renovate stays for Cargo, mise and pre-commit updates; its GitHub Actions
  rule is removed.

## Consequences

- Nothing checks a push that skipped the hooks (`--no-verify`); the release
  task's `mise run ci` is the last line.
- Platform coverage is whatever the maintainer runs (macOS). Linux and
  Windows builds are not tested.
- Upstream changes to the Makefile or workflows no longer apply; the ledger
  marks them skipped.
