# 0006. Dependency updates and the Renovate policy

Date: 2026-12-04. Status: accepted.

## Context

The first Renovate dry run (Renovate 45.15.1) planned 26 branches. Three
problems with them:

- `:pinAllExceptPeerDependencies` would rewrite every Cargo.toml requirement
  to `=x.y.z` and pin the mise tools set to `latest`. Cargo.lock and
  mise.lock already pin exact versions, and mise.toml pins only `rust` on
  purpose.
- The RustCrypto crates (aes, cbc, block-padding, hmac, hkdf, pbkdf2, argon2,
  sha1, sha2, pkcs8, rsa, signature) share the cipher, digest and rand_core
  trait crates. A PR that bumps one of them does not compile.
- Six upgrades break APIs, and the fork has no CI ([ADR 0005](0005-source-only-distribution.md)),
  so a Renovate PR is never checked and Renovate cannot fix code.

## Decision

- **No exact pins.** The pin preset is dropped; the lockfiles stay the source
  of exact versions.
- **Groups.** One `rustcrypto` group for the twelve crates above, one
  `mise tools` group for every mise tool except `rust`, which keeps its own PR
  because a new toolchain can fail `clippy -Dwarnings`.
- **Breaking upgrades are done by hand**, one commit per crate or group, each
  passing `mise run lint && mise run test && mise run deny && mise run doc`. Renovate keeps the patch and minor
  bumps.
- **A blocked upgrade is skipped and recorded here**, not forced with
  `[patch]` or a git dependency.
- **The crypto paths have known-answer tests** whose expected values come from
  Python `cryptography` and `argon2-cffi`, not from the crates under test:
  AES-256-CBC with HMAC-SHA256, RSA-OAEP-SHA1, PBKDF2, Argon2id, HKDF, SSH
  `rsa-sha2-256`/`rsa-sha2-512` signing, and TOTP (RFC 6238 vectors). The
  throwaway keys live in `src/testdata/`, excluded from `detect-private-key`
  and gitleaks.

## Upgrades done

aes 0.9, cbc 0.2, block-padding 0.4, hmac 0.13, hkdf 0.13, pbkdf2 0.13,
argon2 0.6, sha1 0.11, sha2 0.11, pkcs8 0.11, rsa 0.10, rand 0.10,
totp-rs 6, tokio-tungstenite 0.30, reqwest 0.13, ssh-agent-lib 0.6,
base64 0.23, rust 1.100.0.

- The `rand_8` alias (rand 0.8 for rsa 0.9's RNG) is gone.
- reqwest 0.13 verifies certificates with rustls-platform-verifier (the OS
  trust store) and uses aws-lc-rs. With tokio-tungstenite 0.30 also on
  aws-lc-rs, ring is no longer in the tree, so rustls links one provider.
  `api::test::test_tls_clients_build` catches a missing or ambiguous provider,
  which otherwise only panics at runtime.

## Skipped

| Crate | Held at | Why | Revisit when |
| -- | -- | -- | -- |
| signature | 2.x | ssh-agent-lib 0.6 uses ssh-key 0.6, which signs ed25519 through signature 2. rsa 0.10 brings signature 3 for the RSA path (`rsa::signature`). | ssh-key 0.7 is stable and ssh-agent-lib moves to it |
| ssh-key (transitive) | 0.6 | 0.7 is still a release candidate. It keeps the old RustCrypto stack (rsa 0.9, digest 0.10, crypto-bigint 0.5, rand 0.8) in the tree; deny.toml has a `skip-tree` for ssh-agent-lib. | same |
| authenticator (transitive olds) | 0.5 | aes 0.8, base64 0.21, bitflags 1, cbc 0.1, core-foundation 0.9 and serde_cbor (RUSTSEC-2021-0127, unmaintained): the optional `fido2` feature keeps the old RustCrypto line; deny.toml has a `skip` per duplicate and an `ignore` for the advisory. | an `authenticator` release drops serde_cbor and the old RustCrypto line |
| foldhash (transitive) | 0.1 and 0.2 | ratatui 0.30 (via hashbrown 0.17) brings foldhash 0.2, while hashbrown 0.15 (arboard on Linux) keeps 0.1; deny.toml has a `skip` for foldhash 0.1. | hashbrown 0.15 leaves the tree |

The mise tool lockfile bumps from the dry run were releases under seven days
old, which mise's `minimum_release_age` holds back. They come in once they are
old enough.

## Consequences

- RUSTSEC-2026-0387 (crypto-bigint 0.5) no longer affects rbw's own RSA,
  which is on crypto-bigint 0.7. It remains on the ssh-key path, still ignored
  in deny.toml.
- Found while testing, present before this change: the agent cannot answer a
  legacy `ssh-rsa` (SHA-1) sign request. ssh-key 0.6 rejects the signature
  with `Encoding(Length)`, so the client gets an error. OpenSSH has not asked
  for `ssh-rsa` by default since 8.8. Tracked in the ledger.
- The repository has issues turned off, so Renovate's Dependency Dashboard
  cannot be created.
