# FIDO2 / WebAuthn 2FA at login (release A)

Date: 2026-12-06. Status: draft.

## Intent

The owner logs in to Bitwarden cloud (US) with the master password plus a
YubiKey in FIDO2 mode (WebAuthn two-step login, provider type 7). rbw only
supports Email, Authenticator and Yubico OTP, so `rbw login` fails with
`unsupported two factor methods`. Release A makes `rbw login` work with that
setup: the agent talks to the key over USB, asks for its PIN through
pinentry when the key wants one, and sends the signed assertion as the 2FA
token.

This is the first half of YubiKey support. Release B (later, its own spec
and ADR) adds passwordless login and key-based unlock through Bitwarden's
passkey PRF. It reuses the FIDO stack chosen here.

## Goals

- `rbw login` against Bitwarden cloud completes with WebAuthn 2FA on macOS
  with a YubiKey. Linux is expected to work when libudev is present, but is
  untested ([ADR 0005](../../adr/0005-source-only-distribution.md)).
- Accounts that also have a supported method (TOTP, email, Yubico OTP) can
  still log in without the key, as today.
- The agent tells the user to touch the key; the PIN prompt goes through the
  existing pinentry path (`getpin` in `src/bin/rbw-agent/actions.rs`, which
  ends the prompt when the client goes away).
- The assertion the agent produces cannot be aimed at another site: the
  relying party, origin and AppID are checked against the configured web
  vault before the key is touched.

## Non-goals

- Passwordless login and unlock without the master password (release B).
- Duo.
- Letting the user pick a 2FA method when the account has several (the
  fall-through below covers the no-key case).
- Registering keys (done in the Bitwarden web vault).
- Hardware tests in CI or the e2e harness; Vaultwarden e2e stays as is.

## Anti-goals

- An assertion signed for an rpId or origin the user did not configure.
- A login that hangs forever waiting on a key: every wait has a timeout and
  ends when the client disconnects.
- Breaking `--no-default-features` builds (musl).

## Constraints

- Trust model ([ADR 0001](../../adr/0001-fork-policy.md)): read the whole
  source diff, port it by hand, name the source in the commit.
- Dependency policy ([ADR 0006](../../adr/0006-dependency-updates.md)):
  `mise run lint test deny doc` passes; every `deny.toml` exception says why.
- Server facts (bitwarden/server, read 2026-12-06):
  `ServiceCollectionExtensions.cs` sets the Fido2 `ServerDomain` to the host
  of the vault URI, so the rpId on cloud is `vault.bitwarden.com`, the
  `ui_url` host. `WebAuthnTokenProvider` sends `userVerification: discouraged` and an `appid` extension of `{vault}/app-id.json` (same
  origin). The challenge comes in the identity error response as
  `TwoFactorProviders2["7"]`.
- The agent protocol version is derived from the crate version
  (`src/protocol.rs`), so a new `Response` variant needs no extra
  compatibility work: a mismatched client and agent already refuse each
  other. This holds because the release bumps the crate version: it ships
  as 1.20.0 (new feature), under that CHANGELOG section.

## Approaches

The source of the code was settled in the interview; the approaches below
record what was weighed.

1. **Port doy#383 through pschmitt `fd8248fc`** (Mozilla `authenticator`
   0.5, `crypto_rust`, no OpenSSL). About 900 lines, half of them tests. It
   validates rpId/origin/AppID and the returned credential. Costs: the
   unmaintained `serde_cbor` (RUSTSEC-2021-0127, maintenance only) and
   duplicate old RustCrypto versions, both `deny.toml` exceptions.
   **Picked.** Smallest, already reviewed once by a porter, and the same
   crate covers hmac-secret for release B.
1. **Port doy#334** (kanidm `webauthn-authenticator-rs`). Similar size, a
   maintained crate, but unreviewed and unknown hmac-secret support.
1. **Carve the 2FA part out of doy#395** (`ctap-hid-fido2`). Tested on
   macOS with a YubiKey, but it is buried in an 11k-line bundle with
   multi-account and Touch ID; extraction is the riskiest of the three.

Within approach 1, how the agent tells the user to touch the key:

- **New `Response::Progress { message }`**, which the CLI prints to stderr
  while it waits for the final response (as the source does). **Picked.**
- Put the instruction in a pinentry dialog: there is nothing to type, and a
  key without a PIN would show a dialog that has to be dismissed.

## Design

### Build

- `Cargo.toml`: `authenticator = { version = "0.5", default-features = false, features = ["crypto_rust"], optional = true }`; feature
  `fido2 = ["dep:authenticator"]`; `default = ["clipboard", "fido2"]`.
- Linux builds need libudev (`libudev-dev` / `systemd-devel`) and
  pkg-config. musl builds use `--no-default-features --features clipboard`.
  README says so.
- `deny.toml`: ignore RUSTSEC-2021-0127 and skip the duplicate versions
  `authenticator` pulls in; the exact list is whatever `cargo deny check`
  reports, each with a comment naming `authenticator` 0.5. RUSTSEC-2021-0127
  gets a pending row in `docs/backports.md` like the other ignored
  advisories. Any further advisory in the `authenticator` tree (beyond this
  maintenance notice) stops the work for a decision by the owner.

### Library (`src/`)

- `api.rs`: `ConnectErrorRes` also reads `TwoFactorProviders2`
  (alias `twoFactorProviders2`) as a map of provider id to JSON.
  Provider list = `TwoFactorProviders` when present, else the parsed keys of
  `TwoFactorProviders2` (unknown ids dropped). The new field is kept out of
  the `{error_res:?}` log line at the end of `classify_login_error` (skip it
  in `Debug`): it carries the challenge and credential IDs.
- `error.rs`: `Error::TwoFactorRequired` gains
  `webauthn: Option<serde_json::Value>`, the non-null value under key `"7"`.
- `protocol.rs`: `Response::Progress { message: String }`, with its arm in
  `Response::kind()`.

### Agent (`src/bin/rbw-agent/`)

- New `webauthn.rs` behind `#[cfg(feature = "fido2")]`, ported from
  `fd8248fc`:
  - `prepare(ui_url, challenge)`: origin from `ui_url` (https, or http only
    for localhost); rpId defaults to the host and must equal it exactly,
    and a mismatch names both hosts and suggests `rbw config set ui_url`
    (e.g. a config with `base_url` `https://api.bitwarden.com` gets that
    host as `ui_url`, since `config.rs` only special-cases EU);
    AppID, when present, must be same-origin; non-empty challenge and
    allow-list of `public-key` credentials; user verification mapped from
    the request; timeout from the request clamped to 1-120 s (default
    60 s). The timeout covers the PIN prompt and the touch together, as in
    the source. Client data JSON is built once, hashed, and the same bytes
    are sent back.
  - `authenticate(sock, environment, challenge)`: runs the sign on
    `AuthenticatorService`, forwards status updates; a Drop guard cancels
    the device operation on any exit (error, timeout, client gone). The
    client hangup in this tree only sets `CLIENT_GONE`
    (`src/bin/rbw-agent/agent.rs`), so the touch-wait `select!` also waits
    on `CLIENT_GONE`, as the agent's `getpin` does, and returns an error;
    the guard then cancels the device.
  - Status handling: presence/select-device → `Progress` "touch the key";
    PIN required / invalid PIN (with attempts left) → PIN through the
    agent's own `getpin` wrapper (so it ends when the client disconnects);
    invalid UV → progress message; select result → first credential (all
    allowed credentials belong to this account); interactive management →
    error.
  - `assertion_token`: the returned credential must be in the allow list
    (or the only one in it); serialize `id`, `rawId`, `type`,
    `response.{authenticatorData, clientDataJson, signature, userHandle}`,
    `extensions.appid`. The field names are checked against what the
    Bitwarden web client sends before release.
- `actions.rs` `login`: WebAuthn goes first in the supported provider list
  when the feature is on (it is what the owner uses; Bitwarden's clients
  also rank it above OTP methods). The WebAuthn branch calls
  `webauthn::authenticate`, then `rbw::actions::login` with the token and
  provider 7.
  - **Fall-through.** If the device step fails before a token exists (no
    key found, timeout, PIN cancelled, key error), the agent says so in a
    `Progress` line and moves on to the next supported provider in the
    list, as if WebAuthn were not offered. Only when no other supported
    provider is left is the device error returned. Client gone ends the
    login, no fall-through.
  - A token the server rejects is fatal, with a message to run
    `rbw login` again (the challenge is single-use).
  - Without the feature: when no supported method matched and the list
    contains WebAuthn, the error says rbw was built without the `fido2`
    feature instead of the generic unsupported message. The check is a
    small function so a unit test covers it in the feature-off build.
  - The PIN zeroization limit (`authenticator::Pin`
    holds a plain `String`) is noted in a `shortcut:` comment.
- `main.rs`: `mod webauthn` behind the feature.

### CLI (`src/bin/rbw/sock.rs`)

`recv` loops: each `Progress` line is printed to stderr (through the
existing escape-sequence stripping, since the agent builds the text), the
first other response is returned.

### Tests

Port the source's unit tests: challenge parsing for both casings and
legacy provider lists (`api.rs`), `prepare` accept/reject cases,
assertion serialization and credential checks (`webauthn.rs`), and
`Sock::recv` skipping progress lines. Add a `prepare` case for the cloud
shape: `ui_url` `https://vault.bitwarden.com`, rpId `vault.bitwarden.com`,
AppID `https://vault.bitwarden.com/app-id.json`; a case where the rpId
mismatch error names both hosts; and a feature-off test of the "built
without `fido2`" message.

The feature-off build is checked: the `lint` and `test` mise tasks gain a
second run with `--no-default-features --features clipboard`, since
`--all-features` never compiles the cfg'd-out path and there is no CI.

Manual check before release: `rbw login` on Bitwarden cloud US with a
YubiKey, with and without a FIDO2 PIN set; Ctrl+C while waiting for touch
ends the wait and the key stops blinking; with the key unplugged and TOTP
also enabled, login falls through to the TOTP prompt.

### Docs and records

- README 2FA section: WebAuthn supported (default feature, libudev on
  Linux, musl build line); Duo still unsupported. Rewrite the paragraph that
  tells users to add a supported method: it now applies to Duo-only
  accounts, and say that with WebAuthn plus another method, rbw tries the
  key first and falls back.
- ADR 0008 "FIDO2 2FA via `authenticator`": the source, the crate choice,
  the rpId rule, the fall-through, and that release B builds on it. It
  records that pschmitt `fd8248fc` was the port base by decision, although
  ADR 0001 ranks pschmitt as reference only (it is a faithful port of
  doy#383 onto a newer tree).
- `docs/backports.md`: doy#383 / pschmitt `fd8248fc` ported; doy#334
  skipped (overlaps, crate not picked); doy#395 pending (reference for
  release B, not to be taken whole); doy#355 skipped (desktop-app
  biometrics, not a YubiKey path). The existing pending row "doy#324 |
  doy PR #355, #395 | Touch ID unlock" is edited, not duplicated. The
  ported row lists what was dropped from the sources: workflows,
  `flake.nix`, `justfile`, `kill_on_drop` in pinentry (this fork ends
  pinentry with SIGTERM), `config_pinentry_timeout` (this fork's `getpin`
  has a fixed timeout and no socket argument), and the unrelated clippy
  hunks in `src/actions.rs`, `daemon.rs`, `commands.rs`, `dirs.rs`.
- `LONG_VERSION` already credits Philipp Schmitt; add Frederik Schwan
  (author of doy#383).
- `CHANGELOG.md` Unreleased entry (released as 1.20.0).

## Left to the builder

- Exact `deny.toml` skip list and version numbers (from `cargo deny`).
- Wording of progress messages.
