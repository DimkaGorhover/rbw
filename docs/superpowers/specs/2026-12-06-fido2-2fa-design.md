# FIDO2 / WebAuthn 2FA at login (release A)

Date: 2026-12-06. Status: approved 2026-12-06.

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
  still log in without the key: within about 3 s of no key answering, a
  "Plug in your security key" dialog appears, and Cancel goes on to that
  method (see Plug-in dialog).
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
  `mise run lint && mise run test && mise run deny && mise run doc` passes; every `deny.toml` exception says why.
- Server facts (bitwarden/server, read 2026-12-06):
  `ServiceCollectionExtensions.cs` sets the Fido2 `ServerDomain` to the host
  of the vault URI, so the rpId on cloud is `vault.bitwarden.com`, the
  `ui_url` host. `WebAuthnTokenProvider` sends
  `userVerification: discouraged` and an `appid` extension of
  `{vault}/app-id.json` (same origin). The challenge comes in the identity error response as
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
  in `Debug`): it carries the challenge and credential IDs. Scope: this
  covers a successfully parsed response. The existing `warn!("{e}: {body}")`
  lines on a parse failure (`api.rs` ~953, ~1042, ~1613) are left as they
  are.
- `error.rs`: `Error::TwoFactorRequired` gains
  `webauthn: Option<serde_json::Value>`, the non-null value under key `"7"`.
  `Error` derives `Debug`, so the same rule applies: the field is wrapped so
  its `Debug` prints a placeholder, never the challenge.
- `pinentry.rs`: a `confirm(pinentry, title, desc, ok, cancel, environment)` that runs a pinentry `CONFIRM` (with `SETOK`/`SETCANCEL`)
  and returns OK or Cancel. New code (no source to port); deade1e's
  per-use SSH confirmation (pending in backports.md) can reuse it later.
- `protocol.rs`: `Response::Progress { message: String }`, with its arm in
  `Response::kind()`.

### Agent (`src/bin/rbw-agent/`)

- New `webauthn.rs` behind `#[cfg(feature = "fido2")]`, ported from
  `fd8248fc`:
  - `prepare(ui_url, challenge)`: origin from `ui_url` (https, or http only
    for localhost); rpId defaults to the host and must equal it exactly,
    and a mismatch names both hosts and suggests `rbw config set ui_url`
    (`Config::ui_url()` in `config.rs` gains a special case for
    `https://api.bitwarden.com`, mapping it to `https://vault.bitwarden.com`
    next to the EU case, with a test: README says `base_url` defaults to
    that URL, so US users may set it explicitly);
    AppID, when present, must be same-origin; non-empty challenge and
    allow-list of `public-key` credentials; user verification mapped from
    the request; timeout from the request clamped to 1-120 s (default
    60 s). `use_ctap1_fallback` is **`false`**, unlike both sources: in
    `authenticator` 0.5 `statemachine.rs` `sign`, `true` calls
    `dev.downgrade_to_ctap1()` and forces the legacy U2F path, which would
    make the PIN/UV handling dead code and fail on keys with U2F off. With
    `false` the CTAP2 path (`ctap2::sign`) runs and sends `PresenceRequired`
    once a device is in use, which the 3 s plug-in check relies on. Keys
    registered as U2F in Bitwarden still work through the `appid`
    extension. The timeout covers the PIN prompt and the touch together, as in
    the source. Client data JSON is built once, hashed, and the same bytes
    are sent back.
  - `authenticate(sock, environment, ui_url, challenge)`: `ui_url` comes from
    `rbw::config::Config::load()?.ui_url()` (the source took an `account`;
    this tree has none). Runs the sign on
    `AuthenticatorService`, forwards status updates; a Drop guard cancels
    the device operation on any exit (error, timeout, client gone, Cancel). The
    client hangup in this tree only sets `CLIENT_GONE`
    (`src/bin/rbw-agent/agent.rs`), so the touch-wait `select!` also waits
    on `CLIENT_GONE`, as the agent's `getpin` does, and returns an error;
    the guard then cancels the device.
  - **Plug-in dialog** (owner's decision). If no status update arrives
    within 3 s of starting the sign (a plugged-in key reports presence or
    PIN well under that), the agent shows a pinentry `confirm` dialog:
    "Plug in your security key", OK / Cancel. OK: the agent waits another
    3 s for the key and shows the dialog again if it still has not
    answered. Cancel: the device step ends with a `KeyCancelled` outcome,
    which falls through (below). The sign keeps running while the dialog is
    open, so a key plugged in at any time is used; the dialog is closed as
    soon as the key answers. The dialog wait is a `select!` over the key
    answering, `CLIENT_GONE` and the confirm result. Bounds and failures:
    - Client gone: the dialog is closed and the login ends (no
      fall-through).
    - The dialog itself times out (pinentry's `--timeout 120`) or pinentry
      fails (no display, spawn error, an error other than cancel): outcome
      `NoKey`, which ends the login with "no security key" and does **not**
      fall through, so nothing is sent (no Email 2FA mail) to an absent
      user.
    - The OK loop runs at most 5 rounds; after the 5th OK with still no key
      the outcome is `NoKey`.
    - A sign that times out while no key has answered is restarted silently
      with the same challenge. A key that first answers near the end of a
      sign's timeout gets only the time left for PIN and touch; accepted as
      rare (the user retries `rbw login`). Once the key has answered, the request timeout
      (server value clamped to 1-120 s, covering PIN and touch) applies; if it
      expires before the dialog loop ends, the sign is restarted with the same
      challenge, and a server rejection of a stale challenge is the fatal case
      below.
  - Status handling: presence/select-device → `Progress` "touch the key";
    PIN required / invalid PIN (with attempts left) → PIN through the
    agent's own `getpin` wrapper (so it ends when the client disconnects);
    invalid UV → progress message; select result → first credential (all
    allowed credentials belong to this account); interactive management →
    error.
  - `assertion_token`: the returned credential must be in the allow list
    (or the only one in it); serialize `id`, `rawId`, `type`,
    `response.{authenticatorData, clientDataJson, signature, userHandle}`,
    `extensions.appid`. Field names match the Bitwarden web connector
    (bitwarden/clients `apps/web/src/connectors/common-webauthn.ts` at
    `51b9d34dd2`, read 2026-12-06: `authenticatorData`, `clientDataJson`,
    `signature`; it sends no `userHandle`, the port's `null` is kept).
- `actions.rs` `login`: WebAuthn goes first in the supported provider list
  when the feature is on (it is what the owner uses; Bitwarden's clients
  also rank it above OTP methods). The WebAuthn branch calls
  `webauthn::authenticate`, then `rbw::actions::login` with the token and
  provider 7.
  - **Client gone first.** After any device-step error the agent checks
    `CLIENT_GONE` (`*gone.borrow()`) before anything else; if set, it
    returns at once: no `Progress` line, no fall-through (so Ctrl+C at the
    PIN prompt never sends an Email 2FA mail). This is needed because the
    `getpin` wrapper returns `PinentryCancelled` for both a user cancel and
    a hangup.
  - **Fall-through** (owner's decision: only the user's own choices move
    on). Cancel in the plug-in dialog and Cancel at the key's PIN prompt
    (a user cancel, not a client hangup) move on to the next supported
    provider in the list, after a `Progress` line saying so. With none
    left, the login ends with "no security key". Every other failure
    before a token is sent (key error, touch timeout, `NoKey`, provider 7
    listed with no challenge, a `prepare` rejection such as an rpId
    mismatch) ends the login with its full error text (so the
    `rbw config set ui_url` hint stays visible) and sends nothing else,
    so no Email 2FA mail is triggered by a failure.
  - The next-step decision is a small pure function over (error kind,
    client gone, remaining providers), unit-tested.
  - A token the server rejects is fatal, with a message to run
    `rbw login` again (the challenge is single-use).
  - Without the feature: when no supported method matched and the list
    contains WebAuthn, the error says rbw was built without the `fido2`
    feature instead of the generic unsupported message. The check is a
    small function so a unit test covers it in the feature-off build.
  - The PIN zeroization limit (`authenticator::Pin` holds a plain
    `String`) is noted in a `shortcut:` comment.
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
mismatch error names both hosts; a feature-off test of the "built
without `fido2`" message; and the next-step function: next provider
chosen on dialog Cancel and on PIN cancel, a key error or timeout ends
the login without trying another provider, client gone gives no
fall-through, Cancel with none left gives "no security key". The plug-in
dialog loop is driven by a fake status source in a test (no key for 3 s →
confirm called; OK → wait again; Cancel → `KeyCancelled`; key answers →
no dialog; key answers while the dialog is open → dialog closed; client
gone → login ends; confirm timeout or error → `NoKey`; 5 OKs → `NoKey`).

The feature-off build is checked: the `lint` and `test` mise tasks gain a
second run with `--no-default-features --features clipboard`, since
`--all-features` never compiles the cfg'd-out path and there is no CI.

Manual check before release: `rbw login` on Bitwarden cloud US with a
YubiKey, with and without a FIDO2 PIN set; Ctrl+C while waiting for touch
ends the wait and the key stops blinking; with the key unplugged, the
plug-in dialog appears within about 3 s, OK then plugging in the key
logs in, and Cancel with TOTP also enabled goes to the TOTP prompt; Ctrl+C
at the PIN prompt with Email 2FA enabled sends no mail; Ctrl+C at the
plug-in dialog closes it and ends the login; with the key already plugged
in, no dialog appears. Not tested: Linux and a tty pinentry
(`pinentry-curses`), where the dialog and `Progress` lines share the
terminal.

### Docs and records

- README 2FA section: WebAuthn supported (default feature, libudev on
  Linux, musl build line); Duo still unsupported. Rewrite the paragraph that
  tells users to add a supported method: it now applies to Duo-only
  accounts, and say that with WebAuthn plus another method, rbw tries the
  key first, shows the plug-in dialog when no key answers, and Cancel
  falls back.
- README installation (`cargo` section): on Linux a default build needs
  libudev and pkg-config (`libudev-dev`, `pkg-config`); musl builds use
  `--no-default-features --features clipboard`. `tests/vw/e2e.sh` is not
  edited: it builds on the host, which on Linux now needs libudev; the
  README note covers it. `[package.metadata.deb]` `depends`
  gains `libudev1`.
- ADR 0006 "Skipped" table: a row for `authenticator` 0.5 and the old
  versions it holds (serde_cbor, aes 0.8, cbc 0.1, hkdf 0.12, base64 0.21,
  core-foundation 0.9, whatever `cargo deny` lists).
- ADR 0008 "FIDO2 2FA via `authenticator`": the source, the crate choice,
  the rpId rule, the fall-through, and that release B builds on it. It
  records that pschmitt `fd8248fc` was the port base by decision, although
  ADR 0001 ranks pschmitt as reference only (it is a faithful port of
  doy#383 onto a newer tree).
- `docs/backports.md`: doy#383 / pschmitt `fd8248fc` ported; doy#334
  skipped (overlaps, crate not picked); doy#395 pending (reference for
  release B, not to be taken whole); doy#355 skipped (desktop-app
  biometrics, not a YubiKey path). The existing pending row "doy#324 |
  doy PR #355, #395 | Touch ID unlock" is split into two rows: #355
  skipped, #395 pending. The
  ported row lists what was dropped from the sources: workflows,
  `flake.nix`, `justfile`, `kill_on_drop` in pinentry (this fork ends
  pinentry with SIGTERM), `config_pinentry_timeout` (this fork's `getpin`
  has a fixed timeout and no socket argument), and the unrelated clippy
  hunks in `src/actions.rs`, `daemon.rs`, `commands.rs`, `dirs.rs`, the
  `account` parameter and the `async`/`pub` `config_pinentry` change.
- `LONG_VERSION` already credits Philipp Schmitt; add Frederik Schwan
  (GitHub `freswa`, author of https://github.com/doy/rbw/pull/383, read
  2026-12-06).
- `CHANGELOG.md` Unreleased entry (released as 1.20.0), opening with
  "After upgrading, run `rbw stop-agent`" like 1.19.0 and 1.19.1, and with
  a "Changed" line: accounts with WebAuthn plus another method, logging in
  without the key (e.g. over SSH), now see the plug-in dialog after 3 s and
  press Cancel to reach the other method.

## Left to the builder

- Exact `deny.toml` skip list and version numbers (from `cargo deny`).
- Wording of progress messages.

## Changed in the final review (2026-12-06)

Messages only; the outcomes above are unchanged. A failed or timed-out
plug-in dialog ends the login with "plug-in dialog failed: <cause>" instead
of `NoKey`; 5 OKs with no key say "no security key found after 5 tries";
Cancel with no other method says "security key cancelled and no other
two-step login method is available". `bin/rbw-pinentry-keyring` passes the
confirm dialog through. See ADR 0008.
