# Passkey login and key unlock (release B)

Date: 2026-12-06. Status: draft.

## Intent

The owner opens Bitwarden with a YubiKey and wants rbw to do the same: log
in and unlock with the key instead of typing the master password. Release A
(branch `feat/fido2-2fa`, [ADR 0008](../../adr/0008-fido2-2fa.md)) added the
key as a second login step. Release B, stacked on it, adds:

- **Passkey login.** `rbw login` uses Bitwarden's "log in with passkey"
  (`grant_type=webauthn`): no master password, no 2FA.
- **Key unlock.** `rbw unlock` (and every unlock the agent does on its own)
  decrypts the vault with the WebAuthn PRF extension (CTAP2 hmac-secret), as
  the Bitwarden web vault's "unlock with passkey" does.

Both sit behind one config setting and fall back to the master password.
Research with sources (server `e996b53`, clients `51b9d34`, sdk-internal
`f946b43`, PR #395 `e6ed35b`) is summarised under Facts below.

## Settled in the interview

1. One setting, `fido2_unlock` (bool, default off), makes both `rbw login`
   and `rbw unlock` try the key first.
1. Passkey login that fails or is cancelled for any reason falls back to the
   normal password login (then release A's 2FA).
1. When the key offers several passkeys, rbw picks the one whose user name
   is the configured email; if the server logs into a different account
   than configured, rbw refuses and falls back to the password.
1. SSH-agent unlocks (no rbw client attached) try the key too, with the
   plug-in dialog and PIN through pinentry.
1. Unlock: every failure except a client hangup falls back to the master
   password prompt.
1. Entries with master-password re-prompt still ask for the master
   password.
1. Accounts without a master password are out of scope.
1. The passkey must be registered in Bitwarden with "use for encryption";
   only USB/NFC security keys work (not iCloud, Google or phone passkeys).
1. Reuse Mozilla `authenticator` 0.5 and release A's plug-in dialog; ADR
   0009, backports rows, CHANGELOG. doy#395 is reference only.

## Goals

- With `fido2_unlock` on, `rbw login` on Bitwarden cloud US with a YubiKey
  (passkey registered with encryption) completes with touch + PIN, and the
  vault is unlocked without the master password.
- With `fido2_unlock` on, `rbw unlock` and agent-initiated unlocks (SSH
  agent) unlock with touch + PIN, whether the session was
  logged in by passkey or by password.
- Nothing gets worse with the setting off: the code paths are unchanged.
- The master password always still works: as fallback, for re-prompt, and
  after the setting is turned off.

## Non-goals

- Accounts without a master password (SSO trusted devices, key connector).
- Registering passkeys (done in the web vault).
- Platform passkeys (iCloud Keychain, Google Password Manager, phones).
- Local key wraps of rbw's own (#395's YubiKey hmac-secret enrolment, Touch
  ID).
- Refreshing KDF settings from sync (pre-existing staleness; noted only).

## Anti-goals

- Logging into or unlocking an account other than the configured email.
- Storing anything derived from the master password, the PRF output or the
  user key on disk that is not already stored today (the PRF options from
  sync are server-encrypted blobs; they are fine).
- Relaxing `Db::needs_login()` the way #395 does: a passkey login must still
  store `Key` and the KDF settings so the password fallback and re-prompt
  keep working.
- Hashing the PRF salt twice (the crate already applies the "WebAuthn PRF"
  hash).
- A hang: every wait keeps release A's bounds (plug-in dialog, request
  timeout, client hangup).

## Facts (from the research)

- **Assertion options.** `GET {identity}/accounts/webauthn/assertion-options`,
  no auth. Response `{ options, token }`: `options` has `challenge`,
  `timeout`, `rpId`, `allowCredentials: []` (discoverable), `userVerification: "required"`; `token` is opaque, single-use, 17 minutes. Accept both JSON
  casings.
- **Token request.** `POST {identity}/connect/token`, form:
  `grant_type=webauthn`, `token`, `deviceResponse` (a JSON string),
  `scope=api offline_access`, `client_id=cli`, `deviceType`,
  `deviceIdentifier`, `deviceName`. The server skips 2FA and the new-device
  email for this grant.
- **`deviceResponse`.** `{id, rawId, type: "public-key", extensions: {}, response: {authenticatorData, signature, clientDataJSON, userHandle}}`,
  base64url. The server's deserializer is case-sensitive: **`clientDataJSON`**,
  not release A's `clientDataJson` (which the 2FA path accepts). `userHandle`
  is required (the user id). The PRF output is never sent.
- **Token response.** Same as the password grant (`access_token`,
  `refresh_token`, `Key`, `Kdf*`) plus
  `UserDecryptionOptions.WebAuthnPrfOption { EncryptedPrivateKey (type 2), EncryptedUserKey (type 4), CredentialId }` when the credential has PRF.
- **Sync.** `UserDecryption.WebAuthnPrfOptions[]` lists every PRF-enabled
  credential of the account (same fields). This is where an already
  logged-in client gets its unlock options.
- **rpId** is the vault host (`vault.bitwarden.com`), origin the vault URL:
  release A's `ui_url` rule.
- **PRF crypto.** PRF input `SHA-256("passwordless-login")` as
  `prf.eval.first`. Output (32 bytes; reject all zeros, as the SDK does) is
  an HKDF PRK: expand "enc" 32 B and "mac" 32 B into a 64-byte key (what
  `src/identity.rs` already does for the master key). That key decrypts
  `EncryptedPrivateKey` (type 2) to a PKCS#8 RSA key, which decrypts
  `EncryptedUserKey` (type 4, RSA-OAEP-SHA1) to the user key. All three
  primitives exist in rbw.
- **Unlock without the server.** The web client asserts with a zero
  challenge, allow list = every PRF option's credential id, and picks the
  option whose credential id matches the response. Nothing is verified
  remotely; the decryption is the check.
- **`authenticator` 0.5.** `AuthenticationExtensionsClientInputs.prf`
  (`eval`, `eval_by_credential`) is supported and hashed by the crate; do not
  also set `hmac_get_secret` (it wins). Output in
  `SignResult.extensions.prf.results.first`. PRF needs the CTAP shared
  secret, so `UserVerificationRequirement::Required`. Empty allow list works;
  several matching credentials arrive as `SelectResultNotice(sender, Vec<user entity>)`.

## Approaches

1. **Bitwarden-native passkey login and PRF unlock, built on release A's
   `webauthn.rs`.** PRF options come from sync (and seed from the login
   response). **Picked** in the interview: it is how Bitwarden's own clients
   work, works for password-logged-in sessions too, and stores nothing new
   but server blobs.
1. **Port doy#395's flow.** Rejected: it uses `ctap-hid-fido2` (a second
   FIDO stack), takes PRF options only from the login response (password
   sessions never get key unlock; removed credentials go stale), relaxes
   `needs_login()`, and bundles Touch ID and multi-account.
1. **Local hmac-secret wrap of the user key.** Rejected in release A's
   interview: rbw's own security model, a secret derived from the vault on
   disk.

## Design

### Config

`fido2_unlock: bool` in `src/config.rs` (serde default false), settable with
`rbw config set fido2_unlock true` and `unset`, wired like the other
settings in `src/bin/rbw/commands.rs`. Present in every build; with the
`fido2` feature off it is ignored with a one-time warning in the agent log.

### Library (`src/`)

- `api.rs`:
  - `Client::webauthn_assertion_options() -> (serde_json::Value, String)`:
    the `options` object (kept as JSON, like release A's challenge) and the
    `token`.
  - A WebAuthn variant of the token request (`token`, `deviceResponse`) and
    `Client::login_webauthn(token, device_response) -> (access_token, refresh_token, protected_key, Option<PrfOption>)`. Same device fields and error handling as the
    password login. The assertion `token`, the options and the
    `deviceResponse` are wrapped in release A's `Redacted` (or get a custom
    `Debug`), so they never reach logs.
  - The webauthn grant gets its own response struct with `key: Option<String>`; `ConnectTokenRes` (shared by password and SSO) stays
    as it is. The KDF settings come from `client.prelogin(&email)` after the
    email check, as `rbw::actions::login` already does, not from the token
    response.
  - `PrfOption { credential_id, encrypted_private_key, encrypted_user_key }`
    (serde rename + alias for both casings), parsed from the login response
    and from sync `UserDecryption.WebAuthnPrfOptions`. `SyncRes` gains it;
    `rbw::actions::sync`/`sync_once` return it (the tuple grows or becomes
    a struct), and the agent's `sync` sets `db.prf_options` before
    `save_db`.
  - A missing `Key` in the passkey login response gives a clear "accounts
    without a master password are not supported" error.
- `db.rs`: `Db.prf_options: Vec<PrfOption>` (`serde(default, skip_serializing_if = "Vec::is_empty")`), replaced on every sync, seeded
  from the login response.
- `actions.rs` (library): split today's `unlock` into the KDF part and
  `unlock_with_user_key(keys, protected_private_key, protected_org_keys)`;
  add `prf_unlock(prf: &[u8], option: &PrfOption, protected_private_key, protected_org_keys) -> (Keys, org keys)` that rejects an all-zero or
  non-32-byte PRF, derives the key, decrypts private key then user key, then
  calls the shared tail. Both paths produce exactly what `unlock_success`
  takes today.

### Agent (`src/bin/rbw-agent/`)

- `webauthn.rs`:
  - Two request builders sharing one core: `prepare_login(ui_url, options)` from the server options (empty allow list, server challenge,
    rpId and timeout, same rpId/origin checks as release A's `prepare`: rpId
    must equal the `ui_url` host), and `prepare_unlock(ui_url, allow: &[credential ids])` with no server options (rpId = `ui_url` host,
    60 s timeout as release A's default, 32 random bytes of challenge; the
    web client uses zeros, nothing verifies it, random is no worse). Both:
    UV `Required`, `prf.eval.first = SHA-256("passwordless-login")`, no
    `hmac_get_secret`.
  - Response checks: release A's `assertion_token` rejects any credential
    not in the allow list. Login (empty allow list) instead requires the key
    to return the credential id and a non-empty `user.id`, and skips the
    membership check; unlock keeps the check.
  - `authenticate` is generalised rather than copied: it takes the prepared
    request, an `Option<&mut Sock>` (no progress lines without a client:
    SSH agent and agent-initiated unlocks) and the configured email for
    `SelectResultNotice` (pick the entry whose `name` equals the email,
    case-insensitively; none matches → `KeyFailure::Other("no passkey for <email> on this key")`). The crate builds that list with `filter_map`
    over results that may lack a user (`ctap2/mod.rs:688`), so if the entry
    count differs from the result count rbw answers `None` (cancel) rather
    than risk an index into the wrong credential.
  - With no client (SSH agent) there is no "touch your key" line, so the
    PIN pinentry description says to touch the key after entering the PIN.
    It returns the `SignResult` pieces the caller needs: the assertion for
    the server and the PRF output, kept apart. Release A's 2FA call keeps
    its behaviour (first credential, no PRF).
  - The login assertion serialises `clientDataJSON` and the real
    `userHandle`. Release A's 2FA serialisation is unchanged
    (`clientDataJson`, which its path accepts and the web connector sends).
  - Plug-in dialog, PIN prompt, `CLIENT_GONE` handling and timeouts: release
    A's, unchanged.
- `actions.rs`:
  - **Login.** When `fido2_unlock` is on and the agent's login branch runs
    (db needs login, or an explicit login after `refresh_token_rejected`,
    actions.rs:88): fetch
    assertion options, `authenticate` (discoverable), `login_webauthn`.
    Then check the account: the access token's `email` claim (rbw already
    decodes JWT claims, `src/api.rs`) must equal the configured email,
    case-insensitively; a missing `email` claim or an undecodable token
    counts as a mismatch (the claim reader, today `sub`-only in
    `access_token_user_id`, is generalised). Otherwise drop the tokens and
    fall back. On success
    store tokens, `Key`, KDF and the PRF option (a `login_success` variant
    without the password), sync, then unlock from the PRF output with the
    matching option; if that fails, fall back to the master password unlock
    prompt (the login itself stands). On any failure before tokens are
    stored, except a client hangup, send a progress line with the reason
    and run today's password login.
  - **Unlock.** `unlock_state` gains `sock: Option<&mut Sock>` (callers with
    a client pass it). When `fido2_unlock` is on and `db.prf_options` is not
    empty: `authenticate` with allow list = all option credential ids, pick
    the option whose credential id matches the response, `prf_unlock`,
    `unlock_success`. Any failure except a client hangup (no key, Cancel,
    PIN cancel, timeout, key error, no PRF result, decrypt failure) logs the
    reason (a progress line when there is a client) and runs today's
    `prompt_master_password`. Client gone ends the unlock. The `UNLOCK`
    mutex covers the key attempt too, so concurrent callers still get one
    prompt. `fido2_unlock` on with no PRF options goes straight to the
    password prompt, with a one-line progress hint that no
    encryption-enabled passkey is registered.
  - **Re-prompt** (`decrypt_cipher` → `prompt_master_password`) is unchanged.
  - **Known fallback.** Some keys may not return hmac-secret on
    GetNextAssertion, so when several credentials match (several accounts
    at login, several PRF passkeys on one key at unlock) the picked result
    may carry no PRF output. rbw does not re-assert; it falls back to the
    master password, and the ADR and README say so.

### Tests

- `api.rs`: assertion-options parsing (both casings); token request form
  fields for `grant_type=webauthn`; token response with and without
  `WebAuthnPrfOption`; sync with `UserDecryption.WebAuthnPrfOptions` (both
  casings, empty, absent); missing `Key` error.
- `actions.rs` (lib): `prf_unlock` round trip with a fixture built in the
  test (generate an RSA key, wrap it with a PRF-derived key, wrap a user
  key with RSA-OAEP-SHA1, then unlock); all-zero and short PRF rejected;
  wrong option fails with a decrypt error, not a panic; a right user key
  with a `protected_private_key` from another key fails (the MAC check);
  sync replaces stale `prf_options`.
- `webauthn.rs`: `prepare_discoverable` sets UV required, the PRF eval
  input `SHA-256("passwordless-login")`, no `hmac_get_secret`, empty vs
  given allow list, and keeps release A's rpId/origin checks; the login
  serialisation uses `clientDataJSON` and includes `userHandle`; release A's
  2FA serialisation test still passes unchanged; select-by-email picks the
  right index (case-insensitively), errors when none matches, and answers
  `None` when the entity and result counts differ.
- Agent: the fall-back decisions as pure functions (login: which failures
  fall back; unlock: everything but client gone; setting off: today's
  path), unit-tested; the email check against JWT claims, including a
  missing claim and an undecodable token.
- Both feature sets keep passing (`mise run lint && mise run test && mise run doc`; `deny` if dependencies change).

Manual check (owner, with release A's): on Bitwarden cloud US with a YubiKey
whose passkey has encryption on, `fido2_unlock` on: `rbw login` from a fresh
profile logs in and unlocks with touch + PIN; `rbw lock` then `rbw unlock`
uses the key; key unplugged → plug-in dialog → Cancel → master password
prompt; a session logged in by password also unlocks by key; an SSH
connection that needs a key unlocks via pinentry; a re-prompt entry asks for
the master password; `fido2_unlock` off behaves like release A.

### Docs and records

- README: a "Unlock with a security key" section: the setting, the
  passkey-with-encryption requirement, USB/NFC only, fallbacks (including
  the multi-credential one), re-prompt; `fido2_unlock` in the Configuration
  list; a line in "This fork".
- ADR 0009 "Passkey login and PRF unlock": facts above with sources,
  approaches, the email check, `clientDataJSON` casing, PRF options from
  sync, what was not taken from #395.
- `docs/backports.md`: the existing `doy#324 | doy PR #395` row becomes
  "reference" with what was used
  (flow shape) and not (crate, needs_login relaxation, Touch ID,
  multi-account).
- `CHANGELOG.md` Unreleased (shared with release A; both ship as 1.20.0).

## Left to the builder

- Exact names of new functions and types beyond those above.
- Progress-line wording.
- Whether the PRF output gets its own zeroizing type (preferred:
  `rbw::locked` memory) or a `shortcut:` comment if the crate hands it back
  as a plain `Vec`.
