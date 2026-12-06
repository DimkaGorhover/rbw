# Passkey login and key unlock Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** With `fido2_unlock` on, `rbw login` logs in with a Bitwarden passkey on a USB/NFC security key, and `rbw unlock` (and SSH-agent unlocks) unlock with the key's PRF output, falling back to the master password.

**Architecture:** The library learns the PRF unlock options (from sync and the passkey login response), the `grant_type=webauthn` token request and a PRF-based unlock. The agent's `webauthn.rs` (release A) gains two request builders with the PRF extension and a client-optional `authenticate`; the agent's login and `unlock_state` try the key first when the setting is on.

**Tech Stack:** Rust, Mozilla `authenticator` 0.5 (`crypto_rust`), `hkdf`/`sha2`/`rsa` (already deps), serde, tokio.

**Spec:** `docs/superpowers/specs/2026-12-06-fido2-passkey-design.md` (approved). Release A: `docs/adr/0008-fido2-2fa.md`.

## Global Constraints

- Setting name `fido2_unlock`, bool, default false. With it off, login and unlock behave exactly as today.
- Passkey login request: `POST {identity}/connect/token`, form `grant_type=webauthn`, `token`, `deviceResponse` (JSON string), `scope=api offline_access`, `client_id=cli`, `deviceType`, `deviceIdentifier`, `deviceName`, and no `twoFactorToken`/`twoFactorProvider`.
- Login `deviceResponse` uses `clientDataJSON` (exact case) and the real `userHandle`. Release A's 2FA serialisation (`clientDataJson`) is unchanged.
- PRF input: `prf.eval.first = SHA-256("passwordless-login")`. The crate hashes "WebAuthn PRF" itself: do not hash twice; do not set `hmac_get_secret`. UV `Required`.
- PRF output: exactly 32 bytes, not all zero; HKDF-SHA256 `from_prk(prf)`, expand `"enc"` 32 B and `"mac"` 32 B into the 64-byte key.
- The configured email must equal the access token's `email` claim, case-insensitively; a missing claim or undecodable token is a mismatch.
- The assertion `token`, the options JSON and `deviceResponse` never appear in `Debug` output (use `rbw::api::Redacted`).
- PRF output, derived keys and the user key live in `rbw::locked` memory.
- No new dependencies. `ConnectTokenRes` and `Db::needs_login()` keep their current shape and behaviour.
- Checks: `mise run lint && mise run test && mise run doc` (runs both feature sets: default and `--no-default-features --features clipboard`). Code behind the `fido2` feature compiles out cleanly without it.
- Commits end with `Claude-Session: https://claude.ai/code/session_017tRg7BNMMwu4d14GmFUtK2`. A pre-commit hook may rewrite markdown; if a commit fails because files changed, `git add` them and commit again.

## Rulings made while planning

- **Multi-credential pick.** `authenticator` 0.5 sends `SelectResultNotice` with user entities only (`ctap2/mod.rs:688`, `filter_map`), not the result count, so the spec's "answer `None` when the counts differ" cannot be checked. Login: pick the entity whose `name` equals the email (case-insensitive), `None` if none matches. A wrong index there can only log into another account, which the JWT email check rejects. Unlock: answer `Some(0)`. Every allowed credential belongs to this account, and the result is matched back to its option by credential id.
- **Sync result.** `api::Client::sync` and `rbw::actions::sync` return a named struct `rbw::api::SyncData` instead of a 5-tuple.
- **KDF on passkey login.** From `rbw::actions::prelogin`-style `client.prelogin(email)` after the email check (spec), so the stored KDF matches the password path.

## Review Focus

1. A db written by an older rbw (no `prf_options` field) must load, and a db with no options must not write the field. Owner: Task 1 (`test_old_db_has_no_prf_options`).
1. A sync response without `UserDecryption`, or with `UserDecryption` but no PRF list, gives an empty list, not an error. Owner: Task 1 (`sync_prf_options_absent`).
1. The stored credential id is base64url, padded or not. The key returns raw bytes, so matching is on decoded bytes. Owner: Task 4 (`unlock_matches_credential_by_bytes`).
1. A key that returns no PRF result (passkey without "use for encryption") must fall back to the password, not panic or hang. Owner: Task 4 (`prf_output_missing_is_failure`) and Task 5 (decision test).
1. With the `fido2` feature off and `fido2_unlock` true, login and unlock behave as today, plus one warning. Owner: Task 5 (`key_unlock_decision` cases) and the no-default-features build.

______________________________________________________________________

### Task 1: PRF options from sync, stored in the db; the `fido2_unlock` setting

**Files:**

- Modify: `src/db.rs` (new `PrfOption`, `Db.prf_options`)
- Modify: `src/api.rs:425-433` (`SyncRes`), `src/api.rs:1178-1225` (`Client::sync`)
- Modify: `src/actions.rs:137-170` (`sync`, `sync_once`)
- Modify: `src/bin/rbw-agent/actions.rs:741-821` (agent `sync`)
- Modify: `src/config.rs:8-43` (`fido2_unlock`), `src/bin/rbw/commands.rs:~1149-1200` (`config set/unset`)
- Modify: `README.md` Configuration list (`README.md:52-79`)

**Interfaces:**

- Produces:

  - `rbw::db::PrfOption { pub credential_id: String, pub encrypted_private_key: String, pub encrypted_user_key: String }`: `Serialize, Deserialize, Debug, Clone, PartialEq, Eq`; serde `rename = "CredentialId", alias = "credentialId"`, `"EncryptedPrivateKey"/"encryptedPrivateKey"`, `"EncryptedUserKey"/"encryptedUserKey"`.
  - `rbw::db::Db.prf_options: Vec<PrfOption>` with `#[serde(default, skip_serializing_if = "Vec::is_empty")]`.
  - `rbw::api::SyncData { pub protected_key: String, pub protected_private_key: String, pub protected_org_keys: HashMap<String, String>, pub entries: Vec<rbw::db::Entry>, pub prf_options: Vec<rbw::db::PrfOption> }`.
  - `rbw::actions::sync(access_token, refresh_token) -> (Option<RefreshedTokens>, Result<rbw::api::SyncData>)`.
  - `rbw::config::Config.fido2_unlock: bool` (`#[serde(default)]`).

- [ ] **Step 1: Write the failing tests**

In `src/db.rs` tests: `test_old_db_has_no_prf_options` (a db JSON without the field loads with an empty `prf_options`, and serialising a db with empty options has no `prf_options` key); `test_prf_options_roundtrip` (one option survives save-format serialise/deserialise).

In `src/api.rs` tests, parse `SyncRes` bodies (reuse the existing sync fixture helpers near `sync_cipher`):

- `sync_prf_options_pascal`: `"UserDecryption":{"WebAuthnPrfOptions":[{"CredentialId":"AQID","EncryptedPrivateKey":"2.a|b|c","EncryptedUserKey":"4.d"}]}` → one option with those values.
- `sync_prf_options_camel`: the same with `userDecryption`/`webAuthnPrfOptions`/`credentialId`/... → same result.
- `sync_prf_options_absent`: no `UserDecryption` → empty; `"UserDecryption":{}` → empty; `"WebAuthnPrfOptions":null` → empty; `"WebAuthnPrfOptions":[]` → empty.

In `src/config.rs` tests: `fido2_unlock_defaults_off` (a config JSON without it → `false`).

In the agent (`src/bin/rbw-agent/actions.rs` tests): `sync_replaces_prf_options`, for the pure helper below. Given a db with two stale options and `SyncData` with one new option, after `apply_sync(&mut db, data)` the db holds exactly the new one.

- [ ] **Step 2: Run them to verify they fail**

Run: `cargo test --lib -- prf_options fido2_unlock; cargo test --bin rbw-agent -- sync_replaces_prf_options`
Expected: compile errors (unknown field/type).

- [ ] **Step 3: Implement**

- `SyncRes` gains `#[serde(rename = "UserDecryption", alias = "userDecryption", default)] user_decryption: Option<SyncResUserDecryption>`, where `SyncResUserDecryption` has `#[serde(rename = "WebAuthnPrfOptions", alias = "webAuthnPrfOptions", default)] web_authn_prf_options: Option<Vec<rbw::db::PrfOption>>`.

- `Client::sync` returns `SyncData`; `rbw::actions::sync`/`sync_once` pass it through.

- Agent `sync`: move the field assignments after the error handling into `fn apply_sync(db: &mut rbw::db::Db, data: rbw::api::SyncData)` (sets keys, org keys, entries, `prf_options`, `archive_aware`, `favorites_synced`). Call `set_master_password_reprompt(&data.entries)` before it as today.

- `fido2_unlock`: `rbw config set fido2_unlock true|false` (parse bool, error on other values), `rbw config unset fido2_unlock` → false. Wire it the way `lock_timeout` is.

- README Configuration list: one entry for `fido2_unlock`: "try a security key (passkey with encryption) before the master password for `rbw login` and `rbw unlock`; default off; see *Unlock with a security key*". The section itself comes in Task 7.

- [ ] **Step 4: Run tests and checks**

Run: `mise run lint && mise run test`
Expected: PASS, both feature sets.

- [ ] **Step 5: Commit** `feat(sync): store passkey unlock options` (`git add` the files above).

______________________________________________________________________

### Task 2: PRF unlock in the library

**Files:**

- Modify: `src/actions.rs:78-135` (`unlock` split), tests near `test_unlock_skips_bad_org_key` (`src/actions.rs:380`)
- Modify: `src/error.rs` (one new variant)

**Interfaces:**

- Consumes: `rbw::db::PrfOption` (Task 1).

- Produces:

  - `pub fn unlock_with_user_key<S: BuildHasher>(key: crate::locked::Keys, protected_private_key: &str, protected_org_keys: &HashMap<String, String, S>) -> Result<(Keys, HashMap<String, Keys>)>`: today's tail of `unlock` (decrypt private key with `key`, org keys, skip bad org keys). `unlock` calls it after deriving the user key.
  - `pub fn prf_unlock<S: BuildHasher>(prf: &crate::locked::Vec, option: &crate::db::PrfOption, protected_private_key: &str, protected_org_keys: &HashMap<String, String, S>) -> Result<(Keys, HashMap<String, Keys>)>`.
  - `Error::InvalidPrfOutput` ("security key returned an unusable PRF output").

- [ ] **Step 1: Write the failing tests** (in `src/actions.rs` tests)

Build fixtures in the test. Use the existing `src/testdata/rsa2048.pk8.b64` fixture (as `test_decrypt_asymmetric` does): its PKCS#8 bytes are what gets encrypted with `CipherString::encrypt_symmetric` (it PKCS#7-pads; `decrypt_locked_asymmetric` unpads), and its public key does the `rsa::Oaep::<sha1::Sha1>` wraps, built as `"4." + base64` the way `test_unlock_skips_bad_org_key` builds its cipherstrings. Fixture: PRF bytes `[7u8; 32]` → PRF key via the HKDF rule; random 64-byte user key; `EncryptedPrivateKey` = RSA private key encrypted with the PRF key; `EncryptedUserKey` = `"4." + base64(OAEP(user key))`; `protected_private_key` = the same RSA private key encrypted with the user key; one org key encrypted to the RSA public key.

- `prf_unlock_roundtrip`: returns keys whose `enc_key()`/`mac_key()` equal the user key halves, and one org key.

- `prf_unlock_rejects_zero_output`: `[0u8; 32]` → `Err(Error::InvalidPrfOutput)`.

- `prf_unlock_rejects_short_output`: 31 bytes → `Err(Error::InvalidPrfOutput)`.

- `prf_unlock_wrong_prf_fails`: `[8u8; 32]` → `Err(Error::InvalidMac)`, no panic.

- `prf_unlock_checks_protected_private_key`: right PRF and option, but `protected_private_key` encrypted with another 64-byte key → `Err(_)` (MAC failure).

- `test_unlock_skips_bad_org_key` still passes unchanged.

`rbw::error::Error` has no `PartialEq`: write the error assertions with `matches!(res, Err(Error::InvalidPrfOutput))` and so on.

- [ ] **Step 2: Run to verify they fail**

Run: `cargo test --lib prf_unlock`
Expected: compile error (`prf_unlock` not found).

- [ ] **Step 3: Implement** `unlock_with_user_key` and `prf_unlock` in `src/actions.rs`

`prf_unlock` checks the length and the all-zero rule, then expands HKDF into a `locked::Vec`. It decrypts `EncryptedPrivateKey` with `decrypt_locked_symmetric` into a `PrivateKey`, then `EncryptedUserKey` with `decrypt_locked_asymmetric` into `Keys::new`, then calls `unlock_with_user_key`.

- [ ] **Step 4: Run** `mise run lint && mise run test`. Expected: PASS.

- [ ] **Step 5: Commit** `feat(unlock): decrypt the user key from a passkey PRF output`.

______________________________________________________________________

### Task 3: Passkey login requests in the library

**Files:**

- Modify: `src/api.rs` (`Redacted` gains `Serialize`; `ConnectTokenAuth::Webauthn`; new response struct; two `Client` methods; `access_token_claim`)
- Modify: `src/actions.rs` (two wrappers)
- Modify: `src/error.rs` (one new variant)

**Interfaces:**

- Consumes: `rbw::db::PrfOption` (Task 1).

- Produces:

  - `Client::webauthn_assertion_options(&self) -> Result<(Redacted<serde_json::Value>, Redacted<String>)>`: `GET {identity}/accounts/webauthn/assertion-options`, no auth; response `options`/`Options`, `token`/`Token`.
  - `pub struct WebauthnLogin { pub access_token: String, pub refresh_token: String, pub protected_key: String, pub prf_option: Option<rbw::db::PrfOption> }` (custom `Debug` that hides the tokens).
  - `Client::login_webauthn(&self, device_id: &str, token: &str, device_response: &str) -> Result<WebauthnLogin>`: errors go through `classify_login_error`, like `login`.
  - `pub fn access_token_email(access_token: &str) -> Option<String>`: `access_token_user_id` and this share `fn access_token_claim(access_token, name) -> Option<String>`.
  - `rbw::actions::webauthn_assertion_options() -> Result<(Redacted<Value>, Redacted<String>)>` and `rbw::actions::login_webauthn(token: &str, device_response: &str) -> Result<WebauthnLogin>`. Both build the client with `api_client()`, and the second gets the device id with `crate::config::device_id`, the way `login` does.
  - `Error::NoMasterPassword` ("accounts without a master password are not supported").
  - `rbw::actions::prelogin(email: &str) -> Result<(KdfType, u32, Option<u32>, Option<u32>)>`: wraps `client.prelogin`, as the first lines of `rbw::actions::login` (`src/actions.rs:16`) do; `login` may call it.

- [ ] **Step 1: Write the failing tests** (in `src/api.rs` tests)

- `webauthn_token_request_form`: `serde_urlencoded::to_string` of the `ConnectTokenReq` built for the webauthn grant contains `grant_type=webauthn`, `token=tok`, `deviceResponse=` (url-encoded JSON), `scope=api+offline_access`, `client_id=cli`, `deviceIdentifier=`, `deviceName=`, `deviceType=`, and no `twoFactorToken`/`twoFactorProvider`/`username`/`password`.

- `webauthn_token_request_debug_hides_secrets`: `format!("{req:?}")` contains neither `tok` nor the device-response text.

- `assertion_options_both_casings`: `{"options":{...},"token":"t"}` and `{"Options":{...},"Token":"t"}` parse to the same values.

- `webauthn_login_response_with_prf`: `access_token`, `refresh_token`, `Key`, `UserDecryptionOptions.WebAuthnPrfOption{EncryptedPrivateKey, EncryptedUserKey, CredentialId}` parse into a `WebauthnLogin` with `prf_option: Some(..)`. The camelCase variant (`userDecryptionOptions.webAuthnPrfOption`) gives the same.

- `webauthn_login_response_without_prf`: no `UserDecryptionOptions` → `prf_option: None`.

- `webauthn_login_response_without_key`: no `Key` → `Err(Error::NoMasterPassword)`.

- `access_token_email_claim`: a token whose payload has `"email":"a@b.c"` → `Some("a@b.c")`; no `email` → `None`; `"not.a.jwt"` → `None`; `access_token_user_id` tests still pass.

- [ ] **Step 2: Run to verify they fail**: `cargo test --lib -- webauthn_ access_token_email assertion_options` → compile errors.

- [ ] **Step 3: Implement** in `src/api.rs` and `src/actions.rs`.

`ConnectTokenAuth::Webauthn(ConnectTokenWebauthn { token: Redacted<String>, #[serde(rename = "deviceResponse")] device_response: Redacted<String> })`. The webauthn response struct has `key: Option<String>` and leaves `ConnectTokenRes` alone. The assertion-options parse lives in a private `fn assertion_options_from_res(body) -> Result<(Redacted<Value>, Redacted<String>)>` and the token response in `fn webauthn_login_from_res(res: WebauthnTokenRes) -> Result<WebauthnLogin>` (maps a missing `Key` to `NoMasterPassword`); the tests call these, so no HTTP is needed. Error assertions use `matches!`.

- [ ] **Step 4: Run** `mise run lint && mise run test`. Expected: PASS.

- [ ] **Step 5: Commit** `feat(api): Bitwarden passkey login request`.

______________________________________________________________________

### Task 4: Discoverable and PRF assertions in `webauthn.rs`

**Files:**

- Modify: `src/bin/rbw-agent/webauthn.rs` (`prepare` core, new builders, `assertion_token` checks, `authenticate` generalised, `handle_status`)

**Interfaces:**

- Consumes: release A's `prepare`, `assertion_token`, `authenticate`, `handle_status`, `progress`, `KeyFailure`, `plug_in_loop`.

- Produces:

  - Unchanged for release A: `pub async fn authenticate(sock: &mut Sock, environment, ui_url: &str, challenge: serde_json::Value) -> Result<String, KeyFailure>` (same wire output, same `Some(0)` selection, no PRF).
  - `pub struct PasskeyAssertion { pub device_response: String, pub prf: Option<rbw::locked::Vec> }`.
  - `pub async fn passkey_login(sock: &mut Sock, environment, ui_url: &str, options: serde_json::Value, email: &str) -> Result<PasskeyAssertion, KeyFailure>`.
  - `pub struct PrfAssertion { pub index: Option<usize>, pub prf: rbw::locked::Vec }` (`index` into the given credential ids; `None` when the key named no credential and several were allowed: the caller tries each option, the MAC check picks the right one).
  - `pub async fn prf_assertion(sock: Option<&mut Sock>, environment, ui_url: &str, credential_ids: &[String]) -> Result<PrfAssertion, KeyFailure>`.
  - Private: `fn prepare_login(ui_url, options: Value) -> anyhow::Result<Authentication>`, `fn prepare_unlock(ui_url, credential_ids: &[String]) -> anyhow::Result<Authentication>`, `fn select_by_email(entities: &[PublicKeyCredentialUserEntity], email: &str) -> Option<usize>`, `fn prf_output(result: &mut SignResult) -> anyhow::Result<rbw::locked::Vec>`, `fn credential_index(result: &SignResult, ids: &[String]) -> anyhow::Result<Option<usize>>` (unlock matching), `fn check_login_user(result: &SignResult, email: &str) -> anyhow::Result<()>` (credential id present, non-empty `user.id`, `user.name` when present equals the email case-insensitively). The tests below call these.

- [ ] **Step 1: Write the failing tests** (in the `webauthn.rs` tests module; reuse `challenge()`/`result()` helpers)

- `prepare_login_discoverable_with_prf`: options `{"challenge":"AQID","rpId":"vault.bitwarden.com","allowCredentials":[],"userVerification":"required","timeout":60000}` with `ui_url` `https://vault.bitwarden.com`. Asserts `allow_list` is empty, `user_verification_req == Required`, `extensions.prf.eval.first == Sha256::digest(b"passwordless-login")`, `hmac_get_secret` is `None`, and the client data challenge is `AQID`.

- `prepare_login_keeps_origin_checks`: `rpId` `evil.com` → error naming both hosts; an `http://` non-localhost `ui_url` → error.

- `prepare_unlock_uses_ids_and_random_challenge`: ids `["AQID", "BAUG"]` → `allow_list` ids `[1,2,3]`, `[4,5,6]`, rpId = `ui_url` host, timeout 60 s, UV Required, PRF eval set. Two calls give different 32-byte challenges.

- `unlock_matches_credential_by_bytes`: stored ids `["AQID", "BAUG"]` (also `"AQI="` padded) and a result credential `[4,5,6]` → `index == Some(1)`. A credential not in the list → error. `credentials: None` with one stored id → `Some(0)` (release A's single-entry fallback); with two ids → `None`.

- `login_assertion_wire_format`: the login serialisation has `response.clientDataJSON` (and no `clientDataJson`) and a `userHandle` equal to the base64url user id.

- `login_assertion_requires_credential_and_user`: a result with `credentials: None` → error. A result with `user: None` or an empty `user.id` → error. An empty allow list does not reject the credential.

- `serializes_assertion_in_vaultwarden_wire_format` (release A) passes unchanged.

- `prf_output_missing_is_failure`: `extensions.prf` `None`, or `results` `None` → error.

- `login_rejects_other_account_name`: a login result whose `user.name` is present and differs from the email (case-insensitively) → error before anything is sent; `user.name: None` passes.

- `select_by_email_picks_case_insensitively`: entities named `x@y.z` and `Me@Example.com`, email `me@example.com` → `Some(1)`; no match → `None`; entity with `name: None` skipped.

- [ ] **Step 2: Run to verify they fail**: `cargo test --bin rbw-agent webauthn` → compile errors.

- [ ] **Step 3: Implement**

- Add `#[serde(default)]` to `Request.allow_credentials` (`webauthn.rs:20`); release A's `prepare` still rejects an empty list.

- Split `prepare` into a shared core: origin/rpId/AppID checks, client data, UV. `prepare` (2FA) keeps rejecting an empty allow list. `prepare_login` allows an empty one, forces UV Required and adds PRF. `prepare_unlock` builds the request itself: rpId = host, 60 000 ms, 32 bytes from `rand`, allow list from the decoded ids; an id that fails to decode is skipped with `log::warn!` (its position stays reserved so `index` still maps to the stored list), and only no usable id at all is an error.

- `assertion_token` gets a mode. In 2FA mode it keeps today's checks and `clientDataJson`. In login mode it requires `credentials` and a non-empty `user.id`, skips the membership check, and writes `clientDataJSON`.

- One private `async fn run(sock: Option<&mut Sock>, environment, authentication: &Authentication, select: Select) -> Result<SignResult, KeyFailure>` holds today's `authenticate` body. `Select` is `First` (2FA, unlock: `Some(0)`) or `Email(String)` (login: `select_by_email`). When `select_by_email` finds no match, `run` remembers it and turns the crate's resulting `CancelledByUser` into `KeyFailure::Other(anyhow!("no passkey for {email} on this key"))`. All three public functions call it.

- `handle_status` takes `Option<&mut Sock>`: progress lines only with a client. With no client, the PIN pinentry description is "Enter the PIN for your FIDO security key, then touch the key."

- Copy the PRF output into `rbw::locked::Vec`, then zeroize the crate's `Vec`.

- `passkey_login` checks the result's `user.name`, when present, against the email before serialising (no assertion for another account is ever sent).

- Nothing in the binary calls the new items until Tasks 5 and 6, and `mise run lint` (clippy `--all-targets -Dwarnings`) builds the test target too. Items only tests call (`prepare_unlock`, `prepare_login`, `prf_output`, `credential_index`, `check_login_user`): `#[cfg_attr(not(test), expect(dead_code, reason = "wired in Task 5/6"))]`. Items no test reaches (`prf_assertion`, `PrfAssertion`, `passkey_login`, `PasskeyAssertion`, `Select::Email`): plain `#[expect(dead_code, reason = "wired in Task 5/6")]`. Nothing on `select_by_email` or code a live `match` arm in `run` reaches. Tasks 5 and 6 remove the attributes for the items they wire in.

- [ ] **Step 4: Run** `mise run lint && mise run test`. Expected: PASS (without the `fido2` feature the module is compiled out as today).

- [ ] **Step 5: Commit** `feat(fido2): passkey and PRF assertions`.

______________________________________________________________________

### Task 5: Unlock with the key in the agent

**Files:**

- Modify: `src/bin/rbw-agent/actions.rs:669-704` (`unlock_state`, `unlock`), callers at `:1475` and `:1520`

**Interfaces:**

- Consumes: `webauthn::prf_assertion` (Task 4), `rbw::actions::prf_unlock` (Task 2), `Db.prf_options` (Task 1), `Config.fido2_unlock` (Task 1).

- Produces:

  - `async fn unlock_state(sock: Option<&mut Sock>, state, environment, wait: bool) -> anyhow::Result<()>`.
  - `fn key_unlock_decision(setting: bool, fido2_built: bool, options: usize) -> KeyUnlock` with `enum KeyUnlock { Skip, NotBuilt, NoOptions, Try }` (no feature gate).
  - `fn after_unlock_key_failure(kind: KeyFailureKind, client_gone: bool) -> UnlockNext` with `enum UnlockNext { Password, Stop }`: release A's feature-independent `KeyFailureKind` (`actions.rs:331`, built with its `From<&KeyFailure>`) plus `CLIENT_GONE` read after the failure, as `after_key_failure` (`actions.rs:361`) does. No feature gate, so the tests build in both feature sets.
  - Feature-off lint: these functions and enums are only called from `cfg(feature = "fido2")` code, so follow release A's pattern `#[cfg_attr(not(feature = "fido2"), allow(dead_code))]` (`actions.rs:329-378`). Without `fido2` the `Try` arms cannot happen: fold them into the `Skip` path there.
  - `fn warn_fido2_not_built()`: one `log::warn!` behind a `std::sync::Once`; Task 6 calls it on the login path too.
  - `async fn try_key_unlock(sock: Option<&mut Sock>, environment, state) -> Result<(), KeyFailure>` (`cfg(feature = "fido2")`).

- [ ] **Step 1: Write the failing tests** (agent tests module)

- `key_unlock_decision_cases`: `(false, true, 2) → Skip`; `(false, false, 2) → Skip`; `(true, false, 2) → NotBuilt`; `(true, true, 0) → NoOptions`; `(true, true, 1) → Try`.

- `unlock_falls_back_on_every_key_failure`: kinds `KeyCancelled`, `PinCancelled`, `Other` with `client_gone = false` → `Password`; `ClientGone` → `Stop`; `PinCancelled` with `client_gone = true` → `Stop` (Ctrl+C at the PIN prompt).

- [ ] **Step 2: Run to verify they fail**: `cargo test --bin rbw-agent -- key_unlock unlock_falls_back` → compile errors.

- [ ] **Step 3: Implement**

Under the `UNLOCK` guard, after the re-check:

- `Try`: run `try_key_unlock`. On `Ok(())` return. On failure, log the reason and send it as a progress line when there is a sock. Then `Password` goes on to `prompt_master_password` and `Stop` returns `rbw::error::Error::PinentryCancelled`, as release A's `KeyNext::Stop` does (`actions.rs:242-250`).
- `NoOptions`: send one progress line, "no passkey with encryption is registered for this account", then the password.
- `Skip`: today's path. `NotBuilt`: `warn_fido2_not_built()`, then today's path.

`try_key_unlock` calls `prf_assertion` with all option ids and `ui_url`. It runs `prf_unlock` with `options[index]` (or each option in turn when `index` is `None`), the db's `protected_private_key` and the org keys, then `unlock_success`. A failed decrypt is `KeyFailure::Other`.

`unlock` passes `Some(sock)`. The SSH callers pass `None`. Without the `fido2` feature `sock` is unused: `let _ = &sock;` in the non-fido2 branch (no `allow`). Remove the Task 4 `dead_code` attributes on `prf_assertion`, `PrfAssertion`, `prepare_unlock`.

- [ ] **Step 4: Run** `mise run lint && mise run test`. Expected: PASS, both feature sets.

- [ ] **Step 5: Commit** `feat(unlock): unlock with a security key`.

______________________________________________________________________

### Task 6: Passkey login in the agent

**Files:**

- Modify: `src/bin/rbw-agent/actions.rs:80-330` (`login`), `:486-540` (`login_success` split)

**Interfaces:**

- Consumes: `rbw::actions::{webauthn_assertion_options, login_webauthn}`, `rbw::api::access_token_email`, `WebauthnLogin`, `Error::NoMasterPassword` (Task 3). Also `webauthn::passkey_login` (Task 4), `rbw::actions::prf_unlock` (Task 2), `KeyFailureKind`/`warn_fido2_not_built` (Task 5), and `rbw::actions::prelogin` (Task 3).

- Produces:

  - `fn email_matches(configured: &str, access_token: &str) -> bool`.
  - `fn after_login_key_failure(kind: KeyFailureKind, client_gone: bool) -> LoginNext` with `enum LoginNext { Password, Stop }` (same shape as Task 5's, no feature gate).
  - `fn login_key_decision(setting: bool, fido2_built: bool) -> KeyLogin` with `enum KeyLogin { Skip, NotBuilt, Try }`.
  - `async fn store_login(state, access_token, refresh_token, kdf, iterations, memory, parallelism, protected_key, db) -> anyhow::Result<rbw::db::Db>`: the first half of `login_success` (store, save, sync, reload). `login_success` calls it, then unlocks with the password as today.
  - `async fn try_passkey_login(sock, state, environment, email, db) -> Result<(), KeyFailure>` (`cfg(feature = "fido2")`; server and email-check errors become `KeyFailure::Other`).

- [ ] **Step 1: Write the failing tests**

- `email_matches_cases`: a token with `"email":"Me@Example.com"` and configured `me@example.com` → true. Another email → false. No `email` claim → false. `"garbage"` → false.

- `login_falls_back_on_every_key_failure`: same cases as Task 5's unlock test, including `(PinCancelled, gone) → Stop`.

- `login_key_decision_cases`: `(false, _) → Skip`; `(true, false) → NotBuilt`; `(true, true) → Try`.

- [ ] **Step 2: Run to verify they fail**: `cargo test --bin rbw-agent -- email_matches login_falls_back login_key_decision` → compile errors.

- [ ] **Step 3: Implement**

At the top of the login branch (`db.needs_login() || (explicit && db.refresh_token_rejected)`), when `fido2_unlock` is on and `fido2` is built:

1. Get the options and token.
1. `passkey_login(sock, …, email)`.
1. `login_webauthn`.
1. `email_matches`, or drop the tokens and fall back with "the passkey belongs to a different account".
1. `prelogin(email)` for the KDF.
1. `store_login`, then set `db.prf_options` to the login response's option if the sync left it empty, and `save_db`.
1. With a PRF output: use the login response's `WebAuthnPrfOption` (it belongs to the credential just used), then `prf_unlock` and `unlock_success`. If that fails, or there is a PRF output but no `WebAuthnPrfOption`, or no PRF output, send a progress line and run `prompt_master_password`; the login stands.

Any failure before `store_login` (server errors, `NoMasterPassword`, key failures mapped to `Password`) sends a progress line with the reason, then runs today's password loop unchanged. `Stop` returns the error. No email is sent and no 2FA prompt appears after a client hangup. `NotBuilt` calls `warn_fido2_not_built()` and runs the password loop. Remove the Task 4 `dead_code` attributes on the login items.

- [ ] **Step 4: Run** `mise run lint && mise run test`. Expected: PASS, both feature sets.

- [ ] **Step 5: Commit** `feat(login): log in with a Bitwarden passkey`.

______________________________________________________________________

### Task 7: Docs and records

**Files:**

- Modify: `README.md` (new "Unlock with a security key" section after "2FA support"; a line in "This fork")

- Create: `docs/adr/0009-passkey-login-prf-unlock.md` (follow `docs/adr/0008-fido2-2fa.md`'s layout)

- Modify: `docs/backports.md:79` (the `doy#324 | doy PR #395` row)

- [ ] **Step 1: README section.** Cover:

  - The `fido2_unlock` setting.
  - The passkey needs "use for encryption" in the web vault, and only USB/NFC keys work.
  - The fallbacks: no key or Cancel goes to the master password; several passkeys on one key may return no secret, which also falls back.
  - Re-prompt entries still ask for the master password.
  - SSH-agent unlocks use pinentry: enter the PIN, then touch the key.
  - Accounts without a master password are not supported.

  Add a "This fork" line.

- [ ] **Step 2: ADR 0009.** Cover:

  - The facts with their sources: server `e996b53`, clients `51b9d34`, sdk-internal `f946b43`, PR #395 `e6ed35b`.
  - The three approaches and why the first was picked.
  - The email check.
  - The `clientDataJSON` casing.
  - PRF options from sync.
  - The multi-credential ruling.
  - What was not taken from #395: `ctap-hid-fido2`, the `needs_login` relaxation, Touch ID, multi-account.

- [ ] **Step 3: Backports row.** Status `reference`. Note says the flow shape was used for release B (ADR 0009), and the crate, `needs_login` relaxation, Touch ID and multi-account were not taken.

- [ ] **Step 4: Run** `mise run lint && mise run doc`. Expected: PASS.

- [ ] **Step 5: Commit** `docs: passkey login and key unlock`.

CHANGELOG is written after the final review (feature-shipping's changelog stage), joining release A's Unreleased entry.

- [ ] **After the final review:** add the release B entry to `CHANGELOG.md` Unreleased with `devkit:changelog-generator` (joins release A's 1.20.0 entry) and commit.
