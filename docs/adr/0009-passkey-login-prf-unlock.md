# 0009. Passkey login and PRF unlock

Date: 2026-12-06. Status: accepted.

## Context

Release A ([ADR 0008](0008-fido2-2fa.md)) added the security key as a 2FA
step. Release B lets the key replace the master password: `rbw login` with a
Bitwarden passkey, and `rbw unlock` with the WebAuthn PRF extension (CTAP2
hmac-secret), as the Bitwarden web vault does. The design is in
[the spec](../superpowers/specs/2026-12-06-fido2-passkey-design.md).

## Facts and sources

- Server `e996b53`: `GET /accounts/webauthn/assertion-options` gives
  `{options, token}`; `POST /connect/token` with `grant_type=webauthn` takes
  `token` and `deviceResponse` and skips 2FA. Both JSON casings occur.
- Clients `51b9d34` and sdk-internal `f946b43`: the PRF input is
  `SHA-256("passwordless-login")`; the 32-byte output is expanded with HKDF
  into a 64-byte key that decrypts `EncryptedPrivateKey` (type 2, PKCS#8
  RSA); that key decrypts `EncryptedUserKey` (type 4, RSA-OAEP-SHA1) to the
  user key. An all-zero output is rejected.
- doy PR #395 `e6ed35b`: reference for the flow shape only.

## Approaches

1. **Bitwarden-native passkey login and PRF unlock on release A's
   `webauthn.rs`.** Picked: it is how Bitwarden's own clients work, it works
   for sessions logged in by password, and it stores only server-encrypted
   blobs.
1. **Port #395's flow.** Rejected: second FIDO stack, PRF options only from the
   login response, relaxed `needs_login()`, bundled Touch ID and
   multi-account.
1. **Local hmac-secret wrap of the user key.** Rejected in the design interview: the wrapping secret would
   be derived from the vault on disk.

## Decisions

- **Email check.** The server may log a passkey into any account it knows.
  After `login_webauthn`, the access token's `email` claim must equal the
  configured email (case-insensitive). A missing claim or an undecodable
  token is a mismatch. Then the tokens are dropped and login falls back to
  the password.
- **`clientDataJSON` casing.** The `webauthn` grant's deserializer is
  case-sensitive and wants `clientDataJSON`; release A's 2FA path sends
  `clientDataJson`. `userHandle` is required. The PRF output is never sent.
- **PRF options from sync.** `UserDecryption.WebAuthnPrfOptions` in the sync
  response is stored in the db (`prf_options`, absent when empty, so old dbs
  load). Sync replaces the list, so removed credentials go away and
  password-logged-in sessions get key unlock too. The login response seeds
  the first one.
- **Multi-credential pick.** `authenticator` 0.5 tells us only the user
  entities of the matches, not their count, so "answer none when counts
  differ" is not checkable. Login picks the entity whose name equals the
  email (case-insensitive), none if nothing matches; a wrong pick can only log
  into another account, which the email check rejects. Unlock answers the
  first: every allowed credential belongs to this account, and the result is
  matched back to its option by credential id (decoded bytes, since the id
  may be padded or not).
- **Fallbacks.** Login falls back to password plus 2FA on any key failure
  except a client hangup. After a passkey login, an unlock failure goes to
  the master password prompt and the login stands. Unlock falls back on every
  failure except a client hangup. A vault with no PRF options gets a hint,
  then the password.
- **Re-prompt and SSH agent.** Re-prompt entries still need the master
  password. SSH-agent unlocks use pinentry for the PIN, then touch.
- **Keys.** The passkey must be registered with "use for encryption". Only
  USB/NFC keys work. Accounts without a master password are out of scope.

## Not taken from #395

- `ctap-hid-fido2`: release A's `authenticator` crate does the job.
- The `needs_login()` relaxation: a passkey login stores `Key` and the KDF
  settings, so the password fallback and re-prompt keep working.
- Touch ID and local YubiKey hmac-secret enrolment: own wraps of the vault
  key, outside Bitwarden's model.
- Multi-account.

## Consequences

- Not tested in CI: it needs a key. The owner checks by hand on Bitwarden
  cloud US with a YubiKey.
- Several passkeys on one key may return no PRF secret; unlock then falls
  back to the password.
- A sync stores the KDF settings together with the key (since 1.26.11); a
  server that doesn't send them, such as an older Vaultwarden, still needs
  `rbw purge` and a new login after they change.
