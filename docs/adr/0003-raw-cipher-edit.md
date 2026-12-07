# 0003. Edit through the server's raw cipher JSON

Date: 2026-12-04 (backported 2026-11). Status: accepted.

## Context

Upstream `rbw edit` rebuilt the whole cipher from rbw's own model and sent
it back. Every field rbw doesn't model (and Bitwarden keeps adding them) was
dropped on save, and items with a per-item key could not be edited
(doy#364).

## Decision

Port neumannt 99dc658 as our 6604982: `edit` fetches `GET /ciphers/{id}`,
changes only the password, notes, password history and `passwordRevisionDate`
in that JSON, sets `lastKnownRevisionDate` so the server rejects a stale overwrite, removes
`attachments` (the update API takes a different shape), and PUTs the result
back. Values are encrypted with the item key when the item has one.

Port changes: removed neumannt's `decrypt_many`/`DecryptMany`, used
`humantime` instead of `jiff`, and the `uuid` crate instead of neumannt's
own UUID code.

## Consequences

- Fields rbw doesn't know survive an edit, including `archivedDate` and
  `favorite`; the Bitwarden server clears both when a PUT omits them.
  [ADR 0002](0002-archived-items.md) relies on this and tests it.
- Edit costs one extra request.
- `rbw tui` edits through the same path (F2, [ADR 0007](0007-tui-port.md)).
- Tested against Vaultwarden 1.37.4; needs a manual check against
  bitwarden.com.
