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
`attachments` (the update API takes a different shape) and `data` (see
Consequences), and PUTs the result
back. Values are encrypted with the item key when the item has one.

Port changes: removed neumannt's `decrypt_many`/`DecryptMany`, used
`humantime` instead of `jiff`, and the `uuid` crate instead of neumannt's
own UUID code.

## Consequences

- Fields rbw doesn't know survive an edit, including `archivedDate` and
  `favorite`; the Bitwarden server clears both when a PUT omits them.
  [ADR 0002](0002-archived-items.md) relies on this and tests it.
- Edit costs one extra request.
- `rbw edit` runs the same open checks as the TUI's F2.
- `rbw edit` matches names exactly, like `rbw remove`, so a substring match
  never picks the item to edit.
- Closing the editor without changes sends nothing.
- `rbw tui` edits through the same path (F2, [ADR 0007](0007-tui-port.md)).
- Tested against Vaultwarden 1.37.4.
- bitwarden.com (as of server PR #8252, Aug 2026) builds the updated item from the
  request's `data` (the stored JSON copy of name, notes, login and fields)
  whenever it is sent, ignoring the structured fields. Echoing the GET
  response back silently dropped every edit, so `data` is removed before the
  PUT too. Items in the newer blob format (`data` JSON with a top-level
  `format_version`) keep all content in `data`; rbw cannot read them, and
  both `rbw edit` and F2 refuse them ("this item uses a newer format: edit it
  in the web vault").
