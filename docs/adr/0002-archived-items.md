# 0002. Archived items

Date: 2026-12-04. Status: accepted.

## Context

Bitwarden's Archive feature marks a cipher with a per-user `archivedDate`.
Every official client hides archived items from the vault list, search and
autofill, and the desktop SSH agent skips them
(`!c.isDeleted && !c.isArchived`). The server sends archived items to every
client, so rbw showed them as normal entries and its SSH agent offered and
signed with archived keys (doy#399). Archiving a key in Bitwarden should
work as a kill switch.

## Decision

**Approach:** store the archive date on each entry and filter where entries
are read. Rejected: dropping archived items at sync like trashed ones (rules
out `--archived`), and filtering only in the agent (the CLI reads the
database itself).

- **Data:** sync reads `archivedDate` into `Entry::archived_date`. An item
  that is both trashed and archived stays dropped. A sync with this support
  sets `Db::archive_aware`; a database written by an older version loads
  with it unset.
- **SSH agent:** serves keys only from `Db::ssh_key_entries`, which skips
  archived entries and returns nothing until the database is archive-aware.
  When it refuses, the agent logs why and what to run (`rbw sync`, or
  `rbw login` if the refresh token was rejected).
- **Guarantee:** an archived key is not listed or used for signing **after
  the agent's next successful sync**. Between syncs (hourly by default; never
  with `sync_interval = 0`; never after the refresh token is rejected) the
  agent works from what it last knew, so keys keep working offline. No
  maximum cache age.
- **No in-memory copy.** Master-password reprompt keeps its set in agent
  memory, but both SSH functions already read the database on every request,
  so a second copy of the archive flag would add a second source of truth
  for nothing.
- **Threat model:** a process running as the same user that edits the
  database file to clear an archive date is out of scope. Such a process can
  already use the agent socket to sign with any active key.
- **CLI:** `list`, `search`, `get`, and the other commands that resolve an
  entry by name or URL hide archived items. `--archived` on `list`, `search`
  and `get` shows only archived items, like `bw list items --archived`. An
  exact UUID finds an item whether it is archived or not.
- **Edit:** `rbw edit` sends the server's own cipher JSON back
  ([ADR 0003](0003-raw-cipher-edit.md)), so `archivedDate` and `favorite`
  survive; the server would clear both if a PUT left them out.
  `prepare_cipher_update` is tested for this.
- **Upgrade:** this change bumps the version to 1.15.1, so the next `rbw`
  command replaces an already-running older agent, which would otherwise
  keep writing databases without archive data. `ssh` never runs the CLI, so
  the changelog also says to run `rbw stop-agent` after upgrading.

## Consequences

- After an upgrade, SSH keys are unavailable until the first successful sync.
  Offline, or with a rejected refresh token, that means until `rbw sync` or
  `rbw login` succeeds.
- No `rbw archive` / `rbw unarchive` commands yet.
- 1.15.1 would collide with an upstream 1.15.1, if doy ever releases one.
