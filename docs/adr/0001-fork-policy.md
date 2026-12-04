# 0001. Fork policy: sources, trust model, sequencing

Date: 2026-12-04. Status: accepted.

## Context

Upstream doy/rbw has had no commits or releases since 1.15.0 (2025-12-31),
and the maintainer has not answered the maintainership issue (doy#338).
Several community forks carry fixes, many of them written with AI help and
of uneven quality. The fork's owner uses the official Bitwarden cloud on
macOS. Vaultwarden fixes are welcome but are not a priority.

## Decision

- **Base:** upstream `77464d4` (1.15.0). Fixes from other forks are taken
  one commit at a time, never by tracking another fork's HEAD.
- **Trust model:** pin a commit, read its whole diff, then take it.
  Cherry-pick when it applies cleanly; otherwise port it by hand. Each commit
  names its source in a `(cherry picked from commit …)` trailer or in its
  message.
- **Sources, by tier** (from `AGENTS.local.md`): official Bitwarden clients
  (behaviour reference); top tier torreirow, deade1e, neumannt, rylos; low
  priority pschmitt (reference only), natsukagami, NanShanFish, nadzyah,
  lvadla.
- **Priorities:** security first, then dependency updates, then correctness
  against the Bitwarden cloud, then features.
- **Record:** every evaluated item gets a row in
  [docs/backports.md](../backports.md), including the never-port list. Big
  backports and big decisions get an ADR here. `CHANGELOG.md` credits the
  source inline, e.g. `(neumannt@5d70db9, doy#393)`.
- **Sequencing:** round 1 restores the reviewed fixes, adds the ledger,
  hides archived items, and pins the toolchain. Next: the agent
  field-decryption oracle (deade1e). Later releases: rylos's folders, trash
  and attachments; deade1e's per-use SSH confirmation.
- **Releases:** superseded by [ADR 0005](0005-source-only-distribution.md):
  tag plus notes, built from source.

### Why the field-decryption oracle waits

Any process that can reach the agent socket can ask it to decrypt any field,
which gets around master-password reprompt (doy#391). It is P0, but deade1e's
fix is a large refactor whose diff has not been read yet, and the trust model
forbids taking it unread. It is the next project, not a lower priority.
Archived-item handling went first because it is small and fully understood.

## Consequences

- Porting is slower than merging a fork wholesale, and every backport leaves
  a ledger row to maintain.
- Fixes that only exist inside large rewrites (deade1e's refactor, neumannt's
  dependency removals) need porting effort or wait.
