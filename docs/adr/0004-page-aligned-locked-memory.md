# 0004. Page-aligned locked memory

Date: 2026-12-04 (backported 2026-11). Status: accepted.

## Context

`locked::Vec` holds decrypted secrets in memory locked against swapping.
Upstream locked a fixed-size `arrayvec` buffer through the `region` crate,
which could lock only part of a page and panicked on secrets larger than the
buffer (doy#185, long notes or SSH keys).

## Decision

Port neumannt f05863b and 1725906, plus the `region` part of fdd0d8e, as our
5118b08: allocate whole pages for each locked buffer, lock and unlock them
directly, and drop the `arrayvec` and `region` dependencies.

## Consequences

- No size limit on secrets; locking covers the whole allocation.
- Two fewer dependencies.
- pschmitt 5900e994 reports an unlock-after-free panic on musl in its own
  `locked.rs`; whether it applies to this code is a pending ledger row.
