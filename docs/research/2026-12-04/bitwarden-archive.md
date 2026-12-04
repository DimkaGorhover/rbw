# Bitwarden "archived" items: research for rbw

Sources: bitwarden/server and bitwarden/clients `main` (fetched 2026-12-04 via `gh api`), plus
dani-garcia/vaultwarden and bitwarden.com docs/blog.

## 1. Sync API field

- Field: **`archivedDate`** on `CipherResponseModel` (also on `CipherDetailsResponseModel`, which `/sync` uses).
  Type `DateTime?`, so a nullable ISO-8601 string. Server JSON is camelCase; the C# property is `ArchivedDate`.
  - server `src/Api/Vault/Models/Response/CipherResponseModel.cs:298` `ArchivedDate = cipher.ArchivedDate;`, `:314` `public DateTime? ArchivedDate { get; set; }`
  - It sits on `CipherResponseModel`, not on `CipherMiniResponseModel`. Mini responses (org/admin console) do not carry it. `DeletedDate` and `Reprompt` are on Mini (`:41-42`).
  - clients `libs/common/src/vault/models/response/cipher.response.ts`: `this.archivedDate = this.getResponseProperty("ArchivedDate");` (case-insensitive lookup)
- **Per user.** Archive state is stored in the `Cipher.Archives` JSON column, keyed by user id, the same way as `Favorites` and `Folders`. The sync projection computes it for each user:
  - server `src/Sql/dbo/Vault/Functions/CipherDetails.sql`:
    `ELSE TRY_CONVERT(DATETIME2(7), JSON_VALUE(C.[Archives], CONCAT('$."', @UserId, '"'))) END [ArchivedDate]`
  - `src/Sql/dbo/Vault/Stored Procedures/Cipher/Cipher_Archive.sql` writes `JSON_MODIFY(COALESCE([Archives], N'{}'), CONCAT('$."', @UserId, '"'), @UtcNow)`.
  - Archiving a shared org item hides it only for the user who archived it. The docs say the same: "Like favorites, one user's choice to archive an item will not archive that item for any other users".
- **No feature flag, client-version check or header is needed.** `SyncController.FilterCiphersUnsupportedByClient`
  (server `src/Api/Vault/Controllers/SyncController.cs:191-221`) drops items only by type (SSHKey for clients older than `2024.12.0`; BankAccount, DriversLicense and Passport for clients older than `2026.2.0` or with flag `PM32009_NewItemTypes` off) and drops PAM-gated ciphers. Archive is never checked. **Archived items are sent to every client, old clients included.** An old client simply shows them as normal items.
- Endpoints: `PUT /ciphers/{id}/archive`, `PUT /ciphers/archive` (body `{ids:[...]}`, at most 500 on cloud), and the matching `/unarchive` endpoints (`CiphersController.cs:1153-1194`). The archive command checks no premium (`src/Core/Vault/Commands/ArchiveCiphersCommand.cs`).
- Vaultwarden also supports it: it emits `json_object["archivedDate"]` (`src/db/models/cipher.rs`), stored per user in an `archives` table (migration `2026-03-09-005927_add_archives`).

### Write-path gotcha for rbw (important)

`PUT /ciphers/{id}` **clears the archive when the request body has no `archivedDate`**:

- `src/Api/Vault/Models/Request/CipherRequestModel.cs:195` `existingCipher.ArchivedDate = ArchivedDate;` and `:257` `UpdateUserSpecificJsonField(existingCipher.Archives, userIdKey, ArchivedDate)`
- `CipherDetails_Update.sql:55-63`: `ELSE JSON_MODIFY([Archives], @UserIdPath, NULL)`, so a null value removes the user's archive entry.
  `Favorite` works the same way. If rbw `edit` (src/api.rs:1320, PUT at :1454) does not echo back `archivedDate` (and `favorite`), editing an archived item silently unarchives it and unfavorites it. rbw must store `archived_date` and send it back on edit.

## 2. Official client behavior

`CipherView.isArchived` is `archivedDate != null` (clients `libs/common/src/vault/models/view/cipher.view.ts:185`).

- **Web vault / desktop list** (`libs/vault/src/models/filter-function.ts`): archived items are hidden from every view except the "archive" filter and the "trash" filter:
  `if (filter.type !== "archive" && filter.type !== "trash" && CipherViewLikeUtils.isArchived(cipher)) return false;`
  Deleted items are hidden unless the filter is "trash". Archived items also show in the archive filter (the filter function itself does not exclude deleted items there; `archivedCiphers$` does, see below).
- **Archive view** (`libs/common/src/vault/services/default-cipher-archive.service.ts` `archivedCiphers$`): `isArchived(cipher) && !isDeleted(cipher)`.
- **Autofill and URL matching** (`libs/common/src/vault/services/cipher.service.ts` `filterCiphersForUrl` ~l.576-590): excludes restricted, deleted and archived items. `getAllDecryptedCiphersOfType` (~l.615) has the same `!isDeleted && !isArchived` check.
- **Browser popup list** (`apps/browser/src/vault/popup/services/vault-popup-items.service.ts:171`): `.filter((c) => !isDeleted(c) && !isArchived(c))`. Archived items are listed under Settings → Vault options → Archive.
- **Search**: archived items are excluded (docs: "excluded from search results and autofill suggestions, but included in exports"; still counted in vault health reports).
- **CLI** (`apps/cli/src/commands/list.command.ts`):
  - `bw list items --archived` (option at `apps/cli/src/vault.program.ts:176`). The docs wrongly say `bw list --archive`.
  - Filter: `options.trash === c.isDeleted && options.archived === c.isArchived` (`matchesStateOptions`, ~l.329). Plain `bw list items` therefore hides archived items, and `--trash` shows only deleted items that are not archived.
  - `options.archived = userCanArchive && options.archived;`. Without premium, `--archived` is ignored, so archived items are not listable from the CLI.
  - `bw list items --url` uses `getAllDecryptedForUrl`, which excludes archived items.
  - New commands: `bw archive item <id>`, and `bw restore item <id>`, which unarchives an item, or takes it out of the trash first if it is both archived and deleted (`apps/cli/src/commands/restore.command.ts:43-49`).
  - `bw edit` sets `cipherView.archivedDate = null` in one path (`apps/cli/src/commands/edit.command.ts`). It looks like edit unarchives in some cases; this was not investigated further.
- **Desktop**: the same filter function as web; a bulk action bar since 2026.8.0 (docs).

## 3. Desktop SSH agent

clients `apps/desktop/src/autofill/services/ssh-agent.service.ts` (SSH Agent v2; v1 was removed in #22762, 2026-09-10). It takes keys from `cipherService.cipherViews$(account.id)` and filters them in `toAgentKeys`:

```ts
private toAgentKeys(ciphers: CipherView[]) {
  return ciphers
    .filter((c) => c.type === CipherType.SshKey && !c.isDeleted && !c.isArchived)
    .map((c) => ({ name: c.name, privateKey: c.sshKey.privateKey, cipherId: c.id }));
}
```

So **both archived and trashed ciphers are excluded** from the agent. In that file I found no `reprompt` check on SSH keys; sign requests are gated by the separate "prompt" approval setting.

## 4. Archive and trash together; premium

- **Both can be true at once.** Server `Cipher_SoftDelete.sql` sets only `DeletedDate` and leaves `Archives` alone. In the client, the spec "clears archivedDate when soft deleting" (`libs/common/src/vault/services/cipher.service.spec.ts:1060`) actually asserts that `archivedDate` is **kept** (`expect(result[cipherId].archivedDate).toEqual("2024-01-01...")`). Restoring from trash returns the item to the archive: the browser shows the toast `archivedItemRestored` (`trash-list-items-container.component.ts:128`), and the CLI restore restores from trash first.
  - For rbw: an item with `deletedDate` set is in the trash, whatever its `archivedDate`. Check `deletedDate` first.
- **Premium:** archiving is gated **on the client only**. `userCanArchive$` = `hasPremiumFromAnySource$` (`default-cipher-archive.service.ts`), which covers personal premium or a paid organization. The server archive command does no premium check. When premium lapses, items stay archived (`showSubscriptionEndedMessaging$`; docs: "users will not lose access to archived items"). The cipher form clears `archivedDate` on save if the user can no longer archive (`libs/vault/src/cipher-form/components/cipher-form.component.ts`: `if (!userCanArchive && this.updatedCipherView.archivedDate) this.updatedCipherView.archivedDate = null;`), so editing unarchives the item.
- GA: release 2026.2.1 (bitwarden.com release notes and blog).

## 5. Other cipher-level visibility rules a third-party client should respect

| Field / mechanism | Where | Official behavior |
| -- | -- | -- |
| `deletedDate` | CipherMini | In the trash: hidden everywhere except the trash view; excluded from autofill and the SSH agent. |
| `archivedDate` | CipherResponse (per user) | Hidden from list, search, autofill and the SSH agent; shown in the archive view; included in export. |
| `reprompt` (0 None, 1 Password) | CipherMini | Asks for the master password again before showing or copying secrets or autofilling. rbw already parses it (`src/api.rs:429`, `master_password_reprompt`). |
| `edit`, `viewPassword`, `permissions` {delete, restore} | CipherResponse | `viewPassword=false` means the password is hidden in the UI. |
| Policy `RestrictedItemTypes` | sync `policies` | Hides whole item types (e.g. Card) unless an org allows them (`libs/common/src/vault/services/restricted-item-types.service.ts`; CLI `apps/cli/src/vault/services/cli-restricted-item-types.service.ts` filters `bw list`). Org-owned items are visible if their org allows the type. |
| PAM partial ciphers (credential leasing) | server-side | Sent as a reduced "partial" shape only to Web and Browser clients ≥ `2026.11.1`. For other device types (rbw sends `Device-Type: 8`, `src/api.rs:817`) gated ciphers are **left out of `/sync` entirely** (`src/Core/Vault/Authorization/PartialCipherSupport.cs`), so rbw needs no handling. |
| Type gating by `Bitwarden-Client-Version` | `SyncController.cs:196-209` | SSHKey needs version ≥ 2024.12.0; BankAccount, DriversLicense and Passport need ≥ 2026.2.0 and the flag. rbw must send a high enough version to receive SSH keys (it already sends the header, `src/api.rs:850`). |
| Disabled orgs | server sync `withOrganizations: hasEnabledOrgs`; browser `hasAccessibleOrganization` | Ciphers of disabled orgs are hidden. |

## Suggested rbw design (minimal)

1. In `SyncResCipher` add `#[serde(rename = "ArchivedDate", alias = "archivedDate")] archived_date: Option<String>` (serde default is None, so older servers keep working).
1. Store it on `db::Entry` (for example `archived: bool`, or the date string). Do not drop the entry in `to_entry`: the official CLI can still list and restore archived items, and edit has to echo the value back.
1. Exclude archived entries from `list`, `search`, the default `get` fuzzy match and the SSH agent key set, matching the desktop `!isDeleted && !isArchived`. Optionally add `rbw list --archived`.
1. On `edit` (PUT /ciphers/{id}), send `archivedDate` (and `favorite`) back unchanged, or the server unarchives the item.
