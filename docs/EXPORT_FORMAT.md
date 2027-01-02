# Arg export format, version 1

Arg exports the user's own vaults as one UTF-8 JSON file (spec 05 section 3.17). It uses the layout of Bitwarden's unencrypted JSON export, which Bitwarden and many other password managers import; Arg has not tested each of them. Arg's own details sit in `arg` objects, which other importers ignore and Arg's importer reads, so a file exported from Arg imports back into Arg without loss.

**The file is not encrypted.** Anyone who can read it can read every password in it. Keep it only as long as you need it, then delete it.

## Top level

```json
{
  "encrypted": false,
  "arg": { "format": "arg-export", "version": 1, "exported_at": 1797465600000 },
  "folders": [ { "id": "tag-1", "name": "work" } ],
  "items": [ ... ]
}
```

| Key | Meaning |
|---|---|
| `encrypted` | Always `false` |
| `arg.format`, `arg.version` | `"arg-export"` and `1` |
| `arg.exported_at` | Export time, milliseconds since the Unix epoch |
| `folders` | One folder per tag used in the file, with ids `tag-1`, `tag-2`, and so on |
| `items` | The live items, in title order. Items in the trash and older versions are not exported. |

## Items

| Key | Meaning |
|---|---|
| `id` | Arg's item id, 32 hex digits |
| `type` | `1` for a login or a TOTP item, `2` for a note |
| `name` | Title |
| `notes` | Notes, or `null` |
| `folderId` | The folder of the item's first tag, or `null` |
| `favorite`, `reprompt` | Always `false` and `0` (Bitwarden fields that Arg does not use) |
| `fields` | Custom fields: `name`, `value`, `type` (`1` hidden, `0` otherwise), `linkedId` (`null`) |
| `login` | Type 1 only: `username`, `password` (or `null`), `totp`, `uris` |
| `login.totp` | An `otpauth://totp/` URI with every parameter written out (`secret`, `issuer`, `algorithm`, `digits`, `period`), or `null` |
| `login.uris` | `uri` and `match`: `1` exact origin (Bitwarden's "host"), `0` registrable domain ("base domain"), `5` never fill |
| `secureNote` | Type 2 only: `{"type": 0}` |
| `arg` | Arg's details, below |

### `arg` in an item

| Key | Meaning |
|---|---|
| `kind` | `"login"`, `"totp"` or `"note"` |
| `tags` | Every tag, in order. A folder holds only the first. |
| `url_match` | Each URI's match rule, in order: `"origin"`, `"domain"` or `"never"` |
| `field_kinds` | Each custom field's kind, in order: `"text"`, `"hidden"` or `"url"` |

When Arg imports a file (Bitwarden JSON), it uses `arg` wherever it is present. A field hidden in `fields` stays hidden whatever `field_kinds` says. Without `arg`, every URI matches by exact origin and only the folder becomes a tag.

## Not exported

- Items in the trash, and older versions of items.
- Which vault an item is in, and where it came from when it was moved between vaults.
- The items of a vault that is closed or unconfirmed (spec 05 section 3.16). Arg says how many vaults are missing.
- From M4, the secret fields of items shared with you as fill-only (spec 04, FO-1 and FO-4).
