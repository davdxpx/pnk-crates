# pnk-keys

Key and trust management for `.pnk` build kits. Creates passphrase-encrypted Ed25519 keys and maintains the
root-signed public documents that `pnk-format` verifies (`pnk-delegations/1`, `pnk-revocations/1`,
`pnk-cert/1`). Every signed document is parsed back with the `pnk-format` verifiers before it is written.

## Trust folder

```
trust/
  .gitignore                   # ignores private/ and *.tmp
  README.md
  public/root_keys.toml        # root public keys ([root_keys] table, key id = base64 pubkey); bundled by the app
  public/delegations.toml      # pnk-delegations/1, signed by a root key
  public/revocations.toml      # pnk-revocations/1, signed by a root key
  public/issued.toml           # unsigned log of every key, delegation, cert and revocation
  private/*.key                # pnk-key/1 encrypted secret keys; never committed
```

## Commands

```
pnk-keys init <trust-dir>
pnk-keys root new <trust-dir> [--name peanuts-root]
pnk-keys key new <trust-dir> --name NAME
pnk-keys delegate <trust-dir> --root NAME --key NAME_OR_PUBKEY --role ROLE [--title TID ... | --all-titles] [--days N | --until YYYY-MM-DD] [--note TEXT]
pnk-keys cert <trust-dir> --root NAME --key NAME_OR_PUBKEY --role ROLE [--title TID ...] [--days N] --out kit.cert
pnk-keys revoke <trust-dir> --root NAME --key-id ID [--reason TEXT]
pnk-keys list <trust-dir>
pnk-keys verify <trust-dir>
pnk-keys sign <trust-dir> --key NAME FILE
pnk-keys export <trust-dir> --out DIR
pnk-keys rotate-passphrase <trust-dir> --name NAME
```

Roles: `official_catalog`, `trusted_ci`, `maintainer`. Delegations and certs start today (UTC) and default to
365 days. `revoke` dates the entry today and removes the key's delegation; root keys are not revoked but
dropped from `root_keys.toml` in a new app build. `verify` exits non-zero on any problem (bad signature,
expired or revoked-but-delegated entry, unreadable key file) and warns about delegations expiring within
30 days. `export` runs `verify` first.

Re-delegating a key prints the role, scope and expiry changes before the passphrase prompt. A delegation
limited to some titles is only widened to all titles with `--all-titles`; without `--title` it is refused.

## Rollback protection

`delegations.toml` and `revocations.toml` carry `serial = N` (absent in older documents, read as 0).
`pnk-keys` raises each document's serial by one on every write. Readers store the highest serial they
accepted per document and check new downloads with `pnk_format::check_serial_not_rolled_back`, so an older
validly signed document (for example one from before a revocation) cannot be replayed.

Known limit: the writer trusts the serial in the trust folder. Restoring an older `public/` (or deleting a
document) restarts from that serial, and readers that already stored a higher one will reject the new
documents. Keep the trust folder under version control and never roll `public/` back.

## Key file `pnk-key/1`

UTF-8 LF TOML with `name`, `kind` (`root` or `signing`), `key_id`, `pubkey` (base64), `created`, Argon2id
parameters (`kdf_m_kib`, `kdf_t`, `kdf_p`; default 256 MiB, 3 passes, 1 lane), a 16-byte `salt`, a 24-byte
`nonce`, and the XChaCha20-Poly1305 `ciphertext` of the 32-byte Ed25519 seed. Format, kind, key id and public
key are authenticated as associated data. Passphrases need at least 12 characters and are read without echo.
On Windows the files inherit the folder ACL; keep the trust folder on an offline or encrypted drive.

For automated tests only, `PNK_KEYS_PASSPHRASE_FILE` (and `PNK_KEYS_NEW_PASSPHRASE_FILE` for
`rotate-passphrase`) may point at a file whose first line is the passphrase.

## Root key

`scripts/create-master-key.ps1` (Windows) or `scripts/create-master-key.sh` creates the root key once and
packs it into an AES-256 7-Zip archive with encrypted file names. 7-Zip is required; there is no weaker
fallback.

## App side

`pnk-format` verifies each document; mapping delegations into a `TrustPolicy` is the app's choice. The tests
map `official_catalog` and `trusted_ci` to `official_keys` and `maintainer` to `trusted_creator_keys`.
`TrustPolicy` has no per-key title scope, so `scope_title_ids` in `delegations.toml` must be enforced by the
app; inline `kit.cert` scopes are enforced by `verify_kit_signature_with_cert`.
