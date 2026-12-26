# `keys`

Key store inventory: list, import, export, migrate, and sealed dual-credential
`KeyBundle` backup/restore.

## Synopsis

```text
dwg-dnssec-signer keys <COMMAND>
```

See the [key store guide](../../guides/key-store.md) for backends (`files` vs
`database`), KEK files, TPM-sealed KEKs, and Mode A1/B1 transport.

{{#include ../generated/cli/offline-keys.md}}

## Subcommands

### `list`

{{#include ../generated/cli/offline-keys-list.md}}

### `import`

{{#include ../generated/cli/offline-keys-import.md}}

### `export`

{{#include ../generated/cli/offline-keys-export.md}}

### `migrate`

{{#include ../generated/cli/offline-keys-migrate.md}}

### `backup`

{{#include ../generated/cli/offline-keys-backup.md}}

### `restore`

{{#include ../generated/cli/offline-keys-restore.md}}

### `gen-transport-key`

{{#include ../generated/cli/offline-keys-gen-transport-key.md}}