# Tuya SimpleKV Vault Decryptor

A Python script to decrypt encrypted Tuya configuration vaults (`tuya_user.db`, `tuya_user.db_bak`) using the associated 16-byte key file (`tuya_enckey.db`).

The parsing and decryption logic mirrors Tuya's own `simplekv.c` implementation.

## Overview

Tuya IoT devices store their configuration (Wi-Fi credentials, pairing tokens, device state, etc.) in a small embedded key-value store called **SimpleKV**.

This script:

1. Reads the 16-byte encryption key from `tuya_enckey.db`.
2. Parses the binary vault format used by `tuya_user.db` / `tuya_user.db_bak`.
3. Decrypts each record found in the vault.
4. Outputs the decrypted key-value entries.

## Usage

```bash
python3 script.py tuya_user.db tuya_enckey.db
```

| Argument         | Description                                   |
|------------------|------------------------------------------------|
| `tuya_user.db`   | The encrypted vault file                       |
| `tuya_enckey.db` | The file containing the 16-byte encryption key  |

> `tuya_user.db_bak` (the backup vault) can be used in place of `tuya_user.db` with the same syntax.