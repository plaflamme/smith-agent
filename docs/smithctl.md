# `smithctl` Reference

`smithctl` is a standalone CLI for inspecting and provisioning retired PIV slots (`0x82`–`0x95`) for C2SP `piv-data` / `piv-hybrid` `age` decryption, and for generating passphrase-encrypted post-quantum `age` paper backups.

It communicates with smart cards directly over PC/SC — it never interacts with `smithd` and does not provide general PIV admin commands (PIN/PUK/management-key changes). All secret prompts require an interactive TTY (no echo, zeroized in memory).

## `smithctl age inspect`

Read-only inspection of retired PIV slots (`0x82`–`0x95`), certificates, PIN/touch policies, `0x5FC121` sealing key status, and `0x5FA100 | slot` `piv-data` metadata.

```sh
smithctl age inspect [--serial <SERIAL>] [--slot <SLOT>] [--verify-pin]
```

| Option | Default | Description |
| --- | --- | --- |
| `--serial <SERIAL>` | All cards | Restrict inspection to the card matching this serial number (decimal or `0x`-prefixed hex) |
| `--slot <SLOT>` | All retired (`82`–`95`) | Inspect a single retired PIV slot (`82`–`95` or `retired1`–`retired20`) |
| `--verify-pin` | `false` | Prompt for the PIV PIN on the TTY to check `0x5FC121` and verify sealed hybrid keys against their certificate encapsulation keys |

Without `--verify-pin`, PIN-protected `0x5FC121` objects report `PIN-protected (pass --verify-pin to inspect)` because PIV cards enforce the PIN read access condition before checking whether the object is populated.

## `smithctl age provision`

Provision a retired PIV slot with a new P-256 key (and optional ML-KEM-768 hybrid key), self-signed X.509 v3 certificate, `0x5FC121` sealing key (when needed), and `0x5FA100 | slot` `piv-data` object in a single PC/SC write transaction.

```sh
smithctl age provision \
  --slot <SLOT> \
  [--scheme <mlkem768p256tagv2|p256tagv2>] \
  [--pin-policy <never|once|always>] \
  [--touch-policy <never|always|cached>] \
  [--mgmt-alg <tdes|aes128|aes192|aes256>] \
  [--serial <SERIAL>] \
  [--name <NAME>] \
  [--dry-run] \
  [--force]
```

| Option | Default | Description |
| --- | --- | --- |
| `--slot <SLOT>` | Required | Target retired PIV slot (`82`–`95` or `retired1`–`retired20`) |
| `--scheme <SCHEME>` | `mlkem768p256tagv2` | Recipient scheme: post-quantum hybrid (`mlkem768p256tagv2`) or classical (`p256tagv2`) |
| `--pin-policy <POLICY>` | `once` | PIV PIN policy for the generated slot key (`never`, `once`, `always`) |
| `--touch-policy <POLICY>` | `always` | PIV touch policy for the generated slot key (`never`, `always`, `cached`) |
| `--mgmt-alg <ALG>` | Auto-detect | Override the slot `9B` management key algorithm (`tdes`, `aes128`, `aes192`, `aes256`) |
| `--serial <SERIAL>` | Required if >1 card | Select the card matching this serial number (decimal or `0x`-prefixed hex) |
| `--name <NAME>` | `age identity <hex tag>` | Common Name (`CN`) for the generated certificate subject (`CN=<name>,OU=<version>,O=smith-agent`). Defaults to `age identity <hex tag>` derived from the slot's public key. |
| `--dry-run` | `false` | Print the provisioning plan without modifying the card or prompting for the management key (prompts for the PIN if needed to check `0x5FC121`) |
| `--force` | `false` | Allow overwriting an existing key or certificate in the target slot |

### Safety behavior

- Refuses to overwrite an occupied slot (key or certificate) unless `--force` is passed.
- Re-checks the target card serial and slot occupancy after TTY prompts to guard against card swaps.
- Reuses an existing valid `0x5FC121` sealing key so provisioning additional slots does not break previously provisioned ones; aborts if `0x5FC121` contains invalid TLV.
- Writes `0x5FC121` (if newly created) and `0x5FA100 | slot` *before* committing the certificate so a failed data write never leaves a hybrid certificate advertising an unstored ML-KEM-768 key.
- Ends the PC/SC transaction with `Disposition::ResetCard` so management and PIN authentication state do not linger on the card.
- Prints the resulting `age` recipient (`age1tagpq1...` or `age1tag1...`) on success.

## `smithctl age paper-key`

Generate a passphrase-encrypted post-quantum `age` identity (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`), equivalent to `age-keygen -pq=true | age --encrypt --passphrase --armor`, and render a single-page US Letter paper backup PDF with a vector QR code and recovery steps.

```sh
smithctl age paper-key <KEY_NAME> [--force]
```

| Argument / Option | Default | Description |
| --- | --- | --- |
| `<KEY_NAME>` | Required | Base output path/name without extension |
| `--force` | `false` | Overwrite existing output files |

### Outputs

Always writes three files (refuses to overwrite any of them without `--force`):

- `<KEY_NAME>.pdf` — single-page US Letter paper backup with the public key + SHA-256, armored encrypted key + SHA-256, vector QR code, recovery steps, and a blank passphrase write-in box.
- `<KEY_NAME>.pub` — valid `age` recipient file (`<age1pq1...>\n`), usable with `age -R <KEY_NAME>.pub`.
- `<KEY_NAME>.age` — ASCII-armored passphrase-encrypted private key matching the text, QR code, and SHA-256 shown on the PDF.

### Passphrase handling

- Leave the prompt blank to auto-generate a 10-word dash-separated BIP-39 English passphrase (`word1-word2-...-word10`, ~110 bits of entropy), printed once to stdout so you can write it onto the printed PDF.
- Enter a passphrase manually to prompt for confirmation; manually entered passphrases are never printed.
- The passphrase is never accepted as a CLI argument, written to disk, or embedded in the PDF.

### Storing the backup

Print `<KEY_NAME>.pdf` on good-quality paper (for example, archival/acid-free paper), write the passphrase manually in the blank box on the printed page, and store the resulting page in a safe location. Keep the encrypted `<KEY_NAME>.age` file and `<KEY_NAME>.pub` recipient separately as needed, and avoid leaving the unencrypted passphrase in digital form.
