# age

`age-plugin-smith-agent` implements the C2SP `age-plugin` state machines (`recipient-v1` and `identity-v1`) directly and communicates with `smithd` over a [versioned CBOR IPC protocol](../age-ipc.md) on a Unix domain socket.

Supported C2SP tagged schemes on PIV retired slots (`82` to `95`):

- **Classical (`p256tagv2`)**: `age1tag1...` recipients.
- **Post-quantum hybrid (`mlkem768p256tagv2`)**: `age1tagpq1...` recipients. When every recipient in an encryption operation is post-quantum, the plugin emits the `postquantum` extension label; mixing post-quantum and classical recipients in the same encryption is rejected.

For smart-card operations, `smithd` implements the C2SP [`piv-data`](https://c2sp.org/piv-data) and [`piv-hybrid`](https://c2sp.org/piv-hybrid) specifications to read and unseal existing slot data and hybrid ML-KEM-768 keys from the card (it does not provision or write keys to the card).

Exported smart-card identities use `AGE-PLUGIN-SMITH-AGENT-1...` stubs bound to a card serial, PIV slot, and recipient tag.

## Architecture & Offline Encryption

`age-plugin-smith-agent` runs the `age-plugin` state machines locally and connects to `smithd` lazily only when a smart-card operation is required:

- **Offline public-recipient encryption**: Encrypting to public `age1tag1...` or `age1tagpq1...` recipients runs entirely inside `age-plugin-smith-agent` without contacting `smithd` or requiring a smart card.
- **Daemon-backed operations**: `age-plugin-smith-agent` connects to `smithd` over the versioned CBOR IPC protocol when resolving `AGE-PLUGIN-SMITH-AGENT-1...` identities during encryption (`recipient-v1`), unwrapping matching stanzas during decryption (`identity-v1`, after pre-filtering stanzas locally by their 4-byte tag), or querying smart-card slots (`--list`, `--list-all`, `--identity`).

When `age` is enabled, `smithd` listens on `$XDG_RUNTIME_DIR/smithd/age.socket` on Linux or `~/smithd/age.socket` on macOS by default. `age-plugin-smith-agent` resolves the socket path in this order:

1. The `--socket <PATH>` CLI flag.
2. The `SMITH_AGE_SOCK` environment variable.
3. The default path (`$XDG_RUNTIME_DIR/smithd/age.socket` on Linux or `~/smithd/age.socket` on macOS).

PIN prompts use the `pinentry` binary and PIN cache configured in `smithd`. Because `smithd` manages the smart-card connection, `age` shares the PIV card with `ssh-agent` and `gpg-agent` without PC/SC sharing violations.

## Usage

1. List available `age1tag1...` / `age1tagpq1...` recipients on PIV retired slots, or include all PIV slots:

   ```bash
   age-plugin-smith-agent --list
   age-plugin-smith-agent --list-all
   ```

2. Export an `AGE-PLUGIN-SMITH-AGENT-1...` identity file, optionally filtered by card serial or retired slot (`82` to `95`):

   ```bash
   age-plugin-smith-agent --identity > identity.txt
   age-plugin-smith-agent --identity --serial 12345678 --slot 82 > identity.txt
   ```

3. Encrypt a file to a public recipient string (offline, without `smithd`) or to an exported identity file (resolves the slot's public key through `smithd`):

   ```bash
   age -r age1tag1... -o secret.age plain.txt
   age -r age1tagpq1... -o secret.age plain.txt
   age -e -i identity.txt -o secret.age plain.txt
   ```

4. Decrypt the file with `age` or `rage`:

   ```bash
   age -d -i identity.txt secret.age
   rage -d -i identity.txt secret.age
   ```

## Related Plugins

Other PIV-backed `age` plugins exist; although similar to `age-plugin-smith-agent`, they offer different architectures and tradeoffs:

- **[`age-plugin-yubikey`](https://github.com/str4d/age-plugin-yubikey)**: Agent-less — talks directly to the smart card over PC/SC without a background daemon, and includes built-in YubiKey slot setup.
- **[`age-plugin-piv-agent`](https://github.com/smlx/piv-agent)**: Daemon-backed through `piv-agent`, sharing a PIV card across SSH and `age` with different design tradeoffs than `smithd`.
