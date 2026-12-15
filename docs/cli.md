# CLI Reference

| Option | Default | Description |
| --- | --- | --- |
| `-s, --ssh-socket <PATH>` (alias `--socket`) | Service manager socket | Bind the SSH agent to this Unix socket path |
| `--gpg-socket <PATH>` | Service manager socket | Bind the GPG Assuan server to this Unix socket path |
| `--age-socket <PATH>` | Service manager socket | Bind the age plugin agent to this Unix socket path |
| `--gpg-version <VERSION>` | `2.4.9` | Version that the GPG agent reports for `GETINFO version` |
| `-r, --reader <READER>` | None | Filter PC/SC smart card reader by case-insensitive substring |
| `--serial <SERIAL>` | None | Pin `smithd` to a specific smart card serial number (decimal or `0x`-prefixed hex) |
| `-p, --pinentry <PINENTRY>` | System default | Path or name of the `pinentry` binary for PIN prompts |
| `--applet <auto\|piv\|openpgp\|both>` | `auto` | Smart card applets to expose. The GPG agent serves keys from both PIV and OpenPGP applets. `age` requires PIV and rejects `--applet=openpgp` |
| `--ssh-piv-slot <SLOT>` | `9A`, `9C`, `9E`, `82` to `95` | PIV slots to expose for SSH. Accepts hex IDs or names (`auth`, `sig`, `key-management`, `card-auth`, `retired1` to `retired20`) |
| `--gpg-piv-slot <SLOT>` | `9A`, `9C`, `9D`, `9E`, `82` to `95` | PIV slots to expose for GPG. Accepts hex IDs or names (`auth`, `sig`, `key-management`, `card-auth`, `retired1` to `retired20`) |
| `--connection <auto\|persistent\|ephemeral>` | `auto` | Smart card connection mode |
| `--idle-timeout <DURATION>` | `30m` | Inactivity duration before `smithd` clears caches, releases card sessions, and (when socket-activated) exits (`0` disables) |
| `--pin-cache <none\|memory\|pinentry>` | `none` | PIN caching mode |
| `--pin-cache-ttl <DURATION>` | `10m` | Sliding TTL for cached PINs in `memory` mode |
| `--pin-cache-max-ttl <DURATION>` | `0` | Maximum lifetime for cached PINs in `memory` mode (`0` disables) |
| `-v, --verbose` / `-q, --quiet` | None | Increase or decrease log verbosity |

For `systemd` socket activation, set `FileDescriptorName` so `LISTEN_FDNAMES` includes `ssh`, `gpg`, or `age`. On macOS, `smithd` activates the `ssh`, `gpg`, and `age` `launchd` sockets by name.
