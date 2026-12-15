# Connections & PIN Caching

## Connection Modes

Switching between PIV and OpenPGP applets or closing a PC/SC session clears the smart card's internal PIN state. `smithd` provides two connection modes (`--connection` / `services.smith-agent.connection`):

- **`persistent`**: Keeps one PC/SC session open across requests so the smart card stays unlocked. This mode supports one active applet at a time — for example, SSH, GPG, and `age` sharing a single persistent PIV session, or SSH and GPG together on OpenPGP — without cross-applet `SELECT`. While open, other PC/SC tools like `ykman` cannot access the card. `smithd` releases the session after `--idle-timeout` (default `30m`), or immediately after `ssh-add -D` or `gpg-connect-agent reloadagent /bye`.
- **`ephemeral`**: Opens and closes a PC/SC session for each operation. Use this mode when both PIV and OpenPGP applets are active, or when you share the card with other tools. Each session resets card PIN state, so enable PIN caching (see below) to avoid repeated prompts.
- **`auto` (default)**: Probes the card at startup. It selects `persistent` when one applet has usable keys, and `ephemeral` when both PIV and OpenPGP have usable keys.

## PIN Caching

PIN caching stores your smart card PIN between operations so you do not have to enter it on every request. By default, `smithd` disables PIN caching (`--pin-cache=none`).

| Mode | Storage | Trade-offs | Best use case |
| --- | --- | --- | --- |
| `none` (default) | Card state only | Prompts on every operation in `ephemeral` mode | Single-applet `persistent` mode, or maximum security |
| `memory` | Encrypted in process RAM (AES-256-GCM) | Cleared on exit, idle, or `ssh-add -D` | `ephemeral` mode, multi-applet |
| `pinentry` | Instructs `pinentry` [to allow external caches](https://gorbe.io/posts/gnupg/pinentry/documentation/#passphrase-caching) | Persists on disk and is accessible to desktop session processes | Desktop environments with GNOME Keyring, KWallet, or Keychain |

### Notes

- **`memory`**: To mitigate exfiltration, `smithd` uses several approaches:
  - **TTL**: Configurable sliding TTL (`--pin-cache-ttl`, default `10m`) and an optional maximum lifetime (`--pin-cache-max-ttl`, `0` disables).
  - **Encryption**: Cached PINs are stored encrypted in RAM with AES-256-GCM using an ephemeral 16 KiB prekey held in locked (`mlock`), non-dumpable (`MADV_DONTDUMP` on Linux) memory.
  - PINs are decrypted only transiently during card verification, and the prekey is wiped and discarded whenever the cache is empty.
- **`pinentry`**: Passes `allow-external-password-cache` to `pinentry`. Note that this means any user process can read the PIN through the OS keyring, and the PIN is written to disk. Although convenient, this is the least secure option for handling your PINs.
- **PIV `PinPolicy::Always`**: Slots with `Always` always prompt through `pinentry` and never use a cache.
- **Process memory hardening**: In all modes (`none`, `memory`, and `pinentry`), `smithd` unconditionally disables core dumps (`RLIMIT_CORE=0` on Unix) and sets `PR_SET_DUMPABLE=0` on Linux at startup to block core dumps and non-root `ptrace`.
