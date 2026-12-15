# GnuPG

`smithd` implements the `gpg-agent` Assuan protocol backed by both **OpenPGP** and **PIV** smart card applets:

- **OpenPGP**: Exposes `SIG` (`OPENPGP.1`), `DEC` (`OPENPGP.2`), and `AUT` (`OPENPGP.3`) for key discovery, signing (RSA, ECDSA, EdDSA), and decryption (RSA, ECDH).
- **PIV**: Exposes slots `9A`, `9C`, `9D`, `9E`, and retired slots `82` to `95` by default (customizable via `--gpg-piv-slot` or `services.smith-agent.gpg.pivSlots`). Each PIV slot must contain an X.509 certificate for its key to be discovered. Supported PIV operations:
  - **Signing**: RSA (1024/2048/3072/4096), ECDSA (NIST P-256, P-384, P-521), and Ed25519.
  - **Decryption**: RSA (1024/2048/3072/4096) and ECDH (NIST P-256, P-384, P-521, and X25519).

When you enable GPG, `smithd` listens on `$XDG_RUNTIME_DIR/gnupg/S.gpg-agent` on Linux or `~/gnupg/S.gpg-agent` on macOS by default. On macOS, check the expected path with `gpgconf --list-dirs agent-socket` and configure `gpg.socket` or `--gpg-socket` to match it.

## Setup (OpenPGP Applet)

1. Import your public key so GnuPG can map keygrips to smart card slots:

   ```bash
   gpg --import public-key.asc
   ```

2. Test key discovery, signing, and decryption:

   ```bash
   gpg --list-secret-keys --with-keygrip
   echo "hello" | gpg --detach-sign --armor
   echo "secret" | gpg --encrypt --armor -r <KEY_ID> | gpg --decrypt
   ```

3. To release a persistent smart card session and clear any in-memory cached PIN immediately:

   ```bash
   gpg-connect-agent reloadagent /bye
   ```

## Setup (PIV Applet)

PIV cards do not store an OpenPGP public key packet on-card, so GnuPG needs a local public certificate whose keygrips match your PIV slots.

1. Start `smithd` with PIV enabled (for example `--gpg-socket "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent" --applet piv`, optionally restricting slots with `--gpg-piv-slot 9c,9d`) and list the discovered PIV keygrips:

   ```bash
   gpg-connect-agent 'KEYINFO --list' /bye
   ```

   Each slot appears with its 40-character keygrip and `PIV.<SLOT>` reference (for example `PIV.9C` and `PIV.9D`).

2. Create an OpenPGP certificate bound to those existing PIV keygrips (no private key material is generated on disk; `smithd` serves the public keys via `READKEY` and signs the OpenPGP self-signatures on-card):

   ```bash
   gpg --expert --full-generate-key
   ```

   Choose **`(13) Existing key`**, enter the signing slot's keygrip (for example `PIV.9C`), and follow the prompts for capabilities, expiration, name, and email.

   To add a decryption subkey (for example from slot `PIV.9D`), edit the new key and attach the second keygrip:

   ```bash
   gpg --expert --edit-key <KEY_ID>
   # Inside the gpg> prompt: run `addkey`, choose `(13) Existing key`,
   # enter the encryption slot's keygrip, select Encrypt capability, then `save`.
   ```

   Alternatively, you can pass `--batch` to avoid interactive prompts (see [the PIV GPG E2E test](https://github.com/plaflamme/smith-agent/blob/main/nix/checks/gpg/piv.nix) for an example).

3. Verify that GnuPG sees the PIV-backed secret keys, then sign and decrypt as usual:

   ```bash
   gpg --list-secret-keys --with-keygrip
   echo "hello" | gpg --detach-sign --armor -u you@example.com
   echo "secret" | gpg --encrypt --armor -r you@example.com | gpg --decrypt
   ```

### SCD Differences with PIV

`gpg --card-status` queries OpenPGP-specific card metadata (`SCD LEARN` / `SCD SERIALNO openpgp`) and only applies to the OpenPGP applet. When using a PIV card, use `gpg-connect-agent 'KEYINFO --list' /bye` and `gpg --list-secret-keys --with-keygrip` to inspect discovered keys; signing (`PKSIGN`), decryption (`PKDECRYPT`), and public key lookup (`READKEY`) all work transparently by keygrip.

## Pinentry, Assuan `OPTION`s, and `SETKEYDESC`

For security reasons, `smithd` does not support client-supplied GPG Assuan `OPTION`s (`display`, `xauthority`, `ttyname`, `ttytype`, `lc-ctype`, `lc-messages`, etc.) or `SETKEYDESC`. Forwarding client-controlled display or TTY options to `pinentry` would allow a client on a forwarded or sandboxed GPG socket to redirect the PIN prompt to an untrusted display or arbitrary local TTY/device path, and accepting client-supplied `SETKEYDESC` text would allow prompt spoofing. For client compatibility during `gpg` sessions, both `OPTION` and `SETKEYDESC` are ignored and return `OK` without forwarding any client-supplied environment or description to `pinentry`; `smithd` always constructs the PIN prompt description itself from the card serial, operation, and slot.

Instead, `smithd` spawns `pinentry` using its own process environment consistently across SSH, GPG, and `age`. This assumes a local desktop session with a GUI/D-Bus/Wayland/macOS `pinentry` (for example `pinentry-gnome3`, `pinentry-qt`, or `pinentry-mac`); terminal-only `pinentry-curses` / `pinentry-tty` under a background user service and X11/session forwarding over the GPG socket are not supported.
