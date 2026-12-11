# GnuPG

`smithd` implements the `gpg-agent` Assuan protocol backed by the OpenPGP smart card applet, exposing `SIG` (`OPENPGP.1`), `DEC` (`OPENPGP.2`), and `AUT` (`OPENPGP.3`) for key discovery, signing (RSA, ECDSA, EdDSA), and decryption (RSA, ECDH).

When you enable GPG, `smithd` listens on `$XDG_RUNTIME_DIR/gnupg/S.gpg-agent` on Linux or `~/gnupg/S.gpg-agent` on macOS by default. On macOS, check the expected path with `gpgconf --list-dirs agent-socket` and configure `gpg.socket` or `--gpg-socket` to match it.

## Setup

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

## Pinentry, Assuan `OPTION`s, and `SETKEYDESC`

For security reasons, `smithd` does not support client-supplied GPG Assuan `OPTION`s (`display`, `xauthority`, `ttyname`, `ttytype`, `lc-ctype`, `lc-messages`, etc.) or `SETKEYDESC`. Forwarding client-controlled display or TTY options to `pinentry` would allow a client on a forwarded or sandboxed GPG socket to redirect the PIN prompt to an untrusted display or arbitrary local TTY/device path, and accepting client-supplied `SETKEYDESC` text would allow prompt spoofing. For client compatibility during `gpg` sessions, both `OPTION` and `SETKEYDESC` are ignored and return `OK` without forwarding any client-supplied environment or description to `pinentry`; `smithd` always constructs the PIN prompt description itself from the card serial, operation, and slot.

Instead, `smithd` spawns `pinentry` using its own process environment consistently across SSH, GPG, and `age`. This assumes a local desktop session with a GUI/D-Bus/Wayland/macOS `pinentry` (for example `pinentry-gnome3`, `pinentry-qt`, or `pinentry-mac`); terminal-only `pinentry-curses` / `pinentry-tty` under a background user service and X11/session forwarding over the GPG socket are not supported.
