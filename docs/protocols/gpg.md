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
