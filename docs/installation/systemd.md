# systemd (Linux)

For non-NixOS systems (or manual setups without Home Manager), create user unit files under `~/.config/systemd/user/`. `smithd` starts on demand when a client connects to a socket, identifying each socket by its `FileDescriptorName` (`ssh`, `gpg`, or `age`).

The unit files below are generated directly from the Home Manager module (remove the GPG or `age` sockets and their `Requires`/`After` lines if you do not need them):

{{#include ../generated/systemd-units.md}}

Reload `systemd` and enable the socket units you need:

```bash
systemctl --user daemon-reload
systemctl --user enable --now smithd-ssh.socket
# Optional:
# systemctl --user enable --now smithd-gpg.socket smithd-age.socket
```

Point your shell to the SSH socket (for example in `~/.bashrc` or `~/.zshrc`):

```bash
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/smithd/ssh.socket"
```

> **Tip:** `%t` is systemd's specifier for `$XDG_RUNTIME_DIR`. If you enable `smithd-gpg.socket`, make sure GnuPG's own `gpg-agent.socket` is masked or disabled (`systemctl --user mask gpg-agent.socket`) so it does not compete for `%t/gnupg/S.gpg-agent`.
