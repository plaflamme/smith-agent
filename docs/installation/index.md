# Installation & Setup

`smithd` is normally run as a background user service managed by [Home Manager](home-manager.md), [systemd](systemd.md) (Linux), or [launchd](launchd.md) (macOS). You can also run it directly from the command line with Nix or Cargo.

## Standalone CLI

### Nix

```bash
# SSH agent only:
nix run github:plaflamme/smith-agent -- --ssh-socket /tmp/smithd-ssh.sock

# GPG agent only:
nix run github:plaflamme/smith-agent -- --gpg-socket "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent"

# age plugin agent only:
nix run github:plaflamme/smith-agent -- --age-socket "$XDG_RUNTIME_DIR/smithd/age.socket"

# SSH, GPG, and age together:
nix run github:plaflamme/smith-agent -- \
  --ssh-socket /tmp/smithd-ssh.sock \
  --gpg-socket "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent" \
  --age-socket "$XDG_RUNTIME_DIR/smithd/age.socket"
```

### Cargo

Install `smithd` (and optionally `age-plugin-smith-agent`) directly from GitHub with Cargo:

```bash
# Install smithd only:
cargo install --git https://github.com/plaflamme/smith-agent --locked smith-agent

# Install both smithd and the age plugin:
cargo install --git https://github.com/plaflamme/smith-agent --locked smith-agent age-plugin-smith-agent
```

Then run `smithd` with the socket flags you need:

```bash
smithd --ssh-socket /tmp/smithd-ssh.sock
```

> **Build requirements:** Requires Rust 1.85+ (edition 2024). On Linux, building `smith-agent` also requires `pkg-config` and PC/SC development headers (`libpcsclite-dev` on Debian/Ubuntu, `pcsc-lite-devel` on Fedora, `pcsclite` on Arch). macOS uses the built-in `PCSC` framework.
