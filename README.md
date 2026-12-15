<h1 align="center"> smith-agent </h1>

<p align="center">
  <img src="docs/logo.svg" alt="smith-agent logo" width="220" />
</p>

<p align="center">
  <a href="https://github.com/plaflamme/smith-agent/actions/workflows/check.yaml"><img src="https://github.com/plaflamme/smith-agent/actions/workflows/check.yaml/badge.svg" alt="check" /></a>
  <a href="https://plaflamme.github.io/smith-agent/"><img src="https://img.shields.io/badge/docs-mdbook-blue" alt="docs" /></a>
  <a href="https://plaflamme.github.io/smith-agent/rustdoc/index.html"><img src="https://img.shields.io/badge/docs-rustdoc-blue" alt="rustdoc" /></a>
</p>

`smith-agent` (`smithd`) implements the SSH (`ssh-agent`), GPG (`gpg-agent`), and `age` (`age-plugin-smith-agent`) protocols on PIV and OpenPGP smart card applets. It can serve SSH, GPG, and `age` at the same time.

## Features

- **SSH (`ssh-agent`)**:
  - **PIV**: Exposes slots `9A`, `9C`, `9E`, and retired slots `82` to `95` by default. Use `--ssh-piv-slot` to select specific slots, including `9D`.
  - **OpenPGP**: Exposes the `AUT` and `SIG` slots.
- **GPG (`gpg-agent`)**:
  - **OpenPGP**: Exposes `SIG` (`OPENPGP.1`), `DEC` (`OPENPGP.2`), and `AUT` (`OPENPGP.3`) for key discovery, signing (RSA, ECDSA, EdDSA), and decryption (RSA, ECDH).
  - **PIV**: Exposes slots `9A`, `9C`, `9D`, `9E`, and retired slots `82` to `95` by default (use `--gpg-piv-slot` to select specific slots) for key discovery, signing (RSA, ECDSA, Ed25519), and decryption (RSA, ECDH including X25519).
- **age**:
  - **PIV**: Implements C2SP `p256tagv2` (`age1tag1...` recipients and `AGE-PLUGIN-SMITH-AGENT-1...` identities) on PIV retired slots (`82` to `95`).
  - **Shared card access**: Shares the PIV card with `ssh-agent` and `gpg-agent` without PC/SC sharing violations.
  - **PIN prompts**: Uses the `pinentry` binary and PIN cache configured in `smithd`.
- **PIN prompts**: Prompts for smart card PINs through `pinentry`.
- **Service managers**: Supports Linux (`systemd`), macOS (`launchd`), and standalone socket binding.
- **Smart card connection modes**: Supports persistent single-applet sessions using on-card PIN state, or ephemeral sessions for card sharing and dual-applet use.
- **Opt-in PIN caching**: Disabled by default (`none`), with optional in-memory TTL caching (`memory`) or external `pinentry` keyring caching (`pinentry`).

## Quick Start

### Standalone CLI

Run `smithd` directly with Nix:

```bash
# Create a private socket directory first:
mkdir -p -m 0700 "$XDG_RUNTIME_DIR/smithd"

# SSH agent only:
nix run github:plaflamme/smith-agent -- --ssh-socket "$XDG_RUNTIME_DIR/smithd/ssh.socket"

# SSH, GPG, and age together:
nix run github:plaflamme/smith-agent -- \
  --ssh-socket "$XDG_RUNTIME_DIR/smithd/ssh.socket" \
  --gpg-socket "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent" \
  --age-socket "$XDG_RUNTIME_DIR/smithd/age.socket"
```

### Home Manager

Enable `services.smith-agent` in Home Manager to install `smithd`, export `SSH_AUTH_SOCK`, and run the background service:

```nix
{
  inputs.smith-agent.url = "github:plaflamme/smith-agent";

  outputs = { smith-agent, ... }: {
    homeConfigurations.my-user = {
      imports = [ smith-agent.homeModules.smith-agent ];
      services.smith-agent = {
        enable = true;
        # SSH is enabled by default. Enable GPG or age as needed:
        # gpg.enable = true;
        # age.enable = true;
      };
    };
  };
}
```

See [Installation & Setup](https://plaflamme.github.io/smith-agent/installation/index.html) for Cargo installation, the `nixpkgs` overlay, and `systemd` / `launchd` service setup.

## Documentation

- [Installation & Setup](https://plaflamme.github.io/smith-agent/installation/index.html) — Standalone CLI, [Home Manager](https://plaflamme.github.io/smith-agent/installation/home-manager.html), [systemd](https://plaflamme.github.io/smith-agent/installation/systemd.html), and [launchd](https://plaflamme.github.io/smith-agent/installation/launchd.html)
- [Protocols](https://plaflamme.github.io/smith-agent/protocols/index.html) — [SSH](https://plaflamme.github.io/smith-agent/protocols/ssh.html), [GnuPG](https://plaflamme.github.io/smith-agent/protocols/gpg.html), and [age](https://plaflamme.github.io/smith-agent/protocols/age.html) setup guides
- [Connections & PIN Caching](https://plaflamme.github.io/smith-agent/security.html) — `persistent` vs. `ephemeral` sessions and PIN caching modes
- [CLI Reference](https://plaflamme.github.io/smith-agent/cli.html) — Command-line flags and defaults
- [Home Manager Options](https://plaflamme.github.io/smith-agent/options.html) — Generated module option reference
- [Development](https://plaflamme.github.io/smith-agent/development.html) — Building, testing, and NixOS VM checks
- [Rustdoc](https://plaflamme.github.io/smith-agent/rustdoc/index.html) — Workspace crate API documentation
