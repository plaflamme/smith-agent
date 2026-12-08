# Installation & Setup

## Standalone CLI

`smithd` normally runs as a `systemd` or `launchd` unit. You can also run it as a standalone application with Nix or Cargo.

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

## NixOS / Home Manager

Enable `services.smith-agent` in Home Manager to install `smithd`, set `SSH_AUTH_SOCK`, and run the background service:

```nix
{
  inputs = {
    smith-agent.url = "github:plaflamme/smith-agent";
  };
  outputs = { smith-agent, ... }: {
    homeConfigurations.my-user = {
      imports = [
        smith-agent.homeModules.smith-agent
      ];
      services.smith-agent = {
        enable = true;
        # SSH is enabled by default. Enable GPG or age to serve their sockets:
        # gpg.enable = true;
        # age.enable = true;
        # age.socket = "smithd/age.socket";
        # Optional: filter PC/SC reader by case-insensitive substring:
        # reader = "YubiKey";
        # Optional: pin to a specific smart card serial (decimal or 0x-prefixed hex):
        # serial = "12345678";
      };
    };
  };
}
```

See the [Home Manager Options](options.md) reference for all settings.

### Nixpkgs Overlay (for `age` plugin discovery)

To expose `pkgs.smith-agent`, `pkgs.age-plugin-smith-agent`, and register `age-plugin-smith-agent` in `pkgs.age.plugins`, add `smith-agent.overlays.default` to `nixpkgs.overlays`:

```nix
nixpkgs.overlays = [ smith-agent.overlays.default ];

# Optional: wrap `age` so it finds the plugin in its own PATH regardless of the caller's environment
environment.systemPackages = [
  (pkgs.age.withPlugins (p: [ p.age-plugin-smith-agent ]))
];
```

Using `pkgs.age.withPlugins` is optional — when `services.smith-agent.age.enable = true`, Home Manager already installs `age-plugin-smith-agent` onto your `PATH`. Wrapping `age` with `withPlugins` makes plugin discovery more robust in non-interactive or minimal environments (such as scripts or tools that invoke `age` directly without your user `PATH`).

### macOS Notes

On macOS, `ssh.socket`, `gpg.socket`, and `age.socket` resolve relative to `home.homeDirectory` unless you give an absolute path.

- Set `pinentry.package = pkgs.pinentry_mac` for native PIN dialogs.
- To match GnuPG's default macOS socket path, set `gpg.socket = ".gnupg/S.gpg-agent"`.
- When `age.enable = true`, `age.socket` defaults to `"smithd/age.socket"`. If you set a custom `age.socket`, Home Manager exports `SMITH_AGE_SOCK` to that path.

## Socket Activation

For `systemd` socket activation, set `FileDescriptorName` so `LISTEN_FDNAMES` includes `ssh`, `gpg`, or `age`. On macOS, `smithd` activates the `ssh`, `gpg`, and `age` `launchd` sockets by name.
