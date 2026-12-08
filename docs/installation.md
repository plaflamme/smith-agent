# Installation & Setup

## Standalone CLI

`smithd` normally runs as a `systemd` or `launchd` unit. You can also run it as a standalone application with Nix or Cargo:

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

To expose `pkgs.smith-agent`, `pkgs.age-plugin-smith-agent`, and register `age-plugin-smith-agent` in `pkgs.age.plugins` (so `age` finds the plugin in its own wrapped `PATH`), add `smith-agent.overlays.default` to `nixpkgs.overlays`:

```nix
nixpkgs.overlays = [ smith-agent.overlays.default ];

environment.systemPackages = [
  (pkgs.age.withPlugins (p: [ p.age-plugin-smith-agent ]))
];
```

### macOS Notes

On macOS, `ssh.socket`, `gpg.socket`, and `age.socket` resolve relative to `home.homeDirectory` unless you give an absolute path.

- Set `pinentry.package = pkgs.pinentry_mac` for native PIN dialogs.
- To match GnuPG's default macOS socket path, set `gpg.socket = ".gnupg/S.gpg-agent"`.
- When `age.enable = true`, `age.socket` defaults to `"smithd/age.socket"`. If you set a custom `age.socket`, Home Manager exports `SMITH_AGE_SOCK` to that path.

## Socket Activation

For `systemd` socket activation, set `FileDescriptorName` so `LISTEN_FDNAMES` includes `ssh`, `gpg`, or `age`. On macOS, `smithd` activates the `ssh`, `gpg`, and `age` `launchd` sockets by name.
