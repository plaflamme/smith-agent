# Home Manager

Enable `services.smith-agent` in Home Manager to install `smithd`, export `SSH_AUTH_SOCK`, and configure the `systemd` (Linux) or `launchd` (macOS) user service automatically:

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

See the [Home Manager Options](../options.md) reference for all settings.

## Nixpkgs Overlay (for `age` plugin discovery)

To expose `pkgs.smith-agent`, `pkgs.age-plugin-smith-agent`, and register `age-plugin-smith-agent` in `pkgs.age.plugins`, add `smith-agent.overlays.default` to `nixpkgs.overlays`:

```nix
nixpkgs.overlays = [ smith-agent.overlays.default ];

# Optional: wrap `age` so it finds the plugin in its own PATH regardless of the caller's environment
environment.systemPackages = [
  (pkgs.age.withPlugins (p: [ p.age-plugin-smith-agent ]))
];
```

Using `pkgs.age.withPlugins` is optional — when `services.smith-agent.age.enable = true`, Home Manager already installs `age-plugin-smith-agent` onto your `PATH`. Wrapping `age` with `withPlugins` makes plugin discovery more robust in non-interactive or minimal environments (such as scripts or tools that invoke `age` directly without your user `PATH`).

## macOS Notes

On macOS, `ssh.socket`, `gpg.socket`, and `age.socket` resolve relative to `home.homeDirectory` unless you give an absolute path.

- Set `pinentry.package = pkgs.pinentry_mac` for native PIN dialogs.
- To match GnuPG's default macOS socket path, set `gpg.socket = ".gnupg/S.gpg-agent"`.
- When `age.enable = true`, `age.socket` defaults to `"smithd/age.socket"`. If you set a custom `age.socket`, Home Manager exports `SMITH_AGE_SOCK` to that path.
