# SSH

`smithd` implements the `ssh-agent` protocol over a Unix socket (`--ssh-socket`, or `services.smith-agent.ssh.enable = true` in Home Manager, which is enabled by default and exports `SSH_AUTH_SOCK`).

## Supported Applets and Slots

- **PIV**: Exposes slots `9A`, `9C`, `9E`, and retired slots `82` to `95` by default. Use `--ssh-piv-slot` (or `services.smith-agent.ssh.pivSlots`) to select specific slots, including `9D`.
- **OpenPGP**: Exposes the `AUT` and `SIG` slots.

Use `--applet <auto|piv|openpgp|both>` to control which applets `smithd` exposes.

## Basic Usage

1. Point `SSH_AUTH_SOCK` to the `smithd` SSH socket (handled automatically by the Home Manager module):

   ```bash
   export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/smithd/ssh.socket"
   ```

2. List available public keys from your smart card:

   ```bash
   ssh-add -L
   ```

3. Use `ssh` as usual. When a slot requires a PIN, `smithd` prompts through `pinentry`.

4. To release a persistent smart card session and clear any in-memory cached PIN immediately:

   ```bash
   ssh-add -D
   ```

See [Connections & PIN Caching](../security.md) for connection modes and PIN cache options.
