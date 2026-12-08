# age

When you enable `age`, `smithd` listens on `$XDG_RUNTIME_DIR/smithd/age.socket` on Linux or `~/smithd/age.socket` on macOS by default. The `age-plugin-smith-agent` binary is a thin proxy that connects `age` or `rage` to `smithd`. It finds the socket in this order:

1. The `--socket <PATH>` CLI flag.
2. The `SMITH_AGE_SOCK` environment variable.
3. The default path (`$XDG_RUNTIME_DIR/smithd/age.socket` on Linux or `~/smithd/age.socket` on macOS).

`age` support uses C2SP `p256tagv2` (`age1tag1...` recipients and `AGE-PLUGIN-SMITH-AGENT-1...` identities) on PIV retired slots (`82` to `95`). PIN prompts use the `pinentry` binary and PIN cache configured in `smithd`. Because `smithd` manages the smart card connection, `age` shares the PIV card with `ssh-agent` without PC/SC sharing violations.

## Usage

1. List available `age1tag1...` recipients on PIV retired slots, or include all PIV slots:

   ```bash
   age-plugin-smith-agent --list
   age-plugin-smith-agent --list-all
   ```

2. Export an `AGE-PLUGIN-SMITH-AGENT-1...` identity file, optionally filtered by card serial or retired slot (`82` to `95`):

   ```bash
   age-plugin-smith-agent --identity > identity.txt
   age-plugin-smith-agent --identity --serial 12345678 --slot 82 > identity.txt
   ```

3. Encrypt a file to a recipient string or to an exported identity file:

   ```bash
   age -r age1tag1... -o secret.age plain.txt
   age -e -i identity.txt -o secret.age plain.txt
   ```

4. Decrypt the file with `age` or `rage`:

   ```bash
   age -d -i identity.txt secret.age
   rage -d -i identity.txt secret.age
   ```
