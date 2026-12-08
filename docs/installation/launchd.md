# launchd (macOS)

For manual setups on macOS without Home Manager, create a LaunchAgent property list under `~/Library/LaunchAgents/`. `smithd` starts on demand when a client connects to a socket, identifying each socket by its key name (`ssh`, `gpg`, or `age`) in the `Sockets` dictionary.

The property list below is generated directly from the Home Manager module (replace `/Users/you` with your home directory, and remove the `gpg` or `age` entries under `Sockets` if you do not need them):

{{#include ../generated/launchd-agent.md}}

Create the parent directories for any enabled sockets, then load the agent with `launchctl`:

```bash
mkdir -p "$HOME/smithd" "$HOME/gnupg"
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/io.github.plaflamme.smithd.plist
```

Point your shell to the SSH socket (for example in `~/.zshrc`):

```bash
export SSH_AUTH_SOCK="$HOME/smithd/ssh.socket"
```

> **Tip:** Leave `KeepAlive` unset so `smithd` can exit when idle and be restarted automatically by `launchd` on the next socket connection.

> **Tip (PIN dialogs on macOS):** For native PIN prompts with `pinentry-mac`, add the `--pinentry` argument to `ProgramArguments` (using the full path, since `launchd` starts with a minimal `PATH`):
>
> ```xml
> <key>ProgramArguments</key>
> <array>
> 	<string>/Users/you/.cargo/bin/smithd</string>
> 	<string>--pinentry=/opt/homebrew/bin/pinentry-mac</string>
> </array>
> ```
