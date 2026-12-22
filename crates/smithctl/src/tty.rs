use std::io::{self, IsTerminal};

use zeroize::Zeroizing;

/// Prompts for a secret without echoing input, requiring an interactive TTY on stdin.
///
/// The returned `String` from `rpassword` is immediately wrapped in
/// [`Zeroizing`] so it is zeroized on drop.
///
/// # Errors
///
/// Returns an error if stdin is not a terminal, reading fails, or the entered
/// PIN is empty.
pub fn prompt_pin(prompt: &str) -> Result<Zeroizing<String>, String> {
    if !io::stdin().is_terminal() {
        return Err("--verify-pin requires an interactive terminal (stdin is not a TTY)".into());
    }

    let pin = rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|err| format!("failed to read PIN: {err}"))?;
    if pin.is_empty() {
        return Err("PIN cannot be empty".into());
    }
    Ok(pin)
}
