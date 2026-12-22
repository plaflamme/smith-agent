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
/// value is empty.
pub fn prompt_secret(prompt: &str) -> Result<Zeroizing<String>, String> {
    if !io::stdin().is_terminal() {
        return Err("secret prompt requires an interactive terminal (stdin is not a TTY)".into());
    }

    let secret = rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|err| format!("failed to read secret: {err}"))?;
    if secret.is_empty() {
        return Err("input cannot be empty".into());
    }
    Ok(secret)
}
