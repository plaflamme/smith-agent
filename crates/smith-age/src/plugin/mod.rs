//! C2SP `age-plugin` v1 wire protocol and smart-card plugin handlers.

mod identity;
mod recipient;
mod wire;

pub(crate) use identity::AgeIdentityPlugin;
pub(crate) use recipient::AgeRecipientPlugin;
pub(crate) use wire::{run_identity_v1, run_recipient_v1};
