#![cfg_attr(target_os = "linux", feature(fd_view))]

mod activation;
mod cli;
mod config;
mod parse;
mod protocol;
mod runtime;

use std::collections::BTreeSet;

use clap::Parser;

use crate::cli::{Cli, PinCacheMode, harden_process_memory, resolve_pin_cache, resolve_piv_slots};
use crate::config::{
    probe_openpgp_identities, probe_piv_identities, probe_presence, resolve_config,
    resolve_piv_probe_slots, select_readers,
};
use crate::protocol::Protocol;
use crate::runtime::{AgentOptions, OpenPgpOptions, PivOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = Cli::parse();

    tracing_subscriber::fmt()
        .with_max_level(opts.verbosity)
        .init();

    harden_process_memory();

    let pin_cache_strategy =
        resolve_pin_cache(opts.pin_cache, opts.pin_cache_ttl, opts.pin_cache_max_ttl)?;
    let ssh_piv_slots =
        resolve_piv_slots("--ssh-piv-slot", opts.applet, opts.ssh_piv_slots.clone())?;
    let gpg_piv_slots =
        resolve_piv_slots("--gpg-piv-slot", opts.applet, opts.gpg_piv_slots.clone())?;

    let cli_sockets = opts.protocol_sockets();
    let (activated, enabled): (_, BTreeSet<Protocol>) = if cli_sockets.is_empty() {
        let listeners = activation::activated_listeners()?.ok_or(
            "Either --ssh-socket, --gpg-socket, --age-socket, or systemd (LISTEN_FDS) / launchd socket activation is required.",
        )?;
        let enabled = listeners.keys().copied().collect();
        (Some(listeners), enabled)
    } else {
        let enabled = cli_sockets.keys().copied().collect();
        (None, enabled)
    };
    let readers = select_readers(opts.reader.as_deref())?;
    let reader_names: Vec<&str> = readers
        .iter()
        .map(|reader| reader.reader_name.as_str())
        .collect();

    let piv_options = PivOptions {
        reader_filter: opts.reader.clone(),
        serial: opts.serial,
        ssh_slots: ssh_piv_slots.clone(),
        gpg_slots: gpg_piv_slots.clone(),
    };
    let openpgp_options = OpenPgpOptions {
        reader_filter: opts.reader.clone(),
        serial: opts.serial,
    };

    let presence = probe_presence(&readers, &piv_options, &openpgp_options);

    if let Some(serial) = opts.serial
        && !presence.piv
        && !presence.openpgp
    {
        return Err(format!("No PC/SC card found with serial {serial} (0x{serial:x}).").into());
    }

    // Probe PIV keys against the union of enabled protocols' effective slot sets.
    let piv_probe_slots =
        resolve_piv_probe_slots(&enabled, ssh_piv_slots.as_deref(), gpg_piv_slots.as_deref());

    let resolved = resolve_config(
        opts.applet,
        opts.connection,
        &enabled,
        presence,
        || probe_piv_identities(&piv_options, &enabled, piv_probe_slots.as_deref()),
        || probe_openpgp_identities(&openpgp_options, &enabled),
    )?;

    tracing::info!(
        readers = ?reader_names,
        reader_filter = ?opts.reader,
        serial = ?opts.serial,
        protocols = ?enabled,
        piv = resolved.use_piv,
        ssh_piv_slots = ?ssh_piv_slots,
        gpg_piv_slots = ?gpg_piv_slots,
        openpgp = resolved.use_openpgp,
        connection = ?resolved.connection_mode,
        pin_cache = ?opts.pin_cache,
        "resolved agent configuration"
    );

    if resolved.use_piv && resolved.use_openpgp && opts.pin_cache == PinCacheMode::None {
        tracing::info!(
            "both PIV and OpenPGP applets are active in ephemeral mode; consider --pin-cache=memory or --pin-cache=pinentry to avoid repeated PIN prompts when switching applets"
        );
    }

    let return_on_idle = activated.is_some();
    let listeners = match activated {
        Some(listeners) => listeners,
        None => activation::bind_sockets(cli_sockets)?,
    };

    let agent_options = AgentOptions {
        piv: resolved.use_piv.then_some(piv_options),
        openpgp: resolved.use_openpgp.then_some(openpgp_options),
        pinentry_binary: opts.pinentry,
        connection_mode: resolved.connection_mode,
        idle_timeout: (!opts.idle_timeout.is_zero()).then_some(opts.idle_timeout),
        return_on_idle,
        pin_cache: pin_cache_strategy,
        gpg_version: opts.gpg_version,
    };

    runtime::run(listeners, agent_options).await?;

    Ok(())
}
