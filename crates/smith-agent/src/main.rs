mod activation;
mod cli;
mod config;
mod parse;
mod protocol;
mod runtime;

use std::collections::BTreeSet;

use clap::Parser;
use smith_core::PinCacheStrategy;

use crate::cli::{
    AppletSelection, Cli, PinCacheMode, harden_process_memory, resolve_pin_cache, resolve_piv_slots,
};
use crate::config::{probe_readers, resolve_config, select_readers};
use crate::protocol::Protocol;
use crate::runtime::{AgentOptions, OpenPgpOptions, PivOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = Cli::parse();

    tracing_subscriber::fmt()
        .with_max_level(opts.verbosity)
        .init();

    let pin_cache_strategy =
        resolve_pin_cache(opts.pin_cache, opts.pin_cache_ttl, opts.pin_cache_max_ttl)?;
    let piv_slots = resolve_piv_slots(opts.applet, opts.piv_slots.clone())?;
    if matches!(pin_cache_strategy, PinCacheStrategy::Memory { .. }) {
        harden_process_memory();
    }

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
        slots: piv_slots.clone(),
    };
    let openpgp_options = OpenPgpOptions {
        reader_filter: opts.reader.clone(),
        serial: opts.serial,
    };

    let probe = probe_readers(
        &readers,
        opts.applet,
        &enabled,
        &piv_options,
        &openpgp_options,
    );

    if let Some(serial) = opts.serial
        && !probe.piv.present
        && !probe.openpgp.present
    {
        return Err(format!("No PC/SC card found with serial {serial} (0x{serial:x}).").into());
    }

    if opts.applet == AppletSelection::Auto && !probe.piv.has_keys && !probe.openpgp.has_keys {
        tracing::warn!(
            readers = ?reader_names,
            "no usable keys found on matching readers; keeping available applets"
        );
    }

    let resolved = resolve_config(opts.applet, opts.connection, &enabled, probe)?;

    tracing::info!(
        readers = ?reader_names,
        reader_filter = ?opts.reader,
        serial = ?opts.serial,
        protocols = ?enabled,
        piv = resolved.use_piv,
        piv_slots = ?piv_slots,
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

    let exit_on_idle = activated.is_some();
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
        exit_on_idle,
        pin_cache: pin_cache_strategy,
        gpg_version: opts.gpg_version,
    };

    runtime::run(listeners, agent_options).await?;

    Ok(())
}
