use std::collections::BTreeSet;

use smith_core::{
    ConnectionMode,
    card::{OpenPgpCard, PivCard},
};
use smith_ssh::{openpgp as ssh_openpgp, piv as ssh_piv};

use crate::cli::{AppletSelection, ConnectionSelection};
use crate::protocol::Protocol;
use crate::runtime::{OpenPgpOptions, PivOptions};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppletPresence {
    pub piv: bool,
    pub openpgp: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedConfig {
    pub use_piv: bool,
    pub use_openpgp: bool,
    pub connection_mode: ConnectionMode,
}

pub fn select_readers(
    filter: Option<&str>,
) -> Result<Vec<keyroost_transport::ReaderProbe>, Box<dyn std::error::Error>> {
    let filter_lower = filter.map(str::to_lowercase);
    let readers: Vec<_> = keyroost_transport::probe_readers()?
        .into_iter()
        .filter(|reader| reader.has_piv || reader.has_openpgp)
        .filter(|reader| match &filter_lower {
            Some(name) => reader.reader_name.to_lowercase().contains(name),
            None => true,
        })
        .collect();
    if readers.is_empty() {
        return Err("No PC/SC reader found.".into());
    }
    Ok(readers)
}

pub fn probe_presence(
    readers: &[keyroost_transport::ReaderProbe],
    piv_options: &PivOptions,
    openpgp_options: &OpenPgpOptions,
) -> AppletPresence {
    let mut piv = readers.iter().any(|reader| reader.has_piv);
    let mut openpgp = readers.iter().any(|reader| reader.has_openpgp);

    if piv && piv_options.serial.is_some() {
        piv = PivCard::probe_card_matching(&piv_options.card_filter()).unwrap_or_else(|err| {
            tracing::warn!("failed to probe PIV card serial: {err}");
            false
        });
    }
    if openpgp && openpgp_options.serial.is_some() {
        openpgp = OpenPgpCard::probe_card_matching(&openpgp_options.card_filter()).unwrap_or_else(
            |err| {
                tracing::warn!("failed to probe OpenPGP card serial: {err}");
                false
            },
        );
    }

    AppletPresence { piv, openpgp }
}

pub fn probe_piv_identities(piv_options: &PivOptions) -> bool {
    ssh_piv::probe_identities(&piv_options.card_filter(), piv_options.slots.as_deref())
        .unwrap_or_else(|err| {
            tracing::warn!("failed to probe PIV identities: {err}");
            false
        })
}

pub fn probe_openpgp_identities(openpgp_options: &OpenPgpOptions) -> bool {
    ssh_openpgp::probe_identities(&openpgp_options.card_filter()).unwrap_or_else(|err| {
        tracing::warn!("failed to probe OpenPGP identities: {err}");
        false
    })
}

fn resolve_applets(
    applet: AppletSelection,
    enabled: &BTreeSet<Protocol>,
    presence: AppletPresence,
    probe_piv_keys: impl FnOnce() -> bool,
    probe_openpgp_keys: impl FnOnce() -> bool,
) -> Result<(bool, bool), String> {
    let supports_piv = enabled.iter().any(|proto| proto.supported_applets().piv);
    let supports_openpgp = enabled
        .iter()
        .any(|proto| proto.supported_applets().openpgp);
    let requires_piv_proto = enabled
        .iter()
        .copied()
        .find(|proto| proto.supported_applets().requires_piv());
    let requires_openpgp_proto = enabled
        .iter()
        .copied()
        .find(|proto| proto.supported_applets().requires_openpgp());

    match applet {
        AppletSelection::Piv => {
            if let Some(proto) = requires_openpgp_proto {
                return Err(format!(
                    "{} protocol requires the OpenPGP applet and cannot be used with --applet=piv.",
                    proto.name()
                ));
            }
            if !presence.piv {
                return Err(
                    "PIV applet requested (--applet=piv), but no PIV applet was found on the reader."
                        .to_owned(),
                );
            }
            Ok((true, false))
        }
        AppletSelection::OpenPgp => {
            if let Some(proto) = requires_piv_proto {
                return Err(format!(
                    "{} protocol requires the PIV applet and cannot be used with --applet=openpgp.",
                    proto.name()
                ));
            }
            if !presence.openpgp {
                return Err(
                    "OpenPGP applet requested (--applet=openpgp), but no OpenPGP applet was found on the reader."
                        .to_owned(),
                );
            }
            Ok((false, true))
        }
        AppletSelection::Both => match (presence.piv, presence.openpgp) {
            (true, true) => Ok((true, true)),
            (false, false) => Err(
                "Both applets requested (--applet=both), but neither PIV nor OpenPGP applet was found on the reader."
                    .to_owned(),
            ),
            (false, true) => Err(
                "Both applets requested (--applet=both), but no PIV applet was found on the reader."
                    .to_owned(),
            ),
            (true, false) => Err(
                "Both applets requested (--applet=both), but no OpenPGP applet was found on the reader."
                    .to_owned(),
            ),
        },
        AppletSelection::Auto => {
            if let Some(proto) = requires_piv_proto
                && !presence.piv
            {
                return Err(format!(
                    "{} protocol requires a PIV applet, but no PIV applet was found on the reader.",
                    proto.name()
                ));
            }
            if let Some(proto) = requires_openpgp_proto
                && !presence.openpgp
            {
                return Err(format!(
                    "{} protocol requires an OpenPGP applet, but no OpenPGP applet was found on the reader.",
                    proto.name()
                ));
            }

            let cand_piv = supports_piv && presence.piv;
            let cand_openpgp = supports_openpgp && presence.openpgp;
            if !cand_piv && !cand_openpgp {
                return Err("No PIV or OpenPGP applet found on the reader.".to_owned());
            }

            // Only probe keys when both applets are candidates and at least one is optional,
            // so we can stay in persistent mode when only one applet actually holds keys.
            if cand_piv
                && cand_openpgp
                && (requires_piv_proto.is_none() || requires_openpgp_proto.is_none())
            {
                let use_piv = requires_piv_proto.is_some() || probe_piv_keys();
                let use_openpgp = requires_openpgp_proto.is_some() || probe_openpgp_keys();
                if use_piv || use_openpgp {
                    return Ok((use_piv, use_openpgp));
                }
                tracing::warn!("no usable keys found on matching readers; keeping available applets");
            }

            Ok((cand_piv, cand_openpgp))
        }
    }
}

pub fn resolve_config(
    applet: AppletSelection,
    connection: ConnectionSelection,
    enabled: &BTreeSet<Protocol>,
    presence: AppletPresence,
    probe_piv_keys: impl FnOnce() -> bool,
    probe_openpgp_keys: impl FnOnce() -> bool,
) -> Result<ResolvedConfig, String> {
    if enabled.is_empty() {
        return Err(format!(
            "At least one protocol ({}) must be enabled.",
            Protocol::supported_names()
        ));
    }

    let (use_piv, use_openpgp) = resolve_applets(
        applet,
        enabled,
        presence,
        probe_piv_keys,
        probe_openpgp_keys,
    )?;

    let both_active = use_piv && use_openpgp;
    let connection_mode = match connection {
        ConnectionSelection::Auto => {
            if both_active {
                ConnectionMode::Ephemeral
            } else {
                ConnectionMode::Persistent
            }
        }
        ConnectionSelection::Persistent => {
            if both_active {
                return Err(
                    "Persistent connection (--connection=persistent) cannot be used when both PIV and OpenPGP applets are active because switching between applets resets on-card PIN verification. Use --applet=piv, --applet=openpgp, or --connection=ephemeral."
                        .to_owned(),
                );
            }
            ConnectionMode::Persistent
        }
        ConnectionSelection::Ephemeral => ConnectionMode::Ephemeral,
    };

    Ok(ResolvedConfig {
        use_piv,
        use_openpgp,
        connection_mode,
    })
}

#[cfg(test)]
mod tests {
    use super::{AppletPresence, ResolvedConfig, resolve_config};
    use crate::cli::{AppletSelection, ConnectionSelection};
    use crate::protocol::Protocol;
    use smith_core::ConnectionMode;
    use std::collections::BTreeSet;

    fn protocols(items: &[Protocol]) -> BTreeSet<Protocol> {
        items.iter().copied().collect()
    }

    fn presence(piv: bool, openpgp: bool) -> AppletPresence {
        AppletPresence { piv, openpgp }
    }

    fn unexpected_probe() -> bool {
        panic!("key probe should not be called when disambiguation is unnecessary");
    }

    #[test]
    fn explicit_applet_selections_skip_key_probing() {
        let ssh = protocols(&[Protocol::Ssh]);
        assert_eq!(
            resolve_config(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert!(
            resolve_config(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                &ssh,
                presence(false, true),
                unexpected_probe,
                unexpected_probe,
            )
            .is_err()
        );

        assert_eq!(
            resolve_config(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert!(
            resolve_config(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, false),
                unexpected_probe,
                unexpected_probe,
            )
            .is_err()
        );

        assert_eq!(
            resolve_config(
                AppletSelection::Both,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        assert!(
            resolve_config(
                AppletSelection::Both,
                ConnectionSelection::Persistent,
                &ssh,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            )
            .is_err()
        );
        assert!(
            resolve_config(
                AppletSelection::Both,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, false),
                unexpected_probe,
                unexpected_probe,
            )
            .is_err()
        );
    }

    #[test]
    fn auto_applet_selection_for_ssh() {
        let ssh = protocols(&[Protocol::Ssh]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, true),
                || true,
                || false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, true),
                || false,
                || true,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, true),
                || true,
                || true,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        assert!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Persistent,
                &ssh,
                presence(true, true),
                || true,
                || true,
            )
            .is_err()
        );
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, true),
                || false,
                || false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        // Single present applet: skips key probing completely.
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh,
                presence(true, false),
                unexpected_probe,
                unexpected_probe,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh,
                presence(false, false),
                unexpected_probe,
                unexpected_probe,
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_config_errors_when_no_protocol_enabled() {
        let err = resolve_config(
            AppletSelection::Auto,
            ConnectionSelection::Auto,
            &BTreeSet::new(),
            presence(true, true),
            unexpected_probe,
            unexpected_probe,
        )
        .unwrap_err();
        assert!(err.contains("ssh") && err.contains("gpg") && err.contains("age"));
    }

    #[test]
    fn resolve_config_gpg_combinations_only_probe_optional_applets() {
        let gpg_only = protocols(&[Protocol::Gpg]);
        assert!(
            resolve_config(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                &gpg_only,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            )
            .is_err()
        );
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &gpg_only,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );

        // SSH + GPG: OpenPGP is required (never probed); only PIV is probed.
        let ssh_gpg = protocols(&[Protocol::Ssh, Protocol::Gpg]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh_gpg,
                presence(true, true),
                || false,
                unexpected_probe,
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh_gpg,
                presence(true, true),
                || true,
                unexpected_probe,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
    }

    #[test]
    fn resolve_config_age_combinations_only_probe_optional_applets() {
        // Age-only: PIV is required, OpenPGP unsupported -> zero key probing.
        let age_only = protocols(&[Protocol::Age]);
        assert!(
            resolve_config(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                &age_only,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            )
            .is_err()
        );
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &age_only,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );

        // SSH + Age: PIV is required (never probed); only OpenPGP is probed.
        let ssh_age = protocols(&[Protocol::Ssh, Protocol::Age]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh_age,
                presence(true, true),
                unexpected_probe,
                || false,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );

        // Age + GPG: both applets required -> zero key probing.
        let age_gpg = protocols(&[Protocol::Age, Protocol::Gpg]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &age_gpg,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        assert!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Persistent,
                &age_gpg,
                presence(true, true),
                unexpected_probe,
                unexpected_probe,
            )
            .is_err()
        );
    }
}
