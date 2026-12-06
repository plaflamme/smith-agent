use std::collections::BTreeSet;

use smith_core::{
    ConnectionMode,
    card::{OpenPgpCard, PivCard},
};
use smith_gpg::GPG_OPENPGP_SLOTS;
use smith_ssh::{openpgp as ssh_openpgp, piv as ssh_piv};

use crate::cli::{AppletSelection, ConnectionSelection};
use crate::protocol::Protocol;
use crate::runtime::{OpenPgpOptions, PivOptions};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppletProbe {
    pub present: bool,
    pub has_keys: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReaderProbe {
    pub piv: AppletProbe,
    pub openpgp: AppletProbe,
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

pub fn probe_readers(
    readers: &[keyroost_transport::ReaderProbe],
    applet: AppletSelection,
    enabled: &BTreeSet<Protocol>,
    piv_options: &PivOptions,
    openpgp_options: &OpenPgpOptions,
) -> ReaderProbe {
    let supports_piv = enabled.iter().any(|proto| proto.supported_applets().piv);
    let supports_openpgp = enabled
        .iter()
        .any(|proto| proto.supported_applets().openpgp);
    let mut has_piv = readers.iter().any(|reader| reader.has_piv);
    let mut has_openpgp = readers.iter().any(|reader| reader.has_openpgp);

    let piv_filter = piv_options.card_filter();
    let openpgp_filter = openpgp_options.card_filter();

    if piv_options.serial.is_some() {
        has_piv = has_piv
            && PivCard::probe_card_matching(&piv_filter).unwrap_or_else(|err| {
                tracing::warn!("failed to probe PIV card serial: {err}");
                false
            });
    }
    if openpgp_options.serial.is_some() {
        has_openpgp = has_openpgp
            && OpenPgpCard::probe_card_matching(&openpgp_filter).unwrap_or_else(|err| {
                tracing::warn!("failed to probe OpenPGP card serial: {err}");
                false
            });
    }

    let piv_has_keys = supports_piv
        && has_piv
        && applet != AppletSelection::OpenPgp
        && ssh_piv::probe_identities(&piv_filter, piv_options.slots.as_deref()).unwrap_or_else(
            |err| {
                tracing::warn!("failed to probe PIV identities: {err}");
                false
            },
        );

    let openpgp_has_keys = supports_openpgp
        && has_openpgp
        && applet != AppletSelection::Piv
        && if enabled.contains(&Protocol::Gpg) {
            OpenPgpCard::probe_keys(&openpgp_filter, &GPG_OPENPGP_SLOTS)
                .map_err(|err| err.to_string())
        } else {
            ssh_openpgp::probe_identities(&openpgp_filter).map_err(|err| err.to_string())
        }
        .unwrap_or_else(|err| {
            tracing::warn!("failed to probe OpenPGP keys: {err}");
            false
        });

    ReaderProbe {
        piv: AppletProbe {
            present: has_piv,
            has_keys: piv_has_keys,
        },
        openpgp: AppletProbe {
            present: has_openpgp,
            has_keys: openpgp_has_keys,
        },
    }
}

fn resolve_applets(
    applet: AppletSelection,
    enabled: &BTreeSet<Protocol>,
    probe: ReaderProbe,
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
            if !probe.piv.present {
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
            if !probe.openpgp.present {
                return Err(
                    "OpenPGP applet requested (--applet=openpgp), but no OpenPGP applet was found on the reader."
                        .to_owned(),
                );
            }
            Ok((false, true))
        }
        AppletSelection::Both => match (probe.piv.present, probe.openpgp.present) {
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
                && !probe.piv.present
            {
                return Err(format!(
                    "{} protocol requires a PIV applet, but no PIV applet was found on the reader.",
                    proto.name()
                ));
            }
            if let Some(proto) = requires_openpgp_proto
                && !probe.openpgp.present
            {
                return Err(format!(
                    "{} protocol requires an OpenPGP applet, but no OpenPGP applet was found on the reader.",
                    proto.name()
                ));
            }

            let use_piv = requires_piv_proto.is_some()
                || (supports_piv && probe.piv.present && probe.piv.has_keys);
            let use_openpgp = requires_openpgp_proto.is_some()
                || (supports_openpgp && probe.openpgp.present && probe.openpgp.has_keys);

            if use_piv || use_openpgp {
                Ok((use_piv, use_openpgp))
            } else {
                let fallback_piv = supports_piv && probe.piv.present;
                let fallback_openpgp = supports_openpgp && probe.openpgp.present;
                if !fallback_piv && !fallback_openpgp {
                    return Err("No PIV or OpenPGP applet found on the reader.".to_owned());
                }
                Ok((fallback_piv, fallback_openpgp))
            }
        }
    }
}

pub fn resolve_config(
    applet: AppletSelection,
    connection: ConnectionSelection,
    enabled: &BTreeSet<Protocol>,
    probe: ReaderProbe,
) -> Result<ResolvedConfig, String> {
    if enabled.is_empty() {
        return Err(format!(
            "At least one protocol ({}) must be enabled.",
            Protocol::supported_names()
        ));
    }

    let (use_piv, use_openpgp) = resolve_applets(applet, enabled, probe)?;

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
    use super::{AppletProbe, ReaderProbe, ResolvedConfig, resolve_config};
    use crate::cli::{AppletSelection, ConnectionSelection};
    use crate::protocol::Protocol;
    use smith_core::ConnectionMode;
    use std::collections::BTreeSet;

    fn protocols(items: &[Protocol]) -> BTreeSet<Protocol> {
        items.iter().copied().collect()
    }

    #[expect(clippy::fn_params_excessive_bools)]
    fn reader_probe(
        has_piv: bool,
        has_openpgp: bool,
        piv_has_keys: bool,
        openpgp_has_keys: bool,
    ) -> ReaderProbe {
        ReaderProbe {
            piv: AppletProbe {
                present: has_piv,
                has_keys: piv_has_keys,
            },
            openpgp: AppletProbe {
                present: has_openpgp,
                has_keys: openpgp_has_keys,
            },
        }
    }

    #[expect(clippy::fn_params_excessive_bools)]
    fn resolve_ssh_only(
        applet: AppletSelection,
        connection: ConnectionSelection,
        has_piv: bool,
        has_openpgp: bool,
        piv_has_keys: bool,
        openpgp_has_keys: bool,
    ) -> Result<ResolvedConfig, String> {
        resolve_config(
            applet,
            connection,
            &protocols(&[Protocol::Ssh]),
            reader_probe(has_piv, has_openpgp, piv_has_keys, openpgp_has_keys),
        )
    }

    #[test]
    fn explicit_applet_selections() {
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                true,
                true,
                false,
                true
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert!(
            resolve_ssh_only(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                false,
                true,
                false,
                true
            )
            .is_err()
        );

        assert_eq!(
            resolve_ssh_only(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                true,
                true,
                true,
                false
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert!(
            resolve_ssh_only(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                true,
                false,
                true,
                false
            )
            .is_err()
        );

        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Both,
                ConnectionSelection::Auto,
                true,
                true,
                false,
                false
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        assert!(
            resolve_ssh_only(
                AppletSelection::Both,
                ConnectionSelection::Persistent,
                true,
                true,
                true,
                true
            )
            .is_err()
        );
        assert!(
            resolve_ssh_only(
                AppletSelection::Both,
                ConnectionSelection::Auto,
                true,
                false,
                true,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn auto_applet_selection_for_ssh() {
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                true,
                true,
                true,
                false
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                true,
                true,
                false,
                true
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                true,
                true,
                true,
                true
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        assert!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Persistent,
                true,
                true,
                true,
                true
            )
            .is_err()
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                true,
                true,
                false,
                false
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );
        assert_eq!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                true,
                false,
                false,
                false
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );
        assert!(
            resolve_ssh_only(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                false,
                false,
                false,
                false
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
            reader_probe(true, true, true, true),
        )
        .unwrap_err();
        assert!(err.contains("ssh") && err.contains("gpg") && err.contains("age"));
    }

    #[test]
    fn resolve_config_protocol_combinations() {
        let gpg_only = protocols(&[Protocol::Gpg]);
        assert!(
            resolve_config(
                AppletSelection::Piv,
                ConnectionSelection::Auto,
                &gpg_only,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &gpg_only,
                reader_probe(true, true, true, true),
            ),
            Ok(ResolvedConfig {
                use_piv: false,
                use_openpgp: true,
                connection_mode: ConnectionMode::Persistent,
            })
        );

        let ssh_gpg = protocols(&[Protocol::Ssh, Protocol::Gpg]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh_gpg,
                reader_probe(true, true, false, true),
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
                reader_probe(true, true, true, true),
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: true,
                connection_mode: ConnectionMode::Ephemeral,
            })
        );

        let age_only = protocols(&[Protocol::Age]);
        assert!(
            resolve_config(
                AppletSelection::OpenPgp,
                ConnectionSelection::Auto,
                &age_only,
                reader_probe(true, true, true, true),
            )
            .is_err()
        );
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &age_only,
                reader_probe(true, true, true, true),
            ),
            Ok(ResolvedConfig {
                use_piv: true,
                use_openpgp: false,
                connection_mode: ConnectionMode::Persistent,
            })
        );

        let age_gpg = protocols(&[Protocol::Age, Protocol::Gpg]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &age_gpg,
                reader_probe(true, true, false, false),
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
                reader_probe(true, true, true, true),
            )
            .is_err()
        );
    }
}
