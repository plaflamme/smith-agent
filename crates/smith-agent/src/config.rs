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
    let requires_piv = enabled
        .iter()
        .copied()
        .find(|proto| proto.supported_applets().requires_piv());
    let requires_openpgp = enabled
        .iter()
        .copied()
        .find(|proto| proto.supported_applets().requires_openpgp());

    if let Some(proto) = requires_piv {
        if applet == AppletSelection::OpenPgp {
            return Err(format!(
                "{} protocol requires the PIV applet and cannot be used with --applet=openpgp.",
                proto.name()
            ));
        }
        if !presence.piv {
            return Err(format!(
                "{} protocol requires a PIV applet, but no PIV applet was found on the reader.",
                proto.name()
            ));
        }
    }
    if let Some(proto) = requires_openpgp {
        if applet == AppletSelection::Piv {
            return Err(format!(
                "{} protocol requires the OpenPGP applet and cannot be used with --applet=piv.",
                proto.name()
            ));
        }
        if !presence.openpgp {
            return Err(format!(
                "{} protocol requires an OpenPGP applet, but no OpenPGP applet was found on the reader.",
                proto.name()
            ));
        }
    }

    match applet {
        AppletSelection::Piv => presence.piv.then_some((true, false)).ok_or_else(|| {
            "PIV applet requested (--applet=piv), but no PIV applet was found on the reader."
                .to_owned()
        }),
        AppletSelection::OpenPgp => presence.openpgp.then_some((false, true)).ok_or_else(|| {
            "OpenPGP applet requested (--applet=openpgp), but no OpenPGP applet was found on the reader."
                .to_owned()
        }),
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
            let cand_piv = supports_piv && presence.piv;
            let cand_openpgp = supports_openpgp && presence.openpgp;
            if !cand_piv && !cand_openpgp {
                return Err("No PIV or OpenPGP applet found on the reader.".to_owned());
            }

            // Only probe keys when both applets are candidates and at least one is optional,
            // so we can stay in persistent mode when only one applet actually holds keys.
            if cand_piv && cand_openpgp && (requires_piv.is_none() || requires_openpgp.is_none()) {
                let use_piv = requires_piv.is_some() || probe_piv_keys();
                let use_openpgp = requires_openpgp.is_some() || probe_openpgp_keys();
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

    fn protos(items: &[Protocol]) -> BTreeSet<Protocol> {
        items.iter().copied().collect()
    }

    fn cfg(use_piv: bool, use_openpgp: bool, connection_mode: ConnectionMode) -> ResolvedConfig {
        ResolvedConfig {
            use_piv,
            use_openpgp,
            connection_mode,
        }
    }

    fn no_probe() -> bool {
        panic!("key probe should not be called");
    }

    #[test]
    fn resolve_explicit_and_single_applet_cases_skip_key_probing() {
        use AppletSelection::{Auto, Both, OpenPgp, Piv};
        use ConnectionMode::{Ephemeral, Persistent};
        use ConnectionSelection as Conn;
        use Protocol::{Age, Gpg, Ssh};

        let p = |piv, openpgp| AppletPresence { piv, openpgp };
        let cases: &[(_, _, &[Protocol], _, _)] = &[
            (
                Piv,
                Conn::Auto,
                &[Ssh],
                p(true, true),
                Some(cfg(true, false, Persistent)),
            ),
            (Piv, Conn::Auto, &[Ssh], p(false, true), None),
            (
                OpenPgp,
                Conn::Auto,
                &[Ssh],
                p(true, true),
                Some(cfg(false, true, Persistent)),
            ),
            (
                Both,
                Conn::Auto,
                &[Ssh],
                p(true, true),
                Some(cfg(true, true, Ephemeral)),
            ),
            (Both, Conn::Persistent, &[Ssh], p(true, true), None),
            (
                Auto,
                Conn::Auto,
                &[Ssh],
                p(true, false),
                Some(cfg(true, false, Persistent)),
            ),
            (Auto, Conn::Auto, &[Ssh], p(false, false), None),
            (Auto, Conn::Auto, &[], p(true, true), None),
            (Piv, Conn::Auto, &[Gpg], p(true, true), None),
            (
                Auto,
                Conn::Auto,
                &[Gpg],
                p(true, true),
                Some(cfg(false, true, Persistent)),
            ),
            (OpenPgp, Conn::Auto, &[Age], p(true, true), None),
            (
                Auto,
                Conn::Auto,
                &[Age],
                p(true, true),
                Some(cfg(true, false, Persistent)),
            ),
            (
                Auto,
                Conn::Auto,
                &[Age, Gpg],
                p(true, true),
                Some(cfg(true, true, Ephemeral)),
            ),
            (Auto, Conn::Persistent, &[Age, Gpg], p(true, true), None),
        ];

        for &(applet, conn, enabled, presence, expected) in cases {
            let res = resolve_config(applet, conn, &protos(enabled), presence, no_probe, no_probe);
            assert_eq!(res.ok(), expected);
        }
    }

    #[test]
    fn resolve_auto_disambiguates_only_optional_applets() {
        let both = AppletPresence {
            piv: true,
            openpgp: true,
        };
        let ssh = protos(&[Protocol::Ssh]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh,
                both,
                || true,
                || false
            ),
            Ok(cfg(true, false, ConnectionMode::Persistent))
        );
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh,
                both,
                || false,
                || false
            ),
            Ok(cfg(true, true, ConnectionMode::Ephemeral))
        );

        // SSH + GPG: OpenPGP required (never probed), only PIV probed.
        let ssh_gpg = protos(&[Protocol::Ssh, Protocol::Gpg]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh_gpg,
                both,
                || false,
                no_probe
            ),
            Ok(cfg(false, true, ConnectionMode::Persistent))
        );

        // SSH + Age: PIV required (never probed), only OpenPGP probed.
        let ssh_age = protos(&[Protocol::Ssh, Protocol::Age]);
        assert_eq!(
            resolve_config(
                AppletSelection::Auto,
                ConnectionSelection::Auto,
                &ssh_age,
                both,
                no_probe,
                || false
            ),
            Ok(cfg(true, false, ConnectionMode::Persistent))
        );
    }
}
