use std::collections::BTreeSet;

use smith_core::{
    ConnectionMode,
    card::{
        OpenPgpCard, PivCard, PivSlot, ReaderProbe, default_piv_gpg_slots, default_piv_ssh_slots,
        probe_readers,
    },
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
) -> Result<Vec<ReaderProbe>, Box<dyn std::error::Error>> {
    let readers = probe_readers(filter)?;
    if readers.is_empty() {
        return Err("No PC/SC reader found.".into());
    }
    Ok(readers)
}

pub fn probe_presence(
    readers: &[ReaderProbe],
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

pub fn probe_piv_identities(
    piv_options: &PivOptions,
    enabled: &BTreeSet<Protocol>,
    slots: Option<&[PivSlot]>,
) -> bool {
    if enabled.contains(&Protocol::Gpg) {
        return PivCard::list_keys_ephemeral(&piv_options.card_filter(), slots).map_or_else(
            |err| {
                tracing::warn!("failed to probe PIV GPG keys: {err}");
                false
            },
            |keys| !keys.is_empty(),
        );
    }
    ssh_piv::probe_identities(&piv_options.card_filter(), slots).unwrap_or_else(|err| {
        tracing::warn!("failed to probe PIV identities: {err}");
        false
    })
}

/// Resolve the PIV slot set used to probe for existing PIV keys.
///
/// Combines the effective slot lists of all enabled protocols that use PIV
/// slots (`SSH` and `GPG`):
/// - `SSH`: explicit `--ssh-piv-slot` if given, otherwise `default_piv_ssh_slots()`
///   (which excludes `9D`).
/// - `GPG`: explicit `--gpg-piv-slot` if given, otherwise `default_piv_gpg_slots()`
///   (which includes `9D`).
///
/// For SSH-only setups without `--ssh-piv-slot` (or when neither SSH nor GPG is
/// enabled), returns `None` so probing uses `PivCard`'s built-in SSH defaults.
///
/// Probe slots never change which slots SSH exposes: SSH identities always come
/// from `PivCard`'s configured SSH slots, and GPG keys come from `PivGpgApplet`'s
/// configured GPG slots.
pub fn resolve_piv_probe_slots(
    enabled: &BTreeSet<Protocol>,
    ssh_slots: Option<&[PivSlot]>,
    gpg_slots: Option<&[PivSlot]>,
) -> Option<Vec<PivSlot>> {
    let ssh_enabled = enabled.contains(&Protocol::Ssh);
    let gpg_enabled = enabled.contains(&Protocol::Gpg);

    match (ssh_enabled, gpg_enabled) {
        (true, false) => ssh_slots.map(<[PivSlot]>::to_vec),
        (false, true) => Some(gpg_slots.map_or_else(default_piv_gpg_slots, <[PivSlot]>::to_vec)),
        (true, true) => {
            let mut merged = ssh_slots.map_or_else(default_piv_ssh_slots, <[PivSlot]>::to_vec);
            let gpg = gpg_slots.map_or_else(default_piv_gpg_slots, <[PivSlot]>::to_vec);
            for slot in gpg {
                if !merged.contains(&slot) {
                    merged.push(slot);
                }
            }
            Some(merged)
        }
        (false, false) => None,
    }
}

pub fn probe_openpgp_identities(
    openpgp_options: &OpenPgpOptions,
    enabled: &BTreeSet<Protocol>,
) -> bool {
    if enabled.contains(&Protocol::Gpg) {
        return OpenPgpCard::list_keys_ephemeral(
            &openpgp_options.card_filter(),
            &smith_gpg::GPG_OPENPGP_SLOTS,
        )
        .map_or_else(
            |err| {
                tracing::warn!("failed to probe OpenPGP GPG keys: {err}");
                false
            },
            |keys| !keys.is_empty(),
        );
    }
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
    use super::{AppletPresence, ResolvedConfig, resolve_config, resolve_piv_probe_slots};
    use crate::cli::{AppletSelection, ConnectionSelection};
    use crate::protocol::Protocol;
    use smith_core::ConnectionMode;
    use smith_core::card::{PivSlot, default_piv_gpg_slots};
    use std::collections::BTreeSet;

    fn protos(items: &[Protocol]) -> BTreeSet<Protocol> {
        items.iter().copied().collect()
    }

    fn presence(piv: bool, openpgp: bool) -> AppletPresence {
        AppletPresence { piv, openpgp }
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

        let p = presence;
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
            // GPG serves both applets, so explicit applet selection never probes.
            (
                Piv,
                Conn::Auto,
                &[Gpg],
                p(true, true),
                Some(cfg(true, false, Persistent)),
            ),
            (
                Piv,
                Conn::Auto,
                &[Gpg],
                p(true, false),
                Some(cfg(true, false, Persistent)),
            ),
            (
                OpenPgp,
                Conn::Auto,
                &[Gpg],
                p(true, true),
                Some(cfg(false, true, Persistent)),
            ),
            (
                Both,
                Conn::Auto,
                &[Gpg],
                p(true, true),
                Some(cfg(true, true, Ephemeral)),
            ),
            // GPG + age + PIV only stays persistent (age requires PIV, and no
            // OpenPGP applet is present to probe), also with an explicit
            // --connection=persistent.
            (
                Piv,
                Conn::Auto,
                &[Gpg, Age],
                p(true, false),
                Some(cfg(true, false, Persistent)),
            ),
            (
                Piv,
                Conn::Persistent,
                &[Gpg, Age],
                p(true, false),
                Some(cfg(true, false, Persistent)),
            ),
            // age rejects --applet=openpgp even when GPG is also enabled.
            (OpenPgp, Conn::Auto, &[Gpg, Age], p(true, true), None),
            (OpenPgp, Conn::Auto, &[Age], p(true, true), None),
            (
                Auto,
                Conn::Auto,
                &[Age],
                p(true, true),
                Some(cfg(true, false, Persistent)),
            ),
        ];

        for &(applet, conn, enabled, presence, expected) in cases {
            let res = resolve_config(applet, conn, &protos(enabled), presence, no_probe, no_probe);
            assert_eq!(res.ok(), expected);
        }
    }

    #[test]
    fn resolve_auto_probes_keys_when_applets_are_optional() {
        use AppletSelection::Auto;
        use ConnectionMode::{Ephemeral, Persistent};
        use ConnectionSelection;
        use Protocol::{Age, Gpg, Ssh};

        let both = presence(true, true);
        let ssh = protos(&[Ssh]);
        let gpg = protos(&[Gpg]);
        let ssh_gpg = protos(&[Ssh, Gpg]);
        let ssh_age = protos(&[Ssh, Age]);
        let age_gpg = protos(&[Age, Gpg]);

        let auto = |enabled: &BTreeSet<Protocol>, piv_keys: bool, openpgp_keys: bool| {
            resolve_config(
                Auto,
                ConnectionSelection::Auto,
                enabled,
                both,
                || piv_keys,
                || openpgp_keys,
            )
        };

        // GPG only: each applet is selected based on which one holds keys.
        assert_eq!(auto(&gpg, true, false), Ok(cfg(true, false, Persistent)));
        assert_eq!(auto(&gpg, false, true), Ok(cfg(false, true, Persistent)));
        // Both applets hold keys: both active in ephemeral mode.
        assert_eq!(auto(&gpg, true, true), Ok(cfg(true, true, Ephemeral)));
        // Neither holds keys: fall back to keeping both available applets.
        assert_eq!(auto(&gpg, false, false), Ok(cfg(true, true, Ephemeral)));

        // SSH only: unchanged disambiguation behaviour.
        assert_eq!(auto(&ssh, true, false), Ok(cfg(true, false, Persistent)));
        assert_eq!(auto(&ssh, false, false), Ok(cfg(true, true, Ephemeral)));

        // SSH + GPG: both applets are optional and probed.
        assert_eq!(
            auto(&ssh_gpg, true, false),
            Ok(cfg(true, false, Persistent))
        );
        assert_eq!(
            auto(&ssh_gpg, false, true),
            Ok(cfg(false, true, Persistent))
        );
        assert_eq!(auto(&ssh_gpg, true, true), Ok(cfg(true, true, Ephemeral)));

        // SSH + Age: PIV is required (never probed), only OpenPGP probed.
        assert_eq!(
            resolve_config(
                Auto,
                ConnectionSelection::Auto,
                &ssh_age,
                both,
                no_probe,
                || false
            ),
            Ok(cfg(true, false, Persistent))
        );

        // Age + GPG: PIV required, OpenPGP probed.
        assert_eq!(auto(&age_gpg, true, true), Ok(cfg(true, true, Ephemeral)));
        // Persistent mode rejects both applets being active.
        assert!(
            resolve_config(
                Auto,
                ConnectionSelection::Persistent,
                &age_gpg,
                both,
                || true,
                || true
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_piv_probe_slots_covers_gpg_discovery_slots() {
        use Protocol::{Age, Gpg, Ssh};

        let ssh_only = vec![PivSlot::Authentication];
        let gpg_only = vec![PivSlot::Signature, PivSlot::KeyManagement];

        // SSH-only: honors --ssh-piv-slot, ignores --gpg-piv-slot, defaults to None (SSH defaults).
        assert_eq!(
            resolve_piv_probe_slots(&protos(&[Ssh]), Some(&ssh_only), Some(&gpg_only)),
            Some(ssh_only.clone())
        );
        assert_eq!(
            resolve_piv_probe_slots(&protos(&[Ssh]), None, Some(&gpg_only)),
            None
        );

        // GPG-only (with or without age): honors --gpg-piv-slot, defaults to GPG slots (incl. 9D).
        assert_eq!(
            resolve_piv_probe_slots(&protos(&[Gpg]), Some(&ssh_only), Some(&gpg_only)),
            Some(gpg_only.clone())
        );
        for enabled in [&[Gpg][..], &[Gpg, Age][..]] {
            let slots = resolve_piv_probe_slots(&protos(enabled), None, None)
                .expect("GPG default probe slots");
            assert_eq!(slots, default_piv_gpg_slots());
            assert!(slots.contains(&PivSlot::KeyManagement));
        }

        // SSH + GPG: probes the deduplicated union of both protocols' effective slot sets.
        assert_eq!(
            resolve_piv_probe_slots(&protos(&[Ssh, Gpg]), Some(&ssh_only), Some(&gpg_only)),
            Some(vec![
                PivSlot::Authentication,
                PivSlot::Signature,
                PivSlot::KeyManagement,
            ])
        );
        let merged_defaults =
            resolve_piv_probe_slots(&protos(&[Ssh, Gpg]), None, None).expect("merged defaults");
        assert!(merged_defaults.contains(&PivSlot::Authentication));
        assert!(merged_defaults.contains(&PivSlot::KeyManagement));

        // Neither SSH nor GPG enabled.
        assert_eq!(resolve_piv_probe_slots(&protos(&[]), None, None), None);
        assert_eq!(resolve_piv_probe_slots(&protos(&[Age]), None, None), None);
    }
}
