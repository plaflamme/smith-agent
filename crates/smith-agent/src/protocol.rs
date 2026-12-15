use std::sync::Arc;

use smith_age::AgeAgent;
use smith_core::{AgentContext, ProtocolAgent};
use smith_gpg::{
    GpgAgent, PivGpgApplet,
    backend::{CachedGpgBackend, GpgBackend},
};
use smith_ssh::{
    SshAgent,
    backend::{CachedSshBackend, SshBackend},
};

/// Default GPG agent version reported for `GETINFO version` and `SCD GETINFO version`.
pub const DEFAULT_GPG_VERSION: &str = smith_gpg::DEFAULT_AGENT_VERSION;

/// Smart-card applets supported by a [`Protocol`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppletSupport {
    pub piv: bool,
    pub openpgp: bool,
}

impl AppletSupport {
    pub const fn requires_piv(self) -> bool {
        self.piv && !self.openpgp
    }

    pub const fn requires_openpgp(self) -> bool {
        self.openpgp && !self.piv
    }
}

/// Supported agent protocols served by `smithd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    Ssh,
    Gpg,
    Age,
}

impl Protocol {
    pub const ALL: &[Self] = &[Self::Ssh, Self::Gpg, Self::Age];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Gpg => "gpg",
            Self::Age => "age",
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|proto| proto.name().eq_ignore_ascii_case(name))
    }

    pub fn supported_names() -> String {
        Self::ALL
            .iter()
            .map(|proto| proto.name())
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub const fn supported_applets(self) -> AppletSupport {
        match self {
            Self::Ssh | Self::Gpg => AppletSupport {
                piv: true,
                openpgp: true,
            },
            Self::Age => AppletSupport {
                piv: true,
                openpgp: false,
            },
        }
    }

    pub fn build(
        self,
        ctx: &AgentContext,
        socket_name: Option<String>,
    ) -> Result<Arc<dyn ProtocolAgent>, std::io::Error> {
        match self {
            Self::Ssh => {
                let mut backends: Vec<Arc<dyn SshBackend>> = Vec::new();
                if let Some(piv) = ctx.piv.clone() {
                    backends.push(Arc::new(CachedSshBackend::new(piv)));
                }
                if let Some(openpgp) = ctx.openpgp.clone() {
                    backends.push(Arc::new(CachedSshBackend::new(openpgp)));
                }
                Ok(Arc::new(SshAgent::new(
                    backends,
                    Arc::clone(&ctx.pin_provider),
                )))
            }
            Self::Gpg => {
                let mut backends: Vec<Arc<dyn GpgBackend>> = Vec::new();
                if let Some(piv) = ctx.piv.clone() {
                    backends.push(Arc::new(CachedGpgBackend::new(PivGpgApplet::new(
                        piv,
                        ctx.gpg_piv_slots.clone(),
                    ))));
                }
                if let Some(openpgp) = ctx.openpgp.clone() {
                    backends.push(Arc::new(CachedGpgBackend::new(openpgp)));
                }
                if backends.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "gpg protocol requires PIV or OpenPGP options",
                    ));
                }
                Ok(Arc::new(GpgAgent::new(
                    backends,
                    Arc::clone(&ctx.pin_provider),
                    socket_name,
                    ctx.gpg_version.clone(),
                )))
            }
            Self::Age => {
                let Some(piv) = ctx.piv.clone() else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "age protocol requires PIV options",
                    ));
                };
                Ok(Arc::new(AgeAgent::from_piv(piv)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use smith_core::{
        AgentContext, ConnectionMode,
        card::{CardFilter, OpenPgpCard, PivCard},
        pinentry::{PinProvider, PinRequest, PinVerifyResult},
    };

    use super::{AppletSupport, DEFAULT_GPG_VERSION, Protocol};

    /// PIN provider that never serves a PIN; `Protocol::build` never prompts.
    struct UnavailablePin;

    impl PinProvider for UnavailablePin {
        fn verify_pin(
            &self,
            _request: PinRequest,
            _verify: &mut dyn FnMut(&[u8]) -> Result<PinVerifyResult, smith_core::Error>,
        ) -> Result<bool, smith_core::Error> {
            Err(smith_core::Error::Pinentry(
                "pinentry is unavailable in tests".to_owned(),
            ))
        }
    }

    fn context(piv: bool, openpgp: bool) -> AgentContext {
        let pin_provider: Arc<dyn PinProvider> = Arc::new(UnavailablePin);
        AgentContext {
            piv: piv.then(|| {
                PivCard::new(
                    CardFilter::default(),
                    None,
                    Arc::clone(&pin_provider),
                    ConnectionMode::Persistent,
                )
            }),
            openpgp: openpgp.then(|| {
                OpenPgpCard::new(
                    CardFilter::default(),
                    Arc::clone(&pin_provider),
                    ConnectionMode::Persistent,
                )
            }),
            pin_provider,
            gpg_version: DEFAULT_GPG_VERSION.to_owned(),
            gpg_piv_slots: None,
        }
    }

    #[test]
    fn protocol_gpg_supports_piv_and_openpgp() {
        let support = Protocol::Gpg.supported_applets();
        assert_eq!(
            support,
            AppletSupport {
                piv: true,
                openpgp: true,
            }
        );
        assert!(!support.requires_piv());
        assert!(!support.requires_openpgp());
        // The SSH protocol exposes the same applet pair.
        assert_eq!(support, Protocol::Ssh.supported_applets());
    }

    #[test]
    fn protocol_gpg_build_attaches_configured_backends() {
        // OpenPGP only.
        assert!(Protocol::Gpg.build(&context(false, true), None).is_ok());
        // PIV only.
        assert!(Protocol::Gpg.build(&context(true, false), None).is_ok());
        // Both applets.
        assert!(
            Protocol::Gpg
                .build(&context(true, true), Some("gpg".into()))
                .is_ok()
        );
        // Neither applet configured.
        let err = Protocol::Gpg
            .build(&context(false, false), None)
            .err()
            .expect("build without applets must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn protocol_age_metadata_and_applets() {
        assert_eq!(
            Protocol::ALL,
            &[Protocol::Ssh, Protocol::Gpg, Protocol::Age]
        );
        assert_eq!(Protocol::Age.name(), "age");
        assert_eq!(Protocol::from_name("age"), Some(Protocol::Age));
        assert_eq!(Protocol::from_name("AGE"), Some(Protocol::Age));

        let support = Protocol::Age.supported_applets();
        assert_eq!(
            support,
            AppletSupport {
                piv: true,
                openpgp: false,
            }
        );
        assert!(support.requires_piv());
        assert!(!support.requires_openpgp());
    }
}
