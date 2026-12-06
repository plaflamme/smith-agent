use std::sync::Arc;

use smith_age::AgeAgent;
use smith_core::{AgentContext, ProtocolAgent};
use smith_gpg::GpgAgent;
use smith_ssh::{
    SshAgent,
    backend::{CachedSshBackend, SshBackend},
};

use crate::runtime::AgentOptions;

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
            Self::Ssh => AppletSupport {
                piv: true,
                openpgp: true,
            },
            Self::Gpg => AppletSupport {
                piv: false,
                openpgp: true,
            },
            Self::Age => AppletSupport {
                piv: true,
                openpgp: false,
            },
        }
    }

    pub fn validate_options(self, options: &AgentOptions) -> Result<(), std::io::Error> {
        let support = self.supported_applets();
        if support.requires_piv() && options.piv.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} protocol requires PIV options", self.name()),
            ));
        }
        if support.requires_openpgp() && options.openpgp.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} protocol requires OpenPGP options", self.name()),
            ));
        }
        Ok(())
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
                    ctx.idle_tracker.clone(),
                    Arc::clone(&ctx.pin_provider),
                )))
            }
            Self::Gpg => {
                let Some(openpgp) = ctx.openpgp.clone() else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "gpg protocol requires OpenPGP options",
                    ));
                };
                Ok(Arc::new(GpgAgent::new(
                    openpgp,
                    ctx.idle_tracker.clone(),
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
                Ok(Arc::new(AgeAgent::from_piv(piv, ctx.idle_tracker.clone())))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AppletSupport, Protocol};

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
