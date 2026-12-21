//! `OpenSSH` `session-bind@openssh.com` agent protocol extension.
//!
//! Tracks cryptographically verified SSH transport session bindings per agent
//! connection, following `OpenSSH` `PROTOCOL.agent` section 1.

use std::{fmt, num::NonZeroUsize};

use smith_core::pinentry::{PromptOrigin, SshForwarding, SshSignKind};
use ssh_agent_lib::{
    proto::{PublicCredential, extension::SessionBind},
    ssh_encoding::{Decode, Decoder},
    ssh_key::{HashAlg, public::KeyData},
};

/// SSH message type for `SSH_MSG_USERAUTH_REQUEST` (RFC 4252 §5).
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
/// Standard SSH connection service name (RFC 4252 §5).
const SSH_CONNECTION_SERVICE: &[u8] = b"ssh-connection";
/// Standard public-key userauth method (RFC 4252 §7).
const USERAUTH_METHOD_PUBLICKEY: &[u8] = b"publickey";
/// OpenSSH host-bound public-key userauth method (`PROTOCOL` §2.7).
const USERAUTH_METHOD_PUBLICKEY_HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

/// Maximum number of session bindings permitted on a single agent connection
/// (matches `OpenSSH`'s `AGENT_MAX_SESSION_IDS`).
pub(crate) const MAX_SESSION_BINDINGS: usize = 16;

/// A single verified SSH transport session binding on an agent connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionBinding {
    /// Remote server host public key.
    pub(crate) host_key: KeyData,
    /// SSH transport session identifier (exchange hash `H` from initial KEX).
    pub(crate) session_id: Vec<u8>,
    /// Whether this binding is for agent forwarding (`true`) or user
    /// authentication (`false`).
    pub(crate) is_forwarding: bool,
}

impl SessionBinding {
    /// Human-readable description of the bound host key (`<alg> <SHA256-fp>`).
    pub(crate) fn host_key_summary(&self) -> String {
        format!(
            "{} {}",
            self.host_key.algorithm(),
            self.host_key.fingerprint(HashAlg::Sha256)
        )
    }
}

/// Errors returned when validating or recording a `session-bind@openssh.com`
/// extension request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionBindError {
    /// Extension payload failed to decode or contained trailing bytes.
    InvalidPayload(String),
    /// The `session_id` field was empty.
    EmptySessionId,
    /// The server host key signature over `session_id` failed verification.
    InvalidSignature,
    /// Re-binding an existing `session_id` with a different host key.
    HostKeyMismatch,
    /// Attempting to downgrade a forwarding binding back to authentication.
    ForwardingDowngrade,
    /// Attempting to bind a new `session_id` after a non-forwarding binding.
    NotForwarding,
    /// Connection already reached [`MAX_SESSION_BINDINGS`].
    TooManyBindings,
}

impl fmt::Display for SessionBindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayload(msg) => write!(f, "invalid session-bind payload: {msg}"),
            Self::EmptySessionId => write!(f, "session-bind session_id must not be empty"),
            Self::InvalidSignature => {
                write!(f, "session-bind hostkey signature verification failed")
            }
            Self::HostKeyMismatch => {
                write!(f, "session-bind hostkey does not match existing binding")
            }
            Self::ForwardingDowngrade => {
                write!(f, "cannot downgrade forwarding session binding to auth")
            }
            Self::NotForwarding => {
                write!(
                    f,
                    "cannot bind additional session on non-forwarding connection"
                )
            }
            Self::TooManyBindings => {
                write!(
                    f,
                    "exceeded maximum of {MAX_SESSION_BINDINGS} session bindings per connection"
                )
            }
        }
    }
}

impl std::error::Error for SessionBindError {}

/// Errors returned when checking a `SIGN_REQUEST` against bound sessions.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionSignError {
    /// An auth-only bound connection attempted to sign non-userauth data.
    NotUserauthRequest,
    /// `SSH_MSG_USERAUTH_REQUEST` `session_id` did not match the bound session.
    SessionIdMismatch,
    /// `SSH_MSG_USERAUTH_REQUEST` public key did not match the requested credential.
    CredentialMismatch,
    /// `publickey-hostbound-v00@openssh.com` host key did not match the bound session.
    HostKeyMismatch,
    /// A forwarded connection attempted to sign `SSH_MSG_USERAUTH_REQUEST` for
    /// an already-bound forwarding session.
    ForwardedSessionReplay,
}

impl fmt::Display for SessionSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotUserauthRequest => write!(
                f,
                "auth-only bound session only permits SSH_MSG_USERAUTH_REQUEST signatures"
            ),
            Self::SessionIdMismatch => write!(
                f,
                "SSH_MSG_USERAUTH_REQUEST session_id does not match bound session"
            ),
            Self::CredentialMismatch => write!(
                f,
                "SSH_MSG_USERAUTH_REQUEST public key does not match requested credential"
            ),
            Self::HostKeyMismatch => write!(
                f,
                "publickey-hostbound userauth host key does not match bound session"
            ),
            Self::ForwardedSessionReplay => write!(
                f,
                "forwarded connection cannot sign SSH_MSG_USERAUTH_REQUEST for an already-bound forwarding session"
            ),
        }
    }
}

impl std::error::Error for SessionSignError {}

/// Parsed fields from an `SSH_MSG_USERAUTH_REQUEST` signature payload
/// (RFC 4252 §7 / `OpenSSH` `publickey-hostbound-v00@openssh.com`).
#[derive(Debug, PartialEq, Eq)]
struct UserauthRequest {
    session_id: Vec<u8>,
    credential: PublicCredential,
    host_key: Option<KeyData>,
}

/// Attempt to parse `data` as an `SSH_MSG_USERAUTH_REQUEST` public-key
/// signature payload. Returns `None` if `data` is not a well-formed userauth
/// payload (e.g., an `SSHSIG` payload or arbitrary data).
fn parse_userauth_request(data: &[u8]) -> Option<UserauthRequest> {
    let mut decoder = Decoder::from_bytes(data).ok()?;
    let session_id = Vec::<u8>::decode(&mut decoder).ok()?;
    if session_id.is_empty() {
        return None;
    }

    let msg_type = u8::decode(&mut decoder).ok()?;
    if msg_type != SSH_MSG_USERAUTH_REQUEST {
        return None;
    }

    // Username (arbitrary bytes; RFC 4252 specifies UTF-8 string).
    let _username = Vec::<u8>::decode(&mut decoder).ok()?;

    let service = Vec::<u8>::decode(&mut decoder).ok()?;
    if service != SSH_CONNECTION_SERVICE {
        return None;
    }

    let method = Vec::<u8>::decode(&mut decoder).ok()?;
    let is_hostbound = match method.as_slice() {
        USERAUTH_METHOD_PUBLICKEY => false,
        USERAUTH_METHOD_PUBLICKEY_HOSTBOUND => true,
        _ => return None,
    };

    let has_sig = u8::decode(&mut decoder).ok()?;
    if has_sig != 1 {
        return None;
    }

    let pkalg = Vec::<u8>::decode(&mut decoder).ok()?;
    if pkalg.is_empty() {
        return None;
    }

    let cred_blob = Vec::<u8>::decode(&mut decoder).ok()?;
    let mut cred_decoder = Decoder::from_bytes(&cred_blob).ok()?;
    let credential = PublicCredential::decode(&mut cred_decoder).ok()?;
    cred_decoder.finish(()).ok()?;

    let host_key = if is_hostbound {
        let host_key_blob = Vec::<u8>::decode(&mut decoder).ok()?;
        let mut hk_decoder = Decoder::from_bytes(&host_key_blob).ok()?;
        let hk = KeyData::decode(&mut hk_decoder).ok()?;
        hk_decoder.finish(()).ok()?;
        Some(hk)
    } else {
        None
    };

    decoder.finish(()).ok()?;

    Some(UserauthRequest {
        session_id,
        credential,
        host_key,
    })
}

/// Decode a `session-bind@openssh.com` extension payload, rejecting trailing
/// bytes.
pub(crate) fn decode_session_bind(payload: &[u8]) -> Result<SessionBind, SessionBindError> {
    let mut decoder = Decoder::from_bytes(payload)
        .map_err(|e| SessionBindError::InvalidPayload(e.to_string()))?;
    let bind = SessionBind::decode(&mut decoder)
        .map_err(|e| SessionBindError::InvalidPayload(e.to_string()))?;
    if decoder.remaining_len() > 0 {
        return Err(SessionBindError::InvalidPayload(format!(
            "{} trailing byte(s)",
            decoder.remaining_len()
        )));
    }
    Ok(bind)
}

/// Per-connection list of verified `session-bind@openssh.com` bindings.
#[derive(Debug, Default, Clone)]
pub(crate) struct SessionBindings {
    bindings: Vec<SessionBinding>,
}

impl SessionBindings {
    /// Verify and record a `session-bind@openssh.com` request on this
    /// connection.
    ///
    /// Returns a reference to the resulting [`SessionBinding`] on success.
    pub(crate) fn bind(
        &mut self,
        request: SessionBind,
    ) -> Result<&SessionBinding, SessionBindError> {
        if request.session_id.is_empty() {
            return Err(SessionBindError::EmptySessionId);
        }

        request
            .verify_signature()
            .map_err(|_| SessionBindError::InvalidSignature)?;

        if let Some(idx) = self
            .bindings
            .iter()
            .position(|b| b.session_id == request.session_id)
        {
            let existing = &mut self.bindings[idx];
            if existing.host_key != request.host_key {
                return Err(SessionBindError::HostKeyMismatch);
            }
            if existing.is_forwarding && !request.is_forwarding {
                return Err(SessionBindError::ForwardingDowngrade);
            }
            if !existing.is_forwarding && request.is_forwarding {
                existing.is_forwarding = true;
            }
            return Ok(&self.bindings[idx]);
        }

        if self.bindings.last().is_some_and(|last| !last.is_forwarding) {
            return Err(SessionBindError::NotForwarding);
        }

        if self.bindings.len() >= MAX_SESSION_BINDINGS {
            return Err(SessionBindError::TooManyBindings);
        }

        self.bindings.push(SessionBinding {
            host_key: request.host_key,
            session_id: request.session_id,
            is_forwarding: request.is_forwarding,
        });
        // Safe: we just pushed an element above.
        Ok(&self.bindings[self.bindings.len() - 1])
    }

    /// All bindings recorded on this connection in order of attachment.
    pub(crate) fn bindings(&self) -> &[SessionBinding] {
        &self.bindings
    }

    /// Whether this connection has at least one bound session.
    #[cfg(test)]
    pub(crate) fn is_bound(&self) -> bool {
        !self.bindings.is_empty()
    }

    /// Whether any binding on this connection is marked for forwarding.
    pub(crate) fn is_forwarding(&self) -> bool {
        self.bindings.iter().any(|b| b.is_forwarding)
    }

    /// The most recently bound session on this connection, if any.
    pub(crate) fn last(&self) -> Option<&SessionBinding> {
        self.bindings.last()
    }

    /// Authorize a `SSH_AGENTC_SIGN_REQUEST` against the connection's session
    /// bindings per `OpenSSH` `PROTOCOL.agent` section 1.
    ///
    /// On success, returns verified [`PromptOrigin`] metadata (or
    /// [`PromptOrigin::Unspecified`] when the connection has no bound session).
    pub(crate) fn authorize_sign(
        &self,
        credential: &PublicCredential,
        data: &[u8],
    ) -> Result<PromptOrigin, SessionSignError> {
        let Some(last) = self.bindings.last() else {
            return Ok(PromptOrigin::Unspecified);
        };

        let parsed = parse_userauth_request(data);

        let sign_kind = if !last.is_forwarding {
            // Auth-only binding: only permit SSH_MSG_USERAUTH_REQUEST for the
            // bound session_id (and matching credential / host key).
            let req = parsed.ok_or(SessionSignError::NotUserauthRequest)?;
            if req.session_id != last.session_id {
                return Err(SessionSignError::SessionIdMismatch);
            }
            if &req.credential != credential {
                return Err(SessionSignError::CredentialMismatch);
            }
            if let Some(host_key) = req.host_key {
                if host_key != last.host_key {
                    return Err(SessionSignError::HostKeyMismatch);
                }
                SshSignKind::HostboundUserauth
            } else {
                SshSignKind::Userauth
            }
        } else if let Some(req) = parsed {
            // Forwarding binding: non-userauth payloads (e.g. SSHSIG) and userauth
            // requests for new unbound downstream sessions are allowed, but
            // replaying userauth for an already-bound forwarding session or using a
            // mismatched credential is rejected.
            if &req.credential != credential {
                return Err(SessionSignError::CredentialMismatch);
            }
            if self.bindings.iter().any(|b| b.session_id == req.session_id) {
                return Err(SessionSignError::ForwardedSessionReplay);
            }
            if req.host_key.is_some() {
                SshSignKind::HostboundUserauth
            } else {
                SshSignKind::Userauth
            }
        } else {
            SshSignKind::NonUserauth
        };

        let forwarding = if self.is_forwarding() {
            NonZeroUsize::new(self.bindings.len()).map(|hops| SshForwarding {
                hops,
                last_hop_forwarding: last.is_forwarding,
            })
        } else {
            None
        };

        Ok(PromptOrigin::SshSession {
            host_key: last.host_key_summary(),
            forwarding,
            sign_kind,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SESSION_BINDINGS, NonZeroUsize, PromptOrigin, PublicCredential, SessionBind,
        SessionBindError, SessionBindings, SessionSignError, SshForwarding, SshSignKind,
        decode_session_bind,
    };
    use signature::Signer;
    use ssh_agent_lib::{
        ssh_encoding::Encode,
        ssh_key::{
            Algorithm, Signature,
            private::{EcdsaKeypair, Ed25519Keypair},
            public::{Ed25519PublicKey, KeyData},
        },
    };

    fn ed25519_keypair(seed_byte: u8) -> Ed25519Keypair {
        Ed25519Keypair::from_seed(&[seed_byte; 32])
    }

    fn make_ed25519_bind(
        keypair: &Ed25519Keypair,
        session_id: &[u8],
        is_forwarding: bool,
    ) -> SessionBind {
        let signature = keypair.sign(session_id);
        SessionBind {
            host_key: KeyData::Ed25519(keypair.public),
            session_id: session_id.to_vec(),
            signature,
            is_forwarding,
        }
    }

    fn encode_bind(bind: &SessionBind) -> Vec<u8> {
        let mut buf = Vec::new();
        bind.encode(&mut buf).unwrap();
        buf
    }

    fn test_credential(byte: u8) -> PublicCredential {
        PublicCredential::Key(KeyData::Ed25519(Ed25519PublicKey([byte; 32])))
    }

    fn encode_userauth_request(
        session_id: &[u8],
        user: &str,
        credential: &PublicCredential,
        host_key: Option<&KeyData>,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        session_id.encode(&mut buf).unwrap();
        50u8.encode(&mut buf).unwrap();
        user.encode(&mut buf).unwrap();
        "ssh-connection".encode(&mut buf).unwrap();
        if host_key.is_some() {
            "publickey-hostbound-v00@openssh.com"
                .encode(&mut buf)
                .unwrap();
        } else {
            "publickey".encode(&mut buf).unwrap();
        }
        1u8.encode(&mut buf).unwrap();
        credential
            .key_data()
            .algorithm()
            .as_str()
            .encode(&mut buf)
            .unwrap();
        let mut cred_blob = Vec::new();
        credential.key_data().encode(&mut cred_blob).unwrap();
        cred_blob.encode(&mut buf).unwrap();
        if let Some(hk) = host_key {
            let mut hk_blob = Vec::new();
            hk.encode(&mut hk_blob).unwrap();
            hk_blob.encode(&mut buf).unwrap();
        }
        buf
    }

    #[test]
    fn valid_ed25519_auth_bind_succeeds() {
        let keypair = ed25519_keypair(0x11);
        let req = make_ed25519_bind(&keypair, b"session-id-1", false);

        let mut bindings = SessionBindings::default();
        assert!(!bindings.is_bound());
        assert!(!bindings.is_forwarding());

        let bound = bindings.bind(req).unwrap();
        assert_eq!(bound.host_key, KeyData::Ed25519(keypair.public));
        assert_eq!(bound.session_id, b"session-id-1");
        assert!(!bound.is_forwarding);
        assert!(bound.host_key_summary().starts_with("ssh-ed25519 SHA256:"));

        assert!(bindings.is_bound());
        assert!(!bindings.is_forwarding());
        assert_eq!(bindings.bindings().len(), 1);
    }

    #[test]
    fn valid_ecdsa_p256_bind_succeeds() {
        use ssh_agent_lib::ssh_key::public::EcdsaPublicKey;

        let secret = p256::SecretKey::from_bytes(&[0x22; 32].into()).unwrap();
        let signing = p256::ecdsa::SigningKey::from(&secret);
        let public = signing.verifying_key().to_sec1_point(false);
        let keypair = EcdsaKeypair::NistP256 {
            public,
            private: secret.into(),
        };
        let session_id = b"p256-session-id";
        let signature = keypair.sign(session_id);
        let req = SessionBind {
            host_key: KeyData::Ecdsa(EcdsaPublicKey::NistP256(public)),
            session_id: session_id.to_vec(),
            signature,
            is_forwarding: true,
        };

        let mut bindings = SessionBindings::default();
        let bound = bindings.bind(req).unwrap();
        assert!(bound.is_forwarding);
        assert!(bindings.is_forwarding());
    }

    #[test]
    fn rejects_invalid_signature() {
        let keypair = ed25519_keypair(0x33);
        let mut req = make_ed25519_bind(&keypair, b"session-id", false);
        let mut bad_sig = req.signature.as_bytes().to_vec();
        bad_sig[0] ^= 0xff;
        req.signature = Signature::new(Algorithm::Ed25519, bad_sig).unwrap();

        let mut bindings = SessionBindings::default();
        assert_eq!(bindings.bind(req), Err(SessionBindError::InvalidSignature));
        assert!(!bindings.is_bound());
    }

    #[test]
    fn rejects_signature_from_wrong_key() {
        let signer = ed25519_keypair(0x41);
        let claimed = ed25519_keypair(0x42);
        let req = SessionBind {
            host_key: KeyData::Ed25519(claimed.public),
            session_id: b"session-id".to_vec(),
            signature: signer.sign(b"session-id"),
            is_forwarding: false,
        };

        let mut bindings = SessionBindings::default();
        assert_eq!(bindings.bind(req), Err(SessionBindError::InvalidSignature));
    }

    #[test]
    fn rejects_empty_session_id() {
        let keypair = ed25519_keypair(0x55);
        let req = make_ed25519_bind(&keypair, b"", false);

        let mut bindings = SessionBindings::default();
        assert_eq!(bindings.bind(req), Err(SessionBindError::EmptySessionId));
    }

    #[test]
    fn decode_rejects_trailing_bytes_and_truncated_payload() {
        let keypair = ed25519_keypair(0x66);
        let req = make_ed25519_bind(&keypair, b"sid", false);
        let mut encoded = encode_bind(&req);

        assert_eq!(decode_session_bind(&encoded).unwrap(), req);

        // Truncated payload
        assert!(matches!(
            decode_session_bind(&encoded[..encoded.len() - 1]),
            Err(SessionBindError::InvalidPayload(_))
        ));

        // Trailing garbage byte
        encoded.push(0x00);
        assert!(matches!(
            decode_session_bind(&encoded),
            Err(SessionBindError::InvalidPayload(_))
        ));
    }

    #[test]
    fn idempotent_rebind_and_forwarding_upgrade() {
        let keypair = ed25519_keypair(0x77);
        let mut bindings = SessionBindings::default();

        // Initial auth bind
        bindings
            .bind(make_ed25519_bind(&keypair, b"sid-1", false))
            .unwrap();
        assert!(!bindings.is_forwarding());
        assert_eq!(bindings.bindings().len(), 1);

        // Identical rebind is a no-op
        bindings
            .bind(make_ed25519_bind(&keypair, b"sid-1", false))
            .unwrap();
        assert_eq!(bindings.bindings().len(), 1);

        // Upgrade auth -> forwarding
        bindings
            .bind(make_ed25519_bind(&keypair, b"sid-1", true))
            .unwrap();
        assert!(bindings.is_forwarding());
        assert_eq!(bindings.bindings().len(), 1);

        // Downgrade forwarding -> auth is rejected
        assert_eq!(
            bindings.bind(make_ed25519_bind(&keypair, b"sid-1", false)),
            Err(SessionBindError::ForwardingDowngrade)
        );
        assert!(bindings.is_forwarding());
    }

    #[test]
    fn rejects_hostkey_mismatch_on_same_session_id() {
        let kp_a = ed25519_keypair(0x81);
        let kp_b = ed25519_keypair(0x82);
        let mut bindings = SessionBindings::default();

        bindings
            .bind(make_ed25519_bind(&kp_a, b"shared-sid", true))
            .unwrap();

        assert_eq!(
            bindings.bind(make_ed25519_bind(&kp_b, b"shared-sid", true)),
            Err(SessionBindError::HostKeyMismatch)
        );
        assert_eq!(bindings.bindings().len(), 1);
    }

    #[test]
    fn chained_forwarding_hops_and_auth_termination() {
        let kp_a = ed25519_keypair(0x91);
        let kp_b = ed25519_keypair(0x92);
        let kp_c = ed25519_keypair(0x93);
        let kp_d = ed25519_keypair(0x94);
        let mut bindings = SessionBindings::default();

        // Hop 1 (forwarding) -> Hop 2 (forwarding) -> Hop 3 (auth)
        bindings
            .bind(make_ed25519_bind(&kp_a, b"sid-a", true))
            .unwrap();
        bindings
            .bind(make_ed25519_bind(&kp_b, b"sid-b", true))
            .unwrap();
        bindings
            .bind(make_ed25519_bind(&kp_c, b"sid-c", false))
            .unwrap();

        assert_eq!(bindings.bindings().len(), 3);
        assert!(bindings.is_forwarding());
        assert_eq!(bindings.last().unwrap().session_id, b"sid-c");

        // Cannot bind another session after a non-forwarding binding
        assert_eq!(
            bindings.bind(make_ed25519_bind(&kp_d, b"sid-d", false)),
            Err(SessionBindError::NotForwarding)
        );
        assert_eq!(bindings.bindings().len(), 3);
    }

    #[test]
    fn enforces_max_session_bindings_limit() {
        let mut bindings = SessionBindings::default();

        for i in 0..MAX_SESSION_BINDINGS {
            let kp = ed25519_keypair(u8::try_from(i + 1).unwrap());
            let sid = format!("sid-{i}");
            bindings
                .bind(make_ed25519_bind(&kp, sid.as_bytes(), true))
                .unwrap();
        }
        assert_eq!(bindings.bindings().len(), MAX_SESSION_BINDINGS);

        let extra_kp = ed25519_keypair(0xfe);
        assert_eq!(
            bindings.bind(make_ed25519_bind(&extra_kp, b"sid-overflow", true)),
            Err(SessionBindError::TooManyBindings)
        );
        assert_eq!(bindings.bindings().len(), MAX_SESSION_BINDINGS);
    }

    #[test]
    fn unbound_session_allows_any_sign_payload() {
        let bindings = SessionBindings::default();
        let cred = test_credential(0x10);
        assert_eq!(
            bindings.authorize_sign(&cred, b"arbitrary payload"),
            Ok(PromptOrigin::Unspecified)
        );
    }

    #[test]
    fn auth_only_binding_enforces_userauth_session_id_and_keys() {
        let host_kp = ed25519_keypair(0xA1);
        let other_host_kp = ed25519_keypair(0xA2);
        let cred = test_credential(0x10);
        let other_cred = test_credential(0x20);
        let mut bindings = SessionBindings::default();
        bindings
            .bind(make_ed25519_bind(&host_kp, b"sid-auth", false))
            .unwrap();
        let expected_host_key = bindings.last().unwrap().host_key_summary();

        // Standard publickey userauth with matching session_id and credential succeeds.
        let valid_pub = encode_userauth_request(b"sid-auth", "alice", &cred, None);
        assert_eq!(
            bindings.authorize_sign(&cred, &valid_pub),
            Ok(PromptOrigin::SshSession {
                host_key: expected_host_key.clone(),
                forwarding: None,
                sign_kind: SshSignKind::Userauth,
            })
        );

        // Host-bound publickey userauth with matching host_key succeeds.
        let host_key = KeyData::Ed25519(host_kp.public);
        let valid_hostbound = encode_userauth_request(b"sid-auth", "alice", &cred, Some(&host_key));
        assert_eq!(
            bindings.authorize_sign(&cred, &valid_hostbound),
            Ok(PromptOrigin::SshSession {
                host_key: expected_host_key,
                forwarding: None,
                sign_kind: SshSignKind::HostboundUserauth,
            })
        );

        // Arbitrary non-userauth data is rejected.
        assert_eq!(
            bindings.authorize_sign(&cred, b"SSHSIG\x00arbitrary"),
            Err(SessionSignError::NotUserauthRequest)
        );

        // Trailing bytes on userauth payload are rejected.
        let mut trailing = valid_pub.clone();
        trailing.push(0x00);
        assert_eq!(
            bindings.authorize_sign(&cred, &trailing),
            Err(SessionSignError::NotUserauthRequest)
        );

        // Wrong session_id is rejected.
        let wrong_sid = encode_userauth_request(b"sid-other", "alice", &cred, None);
        assert_eq!(
            bindings.authorize_sign(&cred, &wrong_sid),
            Err(SessionSignError::SessionIdMismatch)
        );

        // Wrong credential in userauth payload is rejected.
        let wrong_cred = encode_userauth_request(b"sid-auth", "alice", &other_cred, None);
        assert_eq!(
            bindings.authorize_sign(&cred, &wrong_cred),
            Err(SessionSignError::CredentialMismatch)
        );

        // Wrong host_key in host-bound userauth is rejected.
        let wrong_host_key = KeyData::Ed25519(other_host_kp.public);
        let bad_hostbound =
            encode_userauth_request(b"sid-auth", "alice", &cred, Some(&wrong_host_key));
        assert_eq!(
            bindings.authorize_sign(&cred, &bad_hostbound),
            Err(SessionSignError::HostKeyMismatch)
        );
    }

    #[test]
    fn forwarding_binding_blocks_session_replay_but_allows_non_userauth_and_new_hops() {
        let kp_a = ed25519_keypair(0xB1);
        let kp_b = ed25519_keypair(0xB2);
        let cred = test_credential(0x30);
        let other_cred = test_credential(0x31);
        let mut bindings = SessionBindings::default();
        bindings
            .bind(make_ed25519_bind(&kp_a, b"sid-fwd", true))
            .unwrap();
        let host_a = bindings.last().unwrap().host_key_summary();

        // Non-userauth signing (e.g. git sshsig) is permitted over forwarded agent.
        assert_eq!(
            bindings.authorize_sign(&cred, b"SSHSIG\x00commit"),
            Ok(PromptOrigin::SshSession {
                host_key: host_a.clone(),
                forwarding: Some(SshForwarding {
                    hops: NonZeroUsize::new(1).unwrap(),
                    last_hop_forwarding: true,
                }),
                sign_kind: SshSignKind::NonUserauth,
            })
        );

        // Userauth for a new unbound downstream session (older ssh client) is permitted.
        let downstream = encode_userauth_request(b"sid-downstream", "alice", &cred, None);
        assert_eq!(
            bindings.authorize_sign(&cred, &downstream),
            Ok(PromptOrigin::SshSession {
                host_key: host_a,
                forwarding: Some(SshForwarding {
                    hops: NonZeroUsize::new(1).unwrap(),
                    last_hop_forwarding: true,
                }),
                sign_kind: SshSignKind::Userauth,
            })
        );

        // Replaying userauth against the already-bound forwarding session_id is rejected.
        let replay = encode_userauth_request(b"sid-fwd", "alice", &cred, None);
        assert_eq!(
            bindings.authorize_sign(&cred, &replay),
            Err(SessionSignError::ForwardedSessionReplay)
        );

        // Mismatched credential in userauth is rejected.
        let wrong_cred = encode_userauth_request(b"sid-downstream", "alice", &other_cred, None);
        assert_eq!(
            bindings.authorize_sign(&cred, &wrong_cred),
            Err(SessionSignError::CredentialMismatch)
        );

        // Binding a downstream auth-only hop enforces that hop's session_id.
        bindings
            .bind(make_ed25519_bind(&kp_b, b"sid-hop2", false))
            .unwrap();
        let host_b = bindings.last().unwrap().host_key_summary();
        let hop2_valid = encode_userauth_request(
            b"sid-hop2",
            "alice",
            &cred,
            Some(&KeyData::Ed25519(kp_b.public)),
        );
        assert_eq!(
            bindings.authorize_sign(&cred, &hop2_valid),
            Ok(PromptOrigin::SshSession {
                host_key: host_b,
                forwarding: Some(SshForwarding {
                    hops: NonZeroUsize::new(2).unwrap(),
                    last_hop_forwarding: false,
                }),
                sign_kind: SshSignKind::HostboundUserauth,
            })
        );
        assert_eq!(
            bindings.authorize_sign(&cred, b"SSHSIG\x00commit"),
            Err(SessionSignError::NotUserauthRequest)
        );
        assert_eq!(
            bindings.authorize_sign(&cred, &replay),
            Err(SessionSignError::SessionIdMismatch)
        );
    }
}
