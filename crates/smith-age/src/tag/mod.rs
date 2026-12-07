//! Pure C2SP `age` tagged-recipient cryptography (`p256tagv2`, `mlkem768p256tagv2`,
//! and future legacy decrypt-only stanzas).

pub(crate) mod mlkem768p256;
pub(crate) mod p256;

use std::fmt;

use age_core::format::{FileKey, Stanza};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use hkdf::Hkdf;
use rand::CryptoRng;
use sha2::Sha256;

use crate::error::AgeError;

/// Byte length of the 4-byte tagged-recipient stanza tag argument.
pub(crate) const TAG_LEN: usize = 4;

/// Byte length of a tagged-recipient stanza body (`16B FileKey + 16B Poly1305 tag`).
pub(crate) const BODY_LEN: usize = 32;

/// Parsed tagged `age` recipient across all supported C2SP tagged schemes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TaggedRecipient {
    /// C2SP `p256tagv2` recipient (`age1tag1...`).
    P256(p256::Recipient),
    /// C2SP `mlkem768p256tagv2` hybrid recipient (`age1tagpq1...`).
    MlKem768P256(mlkem768p256::Recipient),
}

impl TaggedRecipient {
    /// Parse a Bech32-decoded recipient payload for `plugin_name` (the HRP suffix
    /// after `age1`, e.g. `"tag"` for `age1tag1...`).
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidRecipient`] if `plugin_name` is unsupported or
    /// `bytes` is not a valid recipient public key for that scheme.
    pub(crate) fn from_plugin_bytes(plugin_name: &str, bytes: &[u8]) -> Result<Self, AgeError> {
        match plugin_name {
            p256::PLUGIN_RECIPIENT_NAME => {
                p256::Recipient::from_compressed_bytes(bytes).map(Self::P256)
            }
            mlkem768p256::PLUGIN_RECIPIENT_NAME => {
                mlkem768p256::Recipient::from_bytes(bytes).map(Self::MlKem768P256)
            }
            other => Err(AgeError::InvalidRecipient(format!(
                "unsupported recipient plugin '{other}'"
            ))),
        }
    }

    /// Construct a `p256tagv2` [`TaggedRecipient`] from a validated P-256 public key.
    #[must_use]
    pub(crate) fn from_p256_public_key(public_key: ::p256::PublicKey) -> Self {
        Self::P256(p256::Recipient::from_public_key(public_key))
    }

    /// Construct an `mlkem768p256tagv2` [`TaggedRecipient`] from validated ML-KEM-768 and P-256 public keys.
    #[must_use]
    pub(crate) fn from_hybrid_keys(
        ek_pq: &ml_kem::EncapsulationKey768,
        public_key: &::p256::PublicKey,
    ) -> Self {
        Self::MlKem768P256(mlkem768p256::Recipient::from_keys(ek_pq, public_key))
    }

    /// Returns `true` if this recipient requires the `postquantum` plugin label.
    #[must_use]
    pub(crate) const fn is_postquantum(&self) -> bool {
        match self {
            Self::P256(_) => false,
            Self::MlKem768P256(_) => true,
        }
    }

    /// Wrap an age [`FileKey`] into a recipient [`Stanza`].
    #[must_use]
    pub(crate) fn wrap_file_key(&self, file_key: &FileKey, rng: &mut impl CryptoRng) -> Stanza {
        match self {
            Self::P256(recipient) => recipient.wrap_file_key(file_key, rng).into(),
            Self::MlKem768P256(recipient) => recipient.wrap_file_key(file_key, rng).into(),
        }
    }
}

impl fmt::Display for TaggedRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::P256(recipient) => fmt::Display::fmt(recipient, f),
            Self::MlKem768P256(recipient) => fmt::Display::fmt(recipient, f),
        }
    }
}

/// Parsed tagged `age` stanza across all supported C2SP tagged schemes.
#[derive(Clone)]
pub(crate) enum TaggedStanza {
    /// C2SP `p256tagv2` stanza.
    P256V2(p256::RecipientLine),
    /// C2SP `mlkem768p256tagv2` stanza.
    MlKem768P256V2(Box<mlkem768p256::RecipientLine>),
}

impl TaggedStanza {
    /// Parse a [`Stanza`] if its tag matches a supported C2SP tagged scheme.
    ///
    /// Returns `None` for unrecognized stanza tags (e.g. `X25519`), `Some(Err(..))`
    /// if a recognized stanza is structurally invalid, and `Some(Ok(..))` if valid.
    pub(crate) fn parse(stanza: &Stanza) -> Option<Result<Self, AgeError>> {
        match stanza.tag.as_str() {
            p256::STANZA_TAG => Some(p256::RecipientLine::from_stanza(stanza).map(Self::P256V2)),
            mlkem768p256::STANZA_TAG => Some(
                mlkem768p256::RecipientLine::from_stanza(stanza)
                    .map(|line| Self::MlKem768P256V2(Box::new(line))),
            ),
            _ => None,
        }
    }
}

/// Parsed fields of a 2-argument tagged recipient stanza.
pub(crate) struct ParsedTwoArgStanza<const ENC_LEN: usize> {
    pub(crate) tag: [u8; TAG_LEN],
    pub(crate) enc: [u8; ENC_LEN],
    pub(crate) body: [u8; BODY_LEN],
}

/// Parse a 2-argument tagged recipient stanza (`-> <tag_name> <b64(4B tag)> <b64(ENC_LEN enc)>`)
/// with an exact 32-byte body, enforcing canonical unpadded base64.
pub(crate) fn parse_two_arg_stanza<const ENC_LEN: usize>(
    stanza: &Stanza,
    expected_tag: &str,
) -> Result<ParsedTwoArgStanza<ENC_LEN>, AgeError> {
    if stanza.tag != expected_tag {
        return Err(AgeError::InvalidStanza(format!(
            "expected stanza tag '{expected_tag}', got '{}'",
            stanza.tag
        )));
    }
    if stanza.args.len() != 2 {
        return Err(AgeError::InvalidStanza(format!(
            "expected 2 stanza arguments, got {}",
            stanza.args.len()
        )));
    }
    if stanza.body.len() != BODY_LEN {
        return Err(AgeError::InvalidStanza(format!(
            "expected {BODY_LEN}-byte stanza body, got {} bytes",
            stanza.body.len()
        )));
    }

    let tag_vec = STANDARD_NO_PAD
        .decode(&stanza.args[0])
        .map_err(|err| AgeError::InvalidStanza(format!("invalid base64 tag arg: {err}")))?;
    let tag: [u8; TAG_LEN] = tag_vec.try_into().map_err(|v: Vec<u8>| {
        AgeError::InvalidStanza(format!(
            "expected {TAG_LEN}-byte tag, got {} bytes",
            v.len()
        ))
    })?;

    let enc_vec = STANDARD_NO_PAD
        .decode(&stanza.args[1])
        .map_err(|err| AgeError::InvalidStanza(format!("invalid base64 enc arg: {err}")))?;
    let enc_bytes: [u8; ENC_LEN] = enc_vec.try_into().map_err(|v: Vec<u8>| {
        AgeError::InvalidStanza(format!(
            "expected {ENC_LEN}-byte enc key, got {} bytes",
            v.len()
        ))
    })?;

    let mut body = [0u8; BODY_LEN];
    body.copy_from_slice(&stanza.body);

    Ok(ParsedTwoArgStanza {
        tag,
        enc: enc_bytes,
        body,
    })
}

/// Encode a 2-argument tagged recipient [`Stanza`].
#[must_use]
pub(crate) fn encode_two_arg_stanza(
    stanza_tag: &str,
    tag: [u8; TAG_LEN],
    enc: &[u8],
    body: [u8; BODY_LEN],
) -> Stanza {
    Stanza {
        tag: stanza_tag.to_owned(),
        args: vec![STANDARD_NO_PAD.encode(tag), STANDARD_NO_PAD.encode(enc)],
        body: body.to_vec(),
    }
}

/// Compute a 4-byte HKDF-Extract-SHA256 stanza tag from `salt` and concatenated `ikm_parts`.
#[must_use]
pub(crate) fn compute_hkdf_tag(salt: &[u8], ikm_parts: &[&[u8]]) -> [u8; TAG_LEN] {
    let total_len: usize = ikm_parts.iter().map(|p| p.len()).sum();
    let mut ikm = Vec::with_capacity(total_len);
    for part in ikm_parts {
        ikm.extend_from_slice(part);
    }
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &ikm);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&prk[..TAG_LEN]);
    tag
}
