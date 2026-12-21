use sha2::Digest;
use ssh_agent_lib::{
    proto::{Identity, PublicCredential},
    ssh_key::{
        Algorithm, HashAlg, Mpint, Signature,
        public::{EcdsaPublicKey, Ed25519PublicKey, KeyData, RsaPublicKey},
        sec1::EncodedPoint,
    },
};

use smith_core::{
    card::{
        CardFilter, CardOperationOutcome, PivCard, PivKeyAlg as KeyAlg, PivKeyInfo,
        PivPublicKey as PublicKey, PivSlot as Slot, Serial,
    },
    pinentry::{Applet, PromptOrigin},
};

use crate::{backend::SshApplet, error::SshError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PivCachedIdentity {
    slot: Slot,
    key_alg: KeyAlg,
    serial: Serial,
}

/// Check whether any PIV applet matching `filter` has at least one usable SSH identity.
///
/// # Errors
///
/// Returns an error if communicating with PC/SC fails.
pub fn probe_identities(filter: &CardFilter, slots: Option<&[Slot]>) -> Result<bool, SshError> {
    let keys = PivCard::list_keys_shared(filter, slots)?;
    Ok(keys.into_iter().any(|key| key_to_identity(key).is_ok()))
}

#[ssh_agent_lib::async_trait]
impl SshApplet for PivCard {
    type Meta = PivCachedIdentity;

    fn name(&self) -> &'static str {
        "PIV"
    }

    async fn disconnect(&self) {
        PivCard::disconnect(self).await;
    }

    async fn list_identities(
        &self,
        refresh: bool,
    ) -> Result<Vec<(Identity, Self::Meta)>, SshError> {
        let keys = if refresh {
            self.refresh_and_list_keys().await?
        } else {
            self.list_keys().await?
        };
        Ok(keys_to_identities(keys))
    }

    async fn sign_with_meta(
        &self,
        meta: &Self::Meta,
        _check_serial: bool,
        data: &[u8],
        rsa_sig_hash: Option<HashAlg>,
        origin: &PromptOrigin,
    ) -> Result<CardOperationOutcome<Signature>, SshError> {
        let Some(prepared) = prepare_sign_input(meta.key_alg, data, rsa_sig_hash)? else {
            return Ok(CardOperationOutcome::NotFound);
        };
        match self
            .sign_raw_with_origin(
                meta.slot,
                meta.key_alg,
                meta.serial,
                &prepared,
                origin.clone(),
            )
            .await?
        {
            CardOperationOutcome::Completed(raw_sig) => {
                let signature = encode_signature(meta.key_alg, &raw_sig, rsa_sig_hash)?;
                Ok(CardOperationOutcome::Completed(signature))
            }
            CardOperationOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
            CardOperationOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
        }
    }
}

fn keys_to_identities(keys: Vec<PivKeyInfo>) -> Vec<(Identity, PivCachedIdentity)> {
    let mut identities = Vec::new();
    for key in keys {
        let slot = key.slot;
        match key_to_identity(key) {
            Ok(pair) => {
                tracing::info!("found usable identity on slot {:?}", slot);
                identities.push(pair);
            }
            Err(err) => {
                tracing::warn!("failed to configure slot {slot:?} as PIV identity: {err}");
            }
        }
    }
    identities
}

fn key_to_identity(key: PivKeyInfo) -> Result<(Identity, PivCachedIdentity), SshError> {
    let credential = ssh_public_credentials(key.key_alg, key.public_key)?;
    let comment = format!(
        "{}:{}:{:02X}",
        Applet::Piv.format_serial(key.serial),
        Applet::Piv.keyinfo_name(),
        key.slot.key_ref()
    );
    let identity = Identity {
        credential,
        comment,
    };
    let meta = PivCachedIdentity {
        slot: key.slot,
        key_alg: key.key_alg,
        serial: key.serial,
    };
    Ok((identity, meta))
}

fn prepare_sign_input(
    key_alg: KeyAlg,
    data: &[u8],
    rsa_sig_hash: Option<HashAlg>,
) -> Result<Option<Vec<u8>>, SshError> {
    let prepared = match key_alg {
        KeyAlg::Rsa1024 | KeyAlg::Rsa2048 | KeyAlg::Rsa3072 | KeyAlg::Rsa4096 => {
            let Some(modulus_len) = crate::rsa::piv_modulus_len(key_alg) else {
                return Ok(None);
            };
            let digest_info = crate::rsa::digest_info(data, rsa_sig_hash)?;
            crate::rsa::emsa_pkcs1_v15_pad(&digest_info, modulus_len)?
        }
        KeyAlg::EccP256 => sha2::Sha256::digest(data).to_vec(),
        KeyAlg::EccP384 => sha2::Sha384::digest(data).to_vec(),
        KeyAlg::EccP521 => sha2::Sha512::digest(data).to_vec(),
        KeyAlg::Ed25519 => data.to_vec(),
        KeyAlg::X25519 => return Ok(None),
    };
    Ok(Some(prepared))
}

fn encode_signature(
    key_alg: KeyAlg,
    signature: &[u8],
    rsa_sig_hash: Option<HashAlg>,
) -> Result<Signature, SshError> {
    match key_alg {
        KeyAlg::EccP256 => Ok(Signature::try_from(
            ecdsa::Signature::<p256::NistP256>::from_der(signature)?,
        )?),
        KeyAlg::EccP384 => Ok(Signature::try_from(
            ecdsa::Signature::<p384::NistP384>::from_der(signature)?,
        )?),
        KeyAlg::EccP521 => Ok(Signature::try_from(
            ecdsa::Signature::<p521::NistP521>::from_der(signature)?,
        )?),
        KeyAlg::Ed25519 => Ok(Signature::new(Algorithm::Ed25519, signature.to_vec())?),
        // `PivSession::sign` returns the raw RSA signature block; pass it through
        // verbatim (the requested hash is recorded in the SSH `Algorithm`).
        KeyAlg::Rsa2048 | KeyAlg::Rsa3072 | KeyAlg::Rsa4096 => Ok(Signature::new(
            Algorithm::Rsa { hash: rsa_sig_hash },
            signature.to_vec(),
        )?),
        KeyAlg::Rsa1024 => Err(SshError::other(
            "Deprecated RSA-1024 PIV keys are not supported for SSH",
        )),
        KeyAlg::X25519 => Err(SshError::other("Unsupported signature algorithm X25519")),
    }
}

fn ssh_public_credentials(
    key_alg: KeyAlg,
    public_key: PublicKey,
) -> Result<PublicCredential, SshError> {
    if key_alg == KeyAlg::Rsa1024 {
        return Err(SshError::other(
            "Deprecated RSA-1024 PIV keys are not supported for SSH",
        ));
    }
    let key_data = match public_key {
        PublicKey::Rsa { modulus, exponent } => KeyData::Rsa(RsaPublicKey {
            n: Mpint::from_positive_bytes(&modulus)?,
            e: Mpint::from_positive_bytes(&exponent)?,
        }),
        PublicKey::Ecc { point } => match key_alg {
            KeyAlg::EccP256 => {
                KeyData::Ecdsa(EcdsaPublicKey::NistP256(EncodedPoint::from_bytes(&point)?))
            }
            KeyAlg::EccP384 => {
                KeyData::Ecdsa(EcdsaPublicKey::NistP384(EncodedPoint::from_bytes(&point)?))
            }
            KeyAlg::EccP521 => {
                KeyData::Ecdsa(EcdsaPublicKey::NistP521(EncodedPoint::from_bytes(&point)?))
            }
            KeyAlg::Ed25519 => KeyData::Ed25519(Ed25519PublicKey::try_from(point.as_slice())?),
            KeyAlg::Rsa1024 | KeyAlg::Rsa2048 | KeyAlg::Rsa3072 | KeyAlg::Rsa4096 => {
                return Err(SshError::other(format!(
                    "Invalid KeyAlg {key_alg:?} and for PublicKey::Ecc"
                )));
            }
            KeyAlg::X25519 => {
                return Err(SshError::SshKey(
                    ssh_agent_lib::ssh_key::Error::AlgorithmUnknown,
                ));
            }
        },
    };
    Ok(PublicCredential::Key(key_data))
}

#[cfg(test)]
mod tests {
    use super::{
        PivKeyInfo, encode_signature, key_to_identity, prepare_sign_input, ssh_public_credentials,
    };
    use sha2::Digest;
    use smith_core::card::Serial;
    use smith_core::card::{PivKeyAlg as KeyAlg, PivPublicKey as PublicKey, PivSlot as Slot};
    use ssh_agent_lib::{
        proto::PublicCredential,
        ssh_key::{Algorithm, HashAlg, public::KeyData},
    };

    #[test]
    fn rsa_sign_input_rejects_sha1_and_unsupported_hashes() {
        // `HashAlg` has no SHA-1 variant: legacy `ssh-rsa` arrives as `None`.
        let err = prepare_sign_input(KeyAlg::Rsa2048, b"data", None).unwrap_err();
        assert!(
            err.to_string().contains("Legacy SHA-1"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn ecdsa_sign_input_ignores_rsa_sig_hash() {
        let data = b"ssh data to sign";
        let prepared = prepare_sign_input(KeyAlg::EccP256, data, Some(HashAlg::Sha512))
            .unwrap()
            .unwrap();
        assert_eq!(prepared, sha2::Sha256::digest(data).to_vec());
    }

    #[test]
    fn rsa_signature_is_passed_through_verbatim() {
        let raw_sig = vec![0xAB; 256];
        let signature = encode_signature(KeyAlg::Rsa2048, &raw_sig, Some(HashAlg::Sha256)).unwrap();
        assert_eq!(
            signature.algorithm(),
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256)
            }
        );
        assert_eq!(signature.as_bytes(), raw_sig.as_slice());
    }

    #[test]
    fn rsa_1024_is_rejected_for_ssh() {
        let err = ssh_public_credentials(
            KeyAlg::Rsa1024,
            PublicKey::Rsa {
                modulus: vec![0x00; 128],
                exponent: vec![0x01, 0x00, 0x01],
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("RSA-1024"),
            "unexpected error: {err}"
        );

        let err = encode_signature(KeyAlg::Rsa1024, &[0x01], Some(HashAlg::Sha256)).unwrap_err();
        assert!(
            err.to_string().contains("RSA-1024"),
            "unexpected error: {err}"
        );

        let info = PivKeyInfo {
            slot: Slot::Signature,
            key_alg: KeyAlg::Rsa1024,
            public_key: PublicKey::Rsa {
                modulus: vec![0x00; 128],
                exponent: vec![0x01, 0x00, 0x01],
            },
            serial: Serial::new(1234).unwrap(),
        };
        assert!(key_to_identity(info).is_err());
    }

    #[test]
    fn rsa_public_key_with_msb_set_encodes_as_positive_mpint() {
        let mut modulus = vec![0x80; 256];
        modulus[255] = 0x01;
        let cred = ssh_public_credentials(
            KeyAlg::Rsa2048,
            PublicKey::Rsa {
                modulus: modulus.clone(),
                exponent: vec![0x01, 0x00, 0x01],
            },
        )
        .unwrap();

        let PublicCredential::Key(KeyData::Rsa(rsa)) = cred else {
            panic!("expected RSA key data");
        };
        assert_eq!(rsa.n.as_bytes()[0], 0x00);
        assert_eq!(rsa.n.as_positive_bytes(), Some(modulus.as_slice()));
        assert_eq!(
            rsa.e.as_positive_bytes(),
            Some([0x01, 0x00, 0x01].as_slice())
        );
    }

    #[test]
    fn key_to_identity_formats_piv_coordinates() {
        for (slot, expected_slot) in [
            (Slot::Authentication, "9A"),
            (Slot::Signature, "9C"),
            (Slot::KeyManagement, "9D"),
            (Slot::CardAuthentication, "9E"),
            (Slot::retired(1).unwrap(), "82"),
        ] {
            let info = PivKeyInfo {
                slot,
                key_alg: KeyAlg::Ed25519,
                public_key: PublicKey::Ecc {
                    point: vec![0x11; 32],
                },
                serial: Serial::new(87_654_321).unwrap(),
            };
            let (identity, meta) = key_to_identity(info).unwrap();
            assert_eq!(identity.comment, format!("87654321:piv:{expected_slot}"));
            assert_eq!(meta.serial, Serial::new(87_654_321).unwrap());
        }
    }
}
