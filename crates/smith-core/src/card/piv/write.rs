use std::fmt;

use keyroost_piv::{
    CertInfo, KEY_REF_MANAGEMENT, KeyAlg, MgmtAlg, PinPolicy, PublicKey, SW_MORE_DATA,
    SW_NOT_ENOUGH_MEMORY, SW_OK, SW_SECURITY_NOT_SATISFIED, SW_WRONG_LENGTH, Slot, TouchPolicy,
    encode_certificate, general_auth_mutual, general_auth_request_witness, general_auth_sign,
    generate_key, get_response, parse_general_auth, parse_public_key, verify_pin,
};
use keyroost_transport::TransportError;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Cardholder Iris Images object tag (`0x5FC121`), used for the AES-256-GCM sealing key.
const SEALING_KEY_OBJECT_TAG: [u8; 3] = [0x5F, 0xC1, 0x21];

/// Maximum body chunk size for ISO 7816-4 command-chained `PUT DATA` fallback.
const PUT_DATA_CHAIN_CHUNK: usize = 254;

/// Extended-length `PUT DATA` rejection status words that trigger command chaining.
const SW_LAST_COMMAND_EXPECTED: u16 = 0x6883;
const SW_WRONG_DATA: u16 = 0x6A80;

/// Maximum BER-TLV value length accepted by short/extended `PUT DATA` framing.
const MAX_PUT_DATA_BODY_LEN: usize = u16::MAX as usize;

/// Maximum number of `GET RESPONSE` (`0x61xx`) iterations before aborting.
const MAX_GET_RESPONSE_ROUNDS: usize = 64;

/// Minimal raw APDU transport for PIV write operations.
///
/// # Preconditions
///
/// - The PIV applet must already be `SELECT`ed on the card before calling
///   [`PivAdminSession::authenticate_management`].
/// - Transports should handle `6Cxx` (`Le` reissue) internally. Response
///   chaining (`61xx` `GET RESPONSE`) is handled automatically by
///   [`PivAdminSession`].
pub trait PivApduTransport {
    /// Sends a single APDU and returns `(response_data, sw1_sw2)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying transport fails to transmit the APDU.
    fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), crate::Error>;
}

/// A validated PIV retired key management slot (`0x82..=0x95`, i.e., `Retired(1..=20)`).
///
/// Stores the retired slot ordinal (`1..=20`) directly so the range invariant
/// cannot be bypassed via `Slot::Retired(u8)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RetiredSlot(u8);

impl RetiredSlot {
    /// Wraps `slot` if it is a valid retired slot (`Retired(1..=20)`).
    #[must_use]
    pub const fn new(slot: Slot) -> Option<Self> {
        match slot {
            Slot::Retired(n @ 1..=20) => Some(Self(n)),
            _ => None,
        }
    }

    /// Returns the underlying [`Slot`].
    #[must_use]
    pub const fn slot(self) -> Slot {
        Slot::Retired(self.0)
    }

    /// Returns the PIV key reference byte (`0x82..=0x95`).
    #[must_use]
    pub const fn key_ref(self) -> u8 {
        0x81 + self.0
    }
}

impl fmt::Display for RetiredSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "retired key {} ({:02X})", self.0, self.key_ref())
    }
}

impl TryFrom<Slot> for RetiredSlot {
    type Error = crate::Error;

    fn try_from(slot: Slot) -> Result<Self, Self::Error> {
        Self::new(slot).ok_or_else(|| match slot {
            Slot::Retired(n) => crate::Error::Card(format!(
                "PIV retired slot ordinal {n} is out of range (expected 1-20)"
            )),
            other => crate::Error::Card(format!(
                "PIV slot {:02X} is not a retired slot (expected 82-95)",
                other.key_ref()
            )),
        })
    }
}

/// Authenticated PIV management session (slot `9B`).
///
/// The only way to construct this type is via [`Self::authenticate_management`],
/// preventing write operations from being called before management authentication.
pub struct PivAdminSession<'a, T: PivApduTransport + ?Sized> {
    transport: &'a mut T,
}

impl<'a, T: PivApduTransport + ?Sized> PivAdminSession<'a, T> {
    /// Performs PIV slot `9B` management-key authentication and returns an
    /// authenticated session handle.
    ///
    /// Accepts full mutual authentication (card returns encrypted challenge
    /// under tag `0x82`) as well as client-only authentication (card returns an
    /// empty body with `SW=9000`).
    ///
    /// # Errors
    ///
    /// Returns an error if `key.len()` does not match `alg.key_len()`, the card
    /// rejects the witness or challenge, the witness is not a single cipher
    /// block, the response is malformed, or the transport fails.
    pub fn authenticate_management(
        transport: &'a mut T,
        alg: MgmtAlg,
        key: &[u8],
    ) -> Result<Self, crate::Error> {
        if key.len() != alg.key_len() {
            return Err(TransportError::PivBadKeyLength.into());
        }

        // Step 1: request encrypted witness (tag 0x80).
        let (resp1, sw1) = transmit_with_response(
            transport,
            &general_auth_request_witness(alg, KEY_REF_MANAGEMENT),
        )?;
        check_sw("PIV management auth (request witness)", sw1)?;
        let z1 = parse_general_auth(&resp1, 0x80)
            .map_err(|err| crate::Error::Card(format!("invalid PIV witness response: {err}")))?;
        // SP 800-73-4 mutual auth requires a single-block witness.
        if z1.len() != alg.block_size() {
            return Err(crate::Error::Card(format!(
                "invalid PIV witness length: expected {} bytes for {alg:?}, got {}",
                alg.block_size(),
                z1.len()
            )));
        }
        let witness = block_crypt(alg, key, z1, CryptOp::Decrypt)?;

        // Step 2: return decrypted witness and send our random challenge.
        let mut challenge = Zeroizing::new(vec![0u8; alg.block_size()]);
        getrandom::fill(&mut challenge)
            .map_err(|err| crate::Error::Card(format!("RNG failed for PIV challenge: {err}")))?;
        let mutual_apdu = Zeroizing::new(general_auth_mutual(
            alg,
            KEY_REF_MANAGEMENT,
            &witness,
            &challenge,
        ));
        let (resp2, sw2) = transmit_with_response(transport, &mutual_apdu)?;
        if sw2 != SW_OK {
            return Err(TransportError::PivManagementAuthFailed.into());
        }

        if resp2.is_empty() {
            tracing::debug!(
                "PIV management auth: card returned empty body with SW=9000; accepting client-only auth"
            );
        } else {
            let z2 = parse_general_auth(&resp2, 0x82).map_err(|err| {
                crate::Error::Card(format!("invalid PIV challenge response: {err}"))
            })?;
            let expected = block_crypt(alg, key, &challenge, CryptOp::Encrypt)?;
            if !bool::from(z2.ct_eq(&expected)) {
                return Err(TransportError::PivManagementAuthFailed.into());
            }
        }

        Ok(Self { transport })
    }

    /// Verifies the user PIV PIN (key reference `0x80`) without dropping the
    /// authenticated management session.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::PivPinRejected`] if the PIN is wrong or
    /// blocked, or another error if the PIN length is invalid or the transport
    /// fails.
    pub fn verify_pin(&mut self, pin: &[u8]) -> Result<(), crate::Error> {
        let apdu = Zeroizing::new(verify_pin(pin).map_err(|_| TransportError::PivBadPinLength)?);
        let (_, sw) = self.transport.transmit(&apdu)?;
        match sw {
            SW_OK => Ok(()),
            0x63C0..=0x63CF => {
                let [_, lo] = sw.to_be_bytes();
                Err(TransportError::PivPinRejected {
                    tries_remaining: Some(lo & 0x0F),
                }
                .into())
            }
            0x6983 => Err(TransportError::PivPinRejected {
                tries_remaining: Some(0),
            }
            .into()),
            _ => check_sw("PIV VERIFY PIN", sw),
        }
    }

    /// Generates a new P-256 key pair on a retired slot (`0x82..=0x95`) with
    /// the requested PIN and touch policies, emitting Yubico policy tags
    /// (`0xAA` for PIN policy, `0xAB` for touch policy).
    ///
    /// Validates that the card returned a 65-byte uncompressed P-256 SEC1 point
    /// (`0x04 || X || Y`) and returns it directly.
    ///
    /// # Errors
    ///
    /// Returns an error if the card rejects the command, returns a non-P-256 or
    /// malformed public key, or the transport fails.
    pub fn generate_p256_key(
        &mut self,
        slot: RetiredSlot,
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
    ) -> Result<[u8; 65], crate::Error> {
        let apdu = generate_key(slot.slot(), KeyAlg::EccP256.id(), pin_policy, touch_policy);
        let (resp, sw) = transmit_with_response(self.transport, &apdu)?;
        check_sw("PIV GENERATE ASYMMETRIC KEY PAIR", sw)?;
        match parse_public_key(&resp)
            .map_err(|err| crate::Error::Card(format!("invalid PIV public key response: {err}")))?
        {
            PublicKey::Ecc { point } if point.len() == 65 && point[0] == 0x04 => point
                .try_into()
                .map_err(|_| crate::Error::Card("invalid P-256 public key length".into())),
            PublicKey::Ecc { point } => Err(crate::Error::Card(format!(
                "expected 65-byte uncompressed P-256 point, got {} bytes",
                point.len()
            ))),
            PublicKey::Rsa { .. } => Err(crate::Error::Card(
                "expected P-256 public key response, got RSA".into(),
            )),
        }
    }

    /// Signs a 32-byte SHA-256 digest with the P-256 key in `slot` (e.g., to
    /// self-sign a newly generated slot's certificate without dropping the `9B`
    /// session).
    ///
    /// Returns the DER-encoded ECDSA signature from response tag `0x82`.
    ///
    /// # Errors
    ///
    /// Returns an error if the card rejects the command (including
    /// [`TransportError::PivSecurityNotSatisfied`] if PIN verification is
    /// required), the response is malformed, or the transport fails.
    pub fn sign_p256_digest(
        &mut self,
        slot: RetiredSlot,
        digest: &[u8; 32],
    ) -> Result<Vec<u8>, crate::Error> {
        let apdu = general_auth_sign(KeyAlg::EccP256.id(), slot.key_ref(), digest);
        let (resp, sw) = transmit_with_response(self.transport, &apdu)?;
        check_sw("PIV GENERAL AUTHENTICATE (sign)", sw)?;
        let sig = parse_general_auth(&resp, 0x82)
            .map_err(|err| crate::Error::Card(format!("invalid PIV signature response: {err}")))?;
        Ok(sig.to_vec())
    }

    /// Writes an uncompressed X.509 DER certificate to `slot`'s certificate
    /// data object (`5F C1 0D..=5F C1 20`).
    ///
    /// # Errors
    ///
    /// Returns an error if `cert_der` is too large for PIV `PUT DATA` framing,
    /// the card rejects the command, or the transport fails.
    pub fn put_certificate(
        &mut self,
        slot: RetiredSlot,
        cert_der: &[u8],
    ) -> Result<(), crate::Error> {
        // Reserve room for `70 <len> ... 71 01 00 FE 00` inside the 0x53 template.
        if cert_der.len() > MAX_PUT_DATA_BODY_LEN.saturating_sub(16) {
            return Err(crate::Error::Card(format!(
                "PIV certificate DER is too large ({} bytes)",
                cert_der.len()
            )));
        }
        let encoded = encode_certificate(cert_der, CertInfo::Uncompressed);
        let tag = slot.slot().cert_object_tag();
        self.put_data_bytes("PIV PUT DATA (certificate)", tag, &encoded)
    }

    /// Writes the encoded sealing key object (`0x5FC121`, Cardholder Iris Images).
    ///
    /// # Errors
    ///
    /// Returns an error if `encoded_object` is too large for PIV `PUT DATA`
    /// framing, the card rejects the command, or the transport fails.
    pub fn put_sealing_key(&mut self, encoded_object: &[u8]) -> Result<(), crate::Error> {
        self.put_data_bytes(
            "PIV PUT DATA (0x5FC121)",
            SEALING_KEY_OBJECT_TAG,
            encoded_object,
        )
    }

    /// Writes the encoded `piv-data` object for `slot` (`0x5FA100 | slot`).
    ///
    /// # Errors
    ///
    /// Returns an error if `encoded_object` is too large for PIV `PUT DATA`
    /// framing, the card rejects the command, or the transport fails.
    pub fn put_slot_data(
        &mut self,
        slot: RetiredSlot,
        encoded_object: &[u8],
    ) -> Result<(), crate::Error> {
        let tag = [0x5F, 0xA1, slot.key_ref()];
        self.put_data_bytes("PIV PUT DATA (0x5FA1xx)", tag, encoded_object)
    }

    fn put_data_bytes(
        &mut self,
        label: &'static str,
        tag: [u8; 3],
        value: &[u8],
    ) -> Result<(), crate::Error> {
        let body = build_put_data_body(tag, value)?;
        let extended = body.len() > 255;
        let apdu = build_single_put_data(&body)?;

        let (_, sw) = self.transport.transmit(&apdu)?;
        if sw == SW_OK {
            return Ok(());
        }
        if extended
            && matches!(
                sw,
                SW_WRONG_LENGTH | SW_LAST_COMMAND_EXPECTED | SW_WRONG_DATA
            )
        {
            return self.put_data_chained(label, &body);
        }
        check_sw(label, sw)
    }

    fn put_data_chained(&mut self, label: &'static str, body: &[u8]) -> Result<(), crate::Error> {
        let mut apdu = Zeroizing::new(Vec::with_capacity(5 + PUT_DATA_CHAIN_CHUNK));
        let mut chunks = body.chunks(PUT_DATA_CHAIN_CHUNK).peekable();
        while let Some(chunk) = chunks.next() {
            let cla = if chunks.peek().is_some() { 0x10 } else { 0x00 };
            apdu.zeroize();
            apdu.extend_from_slice(&[
                cla,
                0xDB,
                0x3F,
                0xFF,
                u8::try_from(chunk.len()).expect("PUT_DATA_CHAIN_CHUNK <= 255"),
            ]);
            apdu.extend_from_slice(chunk);
            let (_, sw) = self.transport.transmit(&apdu)?;
            check_sw(label, sw)?;
        }
        Ok(())
    }
}

/// Builds the `5C <tag> 53 <value>` `PUT DATA` body inside a zeroizing buffer.
fn build_put_data_body(tag: [u8; 3], value: &[u8]) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    if value.len() > MAX_PUT_DATA_BODY_LEN {
        return Err(crate::Error::Card(format!(
            "PIV PUT DATA value is too large ({} bytes)",
            value.len()
        )));
    }
    let mut body = Zeroizing::new(Vec::with_capacity(tag.len() + value.len() + 8));
    body.extend_from_slice(&[0x5C, 0x03]);
    body.extend_from_slice(&tag);
    body.push(0x53);
    push_ber_len(&mut body, value.len());
    body.extend_from_slice(value);
    if body.len() > MAX_PUT_DATA_BODY_LEN {
        return Err(crate::Error::Card(format!(
            "PIV PUT DATA body is too large ({} bytes)",
            body.len()
        )));
    }
    Ok(body)
}

/// Wraps a `PUT DATA` body into a single short- or extended-length APDU inside a
/// zeroizing buffer.
fn build_single_put_data(body: &[u8]) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    let mut apdu = Zeroizing::new(Vec::with_capacity(body.len() + 7));
    apdu.extend_from_slice(&[0x00, 0xDB, 0x3F, 0xFF]);
    if body.len() <= 255 {
        apdu.push(u8::try_from(body.len()).expect("checked <= 255"));
    } else if let Ok(len) = u16::try_from(body.len()) {
        apdu.push(0x00);
        apdu.extend_from_slice(&len.to_be_bytes());
    } else {
        return Err(crate::Error::Card(format!(
            "PIV PUT DATA body exceeds extended APDU limit ({} bytes)",
            body.len()
        )));
    }
    apdu.extend_from_slice(body);
    Ok(apdu)
}

fn push_ber_len(out: &mut Vec<u8>, len: usize) {
    if len <= 0x7F {
        out.push(u8::try_from(len).expect("checked <= 0x7F"));
    } else if len <= 0xFF {
        out.extend_from_slice(&[0x81, u8::try_from(len).expect("checked <= 0xFF")]);
    } else {
        let len16 = u16::try_from(len).expect("validated <= u16::MAX");
        let [hi, lo] = len16.to_be_bytes();
        out.extend_from_slice(&[0x82, hi, lo]);
    }
}

/// Sends `apdu` and transparently drains any `SW=61xx` `GET RESPONSE` continuations.
fn transmit_with_response<T: PivApduTransport + ?Sized>(
    transport: &mut T,
    apdu: &[u8],
) -> Result<(Vec<u8>, u16), crate::Error> {
    let (mut data, mut sw) = transport.transmit(apdu)?;
    let get_resp = get_response();
    for _ in 0..MAX_GET_RESPONSE_ROUNDS {
        if (sw >> 8) != u16::from(SW_MORE_DATA) {
            return Ok((data, sw));
        }
        let (chunk, next_sw) = transport.transmit(&get_resp)?;
        data.extend_from_slice(&chunk);
        sw = next_sw;
    }
    Err(crate::Error::Card(
        "PIV card exceeded maximum GET RESPONSE chaining rounds".into(),
    ))
}

#[derive(Clone, Copy)]
enum CryptOp {
    Encrypt,
    Decrypt,
}

fn block_crypt(
    alg: MgmtAlg,
    key: &[u8],
    data: &[u8],
    op: CryptOp,
) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
    use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

    fn apply<C: BlockCipherEncrypt + BlockCipherDecrypt>(
        cipher: &C,
        block: &mut [u8],
        op: CryptOp,
    ) {
        let mut b = cipher::Block::<C>::try_from(&*block).expect("length checked above");
        match op {
            CryptOp::Encrypt => cipher.encrypt_block(&mut b),
            CryptOp::Decrypt => cipher.decrypt_block(&mut b),
        }
        block.copy_from_slice(&b);
        b.zeroize();
    }

    let bs = alg.block_size();
    if data.len() != bs {
        return Err(crate::Error::Card(format!(
            "PIV witness/challenge length must be {bs} bytes for {alg:?}, got {}",
            data.len()
        )));
    }

    let mut block_buf = Zeroizing::new([0u8; 16]);
    block_buf[..bs].copy_from_slice(data);

    let bad = |_| TransportError::PivBadKeyLength;
    match alg {
        MgmtAlg::TripleDes => {
            let c = des::TdesEde3::new_from_slice(key).map_err(bad)?;
            apply(&c, &mut block_buf[..bs], op);
        }
        MgmtAlg::Aes128 => {
            let c = aes::Aes128::new_from_slice(key).map_err(bad)?;
            apply(&c, &mut block_buf[..bs], op);
        }
        MgmtAlg::Aes192 => {
            let c = aes::Aes192::new_from_slice(key).map_err(bad)?;
            apply(&c, &mut block_buf[..bs], op);
        }
        MgmtAlg::Aes256 => {
            let c = aes::Aes256::new_from_slice(key).map_err(bad)?;
            apply(&c, &mut block_buf[..bs], op);
        }
    }

    Ok(Zeroizing::new(block_buf[..bs].to_vec()))
}

fn check_sw(label: &'static str, sw: u16) -> Result<(), crate::Error> {
    match sw {
        SW_OK => Ok(()),
        SW_SECURITY_NOT_SATISFIED => Err(TransportError::PivSecurityNotSatisfied.into()),
        SW_NOT_ENOUGH_MEMORY => Err(crate::Error::Card(format!(
            "{label} failed: card storage full (SW={sw:04X})"
        ))),
        _ => {
            let [sw1, sw2] = sw.to_be_bytes();
            Err(TransportError::Apdu { label, sw1, sw2 }.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher::{BlockCipherEncrypt, KeyInit};
    use p256::elliptic_curve::sec1::ToSec1Point;

    type ApduHandler = Box<dyn FnMut(&[u8]) -> Result<(Vec<u8>, u16), crate::Error>>;

    #[derive(Default)]
    struct MockApduCard {
        recorded: Vec<Vec<u8>>,
        handler: Option<ApduHandler>,
    }

    impl MockApduCard {
        fn with_handler(
            f: impl FnMut(&[u8]) -> Result<(Vec<u8>, u16), crate::Error> + 'static,
        ) -> Self {
            Self {
                recorded: Vec::new(),
                handler: Some(Box::new(f)),
            }
        }
    }

    impl PivApduTransport for MockApduCard {
        fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16), crate::Error> {
            self.recorded.push(apdu.to_vec());
            if let Some(handler) = self.handler.as_mut() {
                handler(apdu)
            } else {
                Ok((Vec::new(), SW_OK))
            }
        }
    }

    fn encrypt_block(alg: MgmtAlg, key: &[u8], plaintext: &[u8]) -> Vec<u8> {
        block_crypt(alg, key, plaintext, CryptOp::Encrypt)
            .unwrap()
            .to_vec()
    }

    fn wrap_7c(tag: u8, payload: &[u8]) -> Vec<u8> {
        let inner_len = u8::try_from(payload.len()).unwrap();
        let mut out = vec![0x7C, inner_len + 2, tag, inner_len];
        out.extend_from_slice(payload);
        out
    }

    fn reassemble_chained_put_data(apdus: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for (idx, apdu) in apdus.iter().enumerate() {
            let is_last = idx + 1 == apdus.len();
            assert_eq!(apdu[0], if is_last { 0x00 } else { 0x10 });
            assert_eq!(&apdu[1..4], &[0xDB, 0x3F, 0xFF]);
            let lc = usize::from(apdu[4]);
            assert_eq!(apdu.len(), 5 + lc);
            body.extend_from_slice(&apdu[5..]);
        }
        body
    }

    #[test]
    fn retired_slot_accepts_only_82_to_95() {
        for n in 1..=20 {
            let slot = Slot::Retired(n);
            let retired = RetiredSlot::new(slot).expect("retired slot should be accepted");
            assert_eq!(retired.slot(), slot);
            assert_eq!(retired.key_ref(), 0x81 + n);
        }
        for invalid in [
            Slot::Authentication,
            Slot::Signature,
            Slot::KeyManagement,
            Slot::CardAuthentication,
            Slot::Retired(0),
            Slot::Retired(21),
            Slot::Retired(u8::MAX),
        ] {
            assert!(RetiredSlot::new(invalid).is_none());
            assert!(RetiredSlot::try_from(invalid).is_err());
        }
    }

    #[test]
    fn authenticate_management_mutual_auth_for_tdes_aes192_and_aes256() {
        let cases = [
            (MgmtAlg::TripleDes, vec![0x11u8; 24], vec![0xA1u8; 8]),
            (MgmtAlg::Aes192, vec![0x22u8; 24], vec![0xB2u8; 16]),
            (MgmtAlg::Aes256, vec![0x42u8; 32], vec![0xC3u8; 16]),
        ];

        for (alg, key, witness_plain) in cases {
            let witness_enc = encrypt_block(alg, &key, &witness_plain);
            let key_clone = key.clone();
            let mut step = 0usize;

            let mut card = MockApduCard::with_handler(move |apdu| {
                assert_eq!(apdu[1], 0x87);
                assert_eq!(apdu[2], alg.id());
                assert_eq!(apdu[3], KEY_REF_MANAGEMENT);
                step += 1;
                if step == 1 {
                    Ok((wrap_7c(0x80, &witness_enc), SW_OK))
                } else {
                    let body = &apdu[5..5 + usize::from(apdu[4])];
                    let got_witness = parse_general_auth(body, 0x80).unwrap();
                    assert_eq!(got_witness, witness_plain);
                    let challenge = parse_general_auth(body, 0x81).unwrap();
                    let resp = encrypt_block(alg, &key_clone, challenge);
                    Ok((wrap_7c(0x82, &resp), SW_OK))
                }
            });

            let session = PivAdminSession::authenticate_management(&mut card, alg, &key);
            assert!(session.is_ok(), "mutual auth failed for {alg:?}");
            assert_eq!(card.recorded.len(), 2);
        }
    }

    #[test]
    fn authenticate_management_rejects_bad_length_wrong_key_bad_witness_and_challenge_mismatch() {
        // Bad key length.
        let mut card = MockApduCard::default();
        assert!(matches!(
            PivAdminSession::authenticate_management(&mut card, MgmtAlg::Aes256, &[0x01; 24]),
            Err(crate::Error::Transport(TransportError::PivBadKeyLength))
        ));
        assert_eq!(card.recorded, [] as [Vec<u8>; 0]);

        // Multi-block witness rejected.
        let key = [0x42u8; 32];
        let mut card = MockApduCard::with_handler(|_| Ok((wrap_7c(0x80, &[0xAAu8; 32]), SW_OK)));
        assert!(
            PivAdminSession::authenticate_management(&mut card, MgmtAlg::Aes256, &key).is_err()
        );

        // Card rejects our witness (SW=6982).
        let witness_enc = {
            let c = aes::Aes256::new_from_slice(&key).unwrap();
            let mut b = cipher::Block::<aes::Aes256>::from([0xAAu8; 16]);
            c.encrypt_block(&mut b);
            b.to_vec()
        };
        let witness_enc_clone = witness_enc.clone();
        let mut step = 0usize;
        let mut card = MockApduCard::with_handler(move |_| {
            step += 1;
            if step == 1 {
                Ok((wrap_7c(0x80, &witness_enc_clone), SW_OK))
            } else {
                Ok((Vec::new(), 0x6982))
            }
        });
        assert!(matches!(
            PivAdminSession::authenticate_management(&mut card, MgmtAlg::Aes256, &[0x99; 32]),
            Err(crate::Error::Transport(
                TransportError::PivManagementAuthFailed
            ))
        ));

        // Card returns wrong encrypted challenge.
        let mut step = 0usize;
        let mut card = MockApduCard::with_handler(move |_| {
            step += 1;
            if step == 1 {
                Ok((wrap_7c(0x80, &witness_enc), SW_OK))
            } else {
                Ok((wrap_7c(0x82, &[0xDEu8; 16]), SW_OK))
            }
        });
        assert!(matches!(
            PivAdminSession::authenticate_management(&mut card, MgmtAlg::Aes256, &key),
            Err(crate::Error::Transport(
                TransportError::PivManagementAuthFailed
            ))
        ));
    }

    #[test]
    fn generate_p256_key_sign_and_put_objects_with_get_response() {
        let sk = p256::SecretKey::from_slice(&[0x07u8; 32]).unwrap();
        let point = sk.public_key().to_sec1_point(false);
        let point_bytes = point.as_bytes();
        let mut pk_resp = vec![
            0x7F,
            0x49,
            u8::try_from(point_bytes.len() + 2).unwrap(),
            0x86,
        ];
        pk_resp.push(u8::try_from(point_bytes.len()).unwrap());
        pk_resp.extend_from_slice(point_bytes);

        let fake_sig = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let sig_resp = wrap_7c(0x82, &fake_sig);

        let key = [0x42u8; 32];
        let witness_enc = encrypt_block(MgmtAlg::Aes256, &key, &[0x22u8; 16]);
        let pk_part1 = pk_resp[..20].to_vec();
        let pk_part2 = pk_resp[20..].to_vec();
        let mut step = 0usize;
        let mut card = MockApduCard::with_handler(move |apdu| {
            step += 1;
            match step {
                1 => Ok((wrap_7c(0x80, &witness_enc), SW_OK)),
                2 => Ok((Vec::new(), SW_OK)), // client-only auth
                3 => Ok((
                    pk_part1.clone(),
                    0x6100 | u16::try_from(pk_part2.len()).unwrap(),
                )),
                4 => {
                    assert_eq!(apdu, [0x00, 0xC0, 0x00, 0x00, 0x00]); // GET RESPONSE
                    Ok((pk_part2.clone(), SW_OK))
                }
                5 => {
                    assert_eq!(apdu[1], 0x20); // VERIFY PIN
                    Ok((Vec::new(), SW_OK))
                }
                6 => {
                    assert_eq!(apdu[1], 0x87); // GENERAL AUTHENTICATE (sign)
                    assert_eq!(apdu[3], 0x82);
                    Ok((sig_resp.clone(), SW_OK))
                }
                _ => {
                    assert_eq!(apdu[1], 0xDB); // PUT DATA
                    Ok((Vec::new(), SW_OK))
                }
            }
        });

        let retired = RetiredSlot::new(Slot::Retired(1)).unwrap();
        let digest = [0x55u8; 32];
        let (pubkey, sig) = {
            let mut admin =
                PivAdminSession::authenticate_management(&mut card, MgmtAlg::Aes256, &key).unwrap();
            let pk = admin
                .generate_p256_key(retired, PinPolicy::Once, TouchPolicy::Always)
                .unwrap();
            admin.verify_pin(b"123456").unwrap();
            let s = admin.sign_p256_digest(retired, &digest).unwrap();
            admin.put_certificate(retired, b"fake-der").unwrap();
            admin.put_sealing_key(&[0xE1, 0x02, 0xC1, 0x00]).unwrap();
            admin.put_slot_data(retired, &[0x70, 0x00]).unwrap();
            (pk, s)
        };
        assert_eq!(pubkey.as_slice(), point_bytes);
        assert_eq!(sig, fake_sig);

        // Verify GENERATE ASYMMETRIC KEY PAIR APDU header and policy template.
        let gen_apdu = &card.recorded[2];
        assert_eq!(gen_apdu[1], 0x47);
        assert_eq!(gen_apdu[3], 0x82);
        assert!(gen_apdu.windows(3).any(|w| w == [0x80, 0x01, 0x11])); // EccP256
        assert!(
            gen_apdu
                .windows(3)
                .any(|w| w == [0xAA, 0x01, PinPolicy::Once.id()])
        );
        assert!(
            gen_apdu
                .windows(3)
                .any(|w| w == [0xAB, 0x01, TouchPolicy::Always.id()])
        );

        // PUT DATA certificate, sealing key, and slot data tags.
        let cert_apdu = &card.recorded[6];
        assert!(
            cert_apdu
                .windows(5)
                .any(|w| w == [0x5C, 0x03, 0x5F, 0xC1, 0x0D])
        );
        assert!(cert_apdu.windows(3).any(|w| w == [0x71, 0x01, 0x00]));

        let seal_apdu = &card.recorded[7];
        assert!(
            seal_apdu
                .windows(5)
                .any(|w| w == [0x5C, 0x03, 0x5F, 0xC1, 0x21])
        );

        let slot_apdu = &card.recorded[8];
        assert!(
            slot_apdu
                .windows(5)
                .any(|w| w == [0x5C, 0x03, 0x5F, 0xA1, 0x82])
        );
    }

    #[test]
    fn put_data_chaining_fallback_reassembles_and_skips_short_apdu() {
        let key = [0x42u8; 32];
        let witness_enc = encrypt_block(MgmtAlg::Aes256, &key, &[0x33u8; 16]);
        let retired = RetiredSlot::new(Slot::Retired(1)).unwrap();

        for reject_sw in [SW_WRONG_LENGTH, SW_LAST_COMMAND_EXPECTED, SW_WRONG_DATA] {
            let mut step = 0usize;
            let witness_enc = witness_enc.clone();
            let mut card = MockApduCard::with_handler(move |apdu| {
                step += 1;
                match step {
                    1 => Ok((wrap_7c(0x80, &witness_enc), SW_OK)),
                    2 => Ok((Vec::new(), SW_OK)),
                    3 => Ok((Vec::new(), reject_sw)),
                    _ => {
                        assert_eq!(apdu[1], 0xDB);
                        Ok((Vec::new(), SW_OK))
                    }
                }
            });

            let payload = vec![0xABu8; 600];
            {
                let mut admin =
                    PivAdminSession::authenticate_management(&mut card, MgmtAlg::Aes256, &key)
                        .unwrap();
                admin.put_slot_data(retired, &payload).unwrap();
            }

            let reassembled = reassemble_chained_put_data(&card.recorded[3..]);
            let expected_body = build_put_data_body([0x5F, 0xA1, 0x82], &payload).unwrap();
            assert_eq!(reassembled, *expected_body);
        }

        // Short-form APDU (241..=255 bytes body) failing with 6700 must NOT retry chained.
        let mut step = 0usize;
        let mut card = MockApduCard::with_handler(move |_| {
            step += 1;
            match step {
                1 => Ok((wrap_7c(0x80, &witness_enc), SW_OK)),
                2 => Ok((Vec::new(), SW_OK)),
                _ => Ok((Vec::new(), SW_WRONG_LENGTH)),
            }
        });
        let err = {
            let mut admin =
                PivAdminSession::authenticate_management(&mut card, MgmtAlg::Aes256, &key).unwrap();
            admin.put_slot_data(retired, &[0xCDu8; 240])
        };
        assert!(err.is_err());
        assert_eq!(card.recorded.len(), 3); // no chained retry
    }
}
