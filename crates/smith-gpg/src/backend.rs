use std::borrow::Cow;

use smith_core::{
    BoxFuture, Cache, Error,
    assuan::{GPG_ERR_INV_DATA, GPG_ERR_NO_DATA},
    card::{CardOperationOutcome, OpenPgpCardStatus},
    rsa::{RsaDigestHash, encode_digest_info},
};
use zeroize::Zeroizing;

use crate::{keygrip::Keygrip, sexp::EncVal};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpgHashAlgo {
    Sha1,
    Rmd160,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl GpgHashAlgo {
    pub(crate) fn from_id(id: u32) -> Option<Self> {
        match id {
            2 => Some(Self::Sha1),
            3 => Some(Self::Rmd160),
            8 => Some(Self::Sha256),
            9 => Some(Self::Sha384),
            10 => Some(Self::Sha512),
            11 => Some(Self::Sha224),
            _ => None,
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "sha1" => Some(Self::Sha1),
            "rmd160" | "ripemd160" => Some(Self::Rmd160),
            "sha224" => Some(Self::Sha224),
            "sha256" => Some(Self::Sha256),
            "sha384" => Some(Self::Sha384),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    pub(crate) const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Rmd160 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    pub(crate) const fn rsa_digest_hash(self) -> RsaDigestHash {
        match self {
            Self::Sha1 => RsaDigestHash::Sha1,
            Self::Rmd160 => RsaDigestHash::Rmd160,
            Self::Sha224 => RsaDigestHash::Sha224,
            Self::Sha256 => RsaDigestHash::Sha256,
            Self::Sha384 => RsaDigestHash::Sha384,
            Self::Sha512 => RsaDigestHash::Sha512,
        }
    }

    pub(crate) fn digest_info(self, digest: &[u8]) -> Result<Vec<u8>, GpgOpError> {
        encode_digest_info(self.rsa_digest_hash(), digest)
            .map_err(|err| GpgOpError::InvalidData(err.to_string()))
    }
}

/// Backend-neutral description of one GPG-manageable card key, addressed by keygrip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpgKeyInfo {
    /// libgcrypt keygrip of the key's public part.
    pub keygrip: Keygrip,
    /// Uppercase-hex card application identifier (AID), or `"-"` when unavailable.
    pub card_id: String,
    /// Applet-specific key identifier string (e.g. `OPENPGP.1`..`OPENPGP.3`).
    pub idstr: String,
}

/// Result of a card decrypt operation, kept zeroized end-to-end.
#[derive(Clone)]
pub struct GpgDecryptOutput {
    /// Decrypted plaintext.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// Whether to emit `S PADDING 0` before the decrypted value (true when the
    /// card/backend already stripped PKCS#1 v1.5 padding or padding does not
    /// apply, e.g. ECDH; false when returning a raw PKCS#1-padded RSA block for
    /// `GnuPG` to unpad).
    pub emit_padding_zero: bool,
}

impl std::fmt::Debug for GpgDecryptOutput {
    /// Intentionally redacts plaintext bytes; only lengths are shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GpgDecryptOutput")
            .field("plaintext_len", &self.plaintext.len())
            .field("emit_padding_zero", &self.emit_padding_zero)
            .finish()
    }
}

/// Operation-level failure that is not a raw card transport error.
#[derive(Debug)]
pub enum GpgOpError {
    /// Input data (key material, enc-val, etc.) is invalid for this operation.
    InvalidData(String),
    /// A valid request addressed data that does not exist (e.g. an empty key slot).
    NoData(String),
    /// The underlying card operation failed.
    Card(Error),
}

impl std::fmt::Display for GpgOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidData(msg) | Self::NoData(msg) => f.write_str(msg),
            Self::Card(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for GpgOpError {}

impl From<Error> for GpgOpError {
    fn from(err: Error) -> Self {
        Self::Card(err)
    }
}

impl GpgOpError {
    /// Maps this error onto an Assuan `(error code, description)` pair.
    pub(crate) fn into_assuan(self) -> (u32, String) {
        match self {
            Self::InvalidData(msg) => (GPG_ERR_INV_DATA, msg),
            Self::NoData(msg) => (GPG_ERR_NO_DATA, msg),
            Self::Card(err) => crate::server::map_card_error(&err),
        }
    }
}

/// A typed smart-card applet that can serve GPG agent key operations.
///
/// Each applet keeps its card-slot type private inside its own [`GpgApplet::Meta`]
/// associated type, so applets never observe each other's slot representations.
/// Async methods return [`BoxFuture`] to keep the trait object-safe without
/// pulling in `async-trait`.
pub trait GpgApplet: Send + Sync + 'static {
    /// Applet-private per-key metadata (e.g. `OpenPGP` slot, attributes, and serial).
    type Meta: Clone + Send + Sync + 'static;

    /// Short backend name used in log messages.
    fn name(&self) -> &'static str;

    /// Tear down any cached card session.
    fn disconnect(&self) -> BoxFuture<'_, ()>;

    /// Enumerate this applet's keys with their private metadata.
    #[allow(clippy::type_complexity)]
    fn list_keys(&self) -> BoxFuture<'_, Result<Vec<(GpgKeyInfo, Self::Meta)>, Error>>;

    /// Sign a prepared (DigestInfo-prefixed for RSA, raw otherwise) input.
    ///
    /// Returns the encoded libgcrypt signature S-expression bytes on success.
    fn sign_with_meta<'a>(
        &'a self,
        meta: &'a Self::Meta,
        hash_algo: Option<GpgHashAlgo>,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<CardOperationOutcome<Vec<u8>>, GpgOpError>>;

    /// Decrypt an `enc-val` ciphertext for this key.
    fn decrypt_with_meta<'a>(
        &'a self,
        meta: &'a Self::Meta,
        enc_val: &'a EncVal,
    ) -> BoxFuture<'a, Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError>>;

    /// `OpenPGP`-specific card status snapshot; `Ok(None)` for non-OpenPGP applets.
    fn openpgp_status(&self) -> BoxFuture<'_, Result<Option<OpenPgpCardStatus>, Error>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    /// Encode the public key of an applet-specific key reference (e.g. `OPENPGP.1`)
    /// as a canonical libgcrypt S-expression.
    ///
    /// Returns `Ok(None)` when the key reference belongs to another applet.
    fn read_public_key_sexp<'a>(
        &'a self,
        keyref: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, GpgOpError>>;
}

/// Per-applet backend wrapper owning a keygrip-indexed cache of discovered keys.
///
/// Mirrors `CachedSshBackend`: cached key metadata is tried first and a single
/// stale-card re-scan is performed when a cached operation reports
/// [`CardOperationOutcome::NotFound`] or a transport error.
pub struct CachedGpgBackend<A: GpgApplet> {
    applet: A,
    cache: Cache<Keygrip, (GpgKeyInfo, A::Meta)>,
}

impl<A: GpgApplet> CachedGpgBackend<A> {
    #[must_use]
    pub fn new(applet: A) -> Self {
        Self {
            applet,
            cache: Cache::new(),
        }
    }

    /// Re-scan the applet's keys and refresh the cache.
    async fn refresh_cache(&self) -> Result<Vec<(GpgKeyInfo, A::Meta)>, Error> {
        let discovered = self.applet.list_keys().await?;
        self.cache.replace(
            discovered
                .iter()
                .map(|(info, meta)| (info.keygrip, (info.clone(), meta.clone()))),
        );
        Ok(discovered)
    }

    #[cfg(test)]
    pub(crate) fn seed_cache(&self, keygrip: Keygrip, info: GpgKeyInfo, meta: A::Meta) {
        self.cache.replace([(keygrip, (info, meta))]);
    }
}

impl<A: GpgApplet> GpgBackend for CachedGpgBackend<A> {
    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.applet.disconnect())
    }

    fn clear_cache(&self) {
        self.cache.clear();
    }

    fn cached_key(&self, keygrip: Keygrip) -> Option<GpgKeyInfo> {
        self.cache.get(&keygrip).map(|(info, _)| info)
    }

    fn list_keys(&self) -> BoxFuture<'_, Result<Vec<GpgKeyInfo>, Error>> {
        Box::pin(async move {
            let discovered = self.refresh_cache().await?;
            Ok(discovered.into_iter().map(|(info, _)| info).collect())
        })
    }

    fn sign<'a>(
        &'a self,
        keygrip: Keygrip,
        hash_algo: Option<GpgHashAlgo>,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<CardOperationOutcome<Vec<u8>>, GpgOpError>> {
        Box::pin(async move {
            if let Some((_, meta)) = self.cache.get(&keygrip) {
                match self.applet.sign_with_meta(&meta, hash_algo, digest).await {
                    Ok(CardOperationOutcome::NotFound) => {
                        tracing::debug!(
                            backend = self.applet.name(),
                            "cached key sign reported stale card/slot; re-scanning"
                        );
                    }
                    Err(err @ GpgOpError::Card(_)) if err_is_transport(&err) => {
                        tracing::debug!(
                            backend = self.applet.name(),
                            "cached sign hit transport error, retrying with fresh scan: {err}"
                        );
                    }
                    Err(err) => return Err(err),
                    Ok(outcome) => return Ok(outcome),
                }
            }

            let keys = self.refresh_cache().await.map_err(GpgOpError::Card)?;
            let Some((_, meta)) = keys.into_iter().find(|(info, _)| info.keygrip == keygrip) else {
                tracing::debug!(
                    backend = self.applet.name(),
                    "no matching key for requested keygrip"
                );
                return Ok(CardOperationOutcome::NotFound);
            };

            self.applet.sign_with_meta(&meta, hash_algo, digest).await
        })
    }

    fn decrypt<'a>(
        &'a self,
        keygrip: Keygrip,
        enc_val: &'a EncVal,
    ) -> BoxFuture<'a, Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError>> {
        Box::pin(async move {
            if let Some((_, meta)) = self.cache.get(&keygrip) {
                match self.applet.decrypt_with_meta(&meta, enc_val).await {
                    Ok(CardOperationOutcome::NotFound) => {
                        tracing::debug!(
                            backend = self.applet.name(),
                            "cached key decrypt reported stale card/slot; re-scanning"
                        );
                    }
                    Err(err @ GpgOpError::Card(_)) if err_is_transport(&err) => {
                        tracing::debug!(
                            backend = self.applet.name(),
                            "cached decrypt hit transport error, retrying with fresh scan: {err}"
                        );
                    }
                    Err(err) => return Err(err),
                    Ok(outcome) => return Ok(outcome),
                }
            }

            let keys = self.refresh_cache().await.map_err(GpgOpError::Card)?;
            let Some((_, meta)) = keys.into_iter().find(|(info, _)| info.keygrip == keygrip) else {
                tracing::debug!(
                    backend = self.applet.name(),
                    "no matching key for requested keygrip"
                );
                return Ok(CardOperationOutcome::NotFound);
            };

            self.applet.decrypt_with_meta(&meta, enc_val).await
        })
    }

    fn openpgp_status(&self) -> BoxFuture<'_, Result<Option<OpenPgpCardStatus>, Error>> {
        Box::pin(async move {
            let status = self.applet.openpgp_status().await?;
            if let Some(status) = status.as_ref()
                && !status.aid.is_empty()
            {
                let live_card_id = crate::openpgp::encode_hex_upper(&status.aid);
                if self
                    .cache
                    .clear_unless(|_, (info, _)| info.card_id == live_card_id)
                {
                    tracing::debug!(
                        backend = self.applet.name(),
                        card_id = %live_card_id,
                        "cleared stale GPG key cache after observing a different OpenPGP card"
                    );
                }
            }
            Ok(status)
        })
    }

    fn read_public_key_sexp<'a>(
        &'a self,
        keyref: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, GpgOpError>> {
        Box::pin(self.applet.read_public_key_sexp(keyref))
    }
}

fn err_is_transport(err: &GpgOpError) -> bool {
    matches!(err, GpgOpError::Card(e) if e.is_transport_error())
}

/// Slot-less, keygrip-addressed backend trait used by the Assuan server.
pub trait GpgBackend: Send + Sync + 'static {
    /// Tear down any cached card session.
    fn disconnect(&self) -> BoxFuture<'_, ()>;

    /// Drop all cached key metadata.
    fn clear_cache(&self);

    /// Look up cached key metadata without touching the card.
    fn cached_key(&self, keygrip: Keygrip) -> Option<GpgKeyInfo>;

    /// Enumerate this backend's keys, refreshing its cache.
    fn list_keys(&self) -> BoxFuture<'_, Result<Vec<GpgKeyInfo>, Error>>;

    /// Sign a prepared input for the given keygrip, re-scanning once on a stale cache.
    fn sign<'a>(
        &'a self,
        keygrip: Keygrip,
        hash_algo: Option<GpgHashAlgo>,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<CardOperationOutcome<Vec<u8>>, GpgOpError>>;

    /// Decrypt an `enc-val` ciphertext for the given keygrip, re-scanning once on a stale cache.
    fn decrypt<'a>(
        &'a self,
        keygrip: Keygrip,
        enc_val: &'a EncVal,
    ) -> BoxFuture<'a, Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError>>;

    /// `OpenPGP`-specific card status snapshot; `Ok(None)` for non-OpenPGP backends.
    fn openpgp_status(&self) -> BoxFuture<'_, Result<Option<OpenPgpCardStatus>, Error>>;

    /// Encode the public key of an applet-specific key reference; `Ok(None)` when
    /// the reference belongs to another applet.
    fn read_public_key_sexp<'a>(
        &'a self,
        keyref: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, GpgOpError>>;
}

/// Normalize a libgcrypt signed big-endian RSA ciphertext MPI into an exact
/// `modulus_len`-byte block as expected by card PSO:DECIPHER.
///
/// GnuPG/libgcrypt encodes RSA ciphertext `a` as a signed big-endian MPI:
/// values with MSB >= 0x80 carry a leading `0x00` sign byte, while values
/// with leading zero bytes may be shorter than the modulus length.
pub(crate) fn normalize_rsa_cryptogram(
    raw: &[u8],
    n_bits: u16,
) -> Result<Cow<'_, [u8]>, &'static str> {
    let n_bits_usize = usize::from(n_bits);
    if n_bits_usize == 0 || !n_bits_usize.is_multiple_of(8) {
        return Err("Invalid RSA modulus length");
    }
    let modulus_len = n_bits_usize / 8;

    let first_nonzero = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let trimmed = &raw[first_nonzero..];
    if trimmed.len() > modulus_len {
        return Err("RSA ciphertext exceeds key modulus length");
    }

    match raw.len().cmp(&modulus_len) {
        std::cmp::Ordering::Equal => Ok(Cow::Borrowed(raw)),
        std::cmp::Ordering::Greater => Ok(Cow::Borrowed(&raw[raw.len() - modulus_len..])),
        std::cmp::Ordering::Less => {
            let mut padded = vec![0u8; modulus_len];
            padded[modulus_len - trimmed.len()..].copy_from_slice(trimmed);
            Ok(Cow::Owned(padded))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use keyroost_transport::TransportError;

    use super::{
        CachedGpgBackend, GpgApplet, GpgBackend, GpgDecryptOutput, GpgHashAlgo, GpgKeyInfo,
        GpgOpError,
    };
    use crate::sexp::EncVal;
    use smith_core::{Error, card::CardOperationOutcome};
    use zeroize::Zeroizing;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TestMeta(u32);

    type ListResult = Result<Vec<(GpgKeyInfo, TestMeta)>, Error>;
    type SignResult = Result<CardOperationOutcome<Vec<u8>>, GpgOpError>;
    type DecryptResult = Result<CardOperationOutcome<GpgDecryptOutput>, GpgOpError>;

    struct MockState {
        list_responses: VecDeque<ListResult>,
        sign_responses: VecDeque<SignResult>,
        decrypt_responses: VecDeque<DecryptResult>,
        list_calls: usize,
        sign_calls: Vec<(TestMeta, Option<GpgHashAlgo>)>,
        decrypt_calls: Vec<TestMeta>,
    }

    #[derive(Clone)]
    struct MockApplet {
        state: Arc<Mutex<MockState>>,
    }

    impl MockApplet {
        fn new(
            list_responses: Vec<ListResult>,
            sign_responses: Vec<SignResult>,
            decrypt_responses: Vec<DecryptResult>,
        ) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockState {
                    list_responses: list_responses.into(),
                    sign_responses: sign_responses.into(),
                    decrypt_responses: decrypt_responses.into(),
                    list_calls: 0,
                    sign_calls: Vec::new(),
                    decrypt_calls: Vec::new(),
                })),
            }
        }

        fn list_calls(&self) -> usize {
            self.state.lock().unwrap().list_calls
        }

        fn sign_calls(&self) -> Vec<(TestMeta, Option<GpgHashAlgo>)> {
            self.state.lock().unwrap().sign_calls.clone()
        }

        fn decrypt_calls(&self) -> Vec<TestMeta> {
            self.state.lock().unwrap().decrypt_calls.clone()
        }
    }

    fn test_keyinfo(byte: u8) -> GpgKeyInfo {
        let mut raw = [0u8; 20];
        raw[0] = byte;
        let mut hex = String::with_capacity(40);
        for b in &raw {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02X}");
        }
        GpgKeyInfo {
            keygrip: hex.parse().unwrap(),
            card_id: "D276000124010304".to_owned(),
            idstr: "OPENPGP.1".to_owned(),
        }
    }

    fn transport_error() -> GpgOpError {
        GpgOpError::Card(Error::from(TransportError::Pcsc(pcsc::Error::RemovedCard)))
    }

    impl GpgApplet for MockApplet {
        type Meta = TestMeta;

        fn name(&self) -> &'static str {
            "mock"
        }

        fn disconnect(&self) -> smith_core::BoxFuture<'_, ()> {
            Box::pin(std::future::ready(()))
        }

        fn list_keys(&self) -> smith_core::BoxFuture<'_, ListResult> {
            let mut state = self.state.lock().unwrap();
            state.list_calls += 1;
            Box::pin(std::future::ready(
                state
                    .list_responses
                    .pop_front()
                    .expect("unexpected list_keys call"),
            ))
        }

        fn sign_with_meta<'a>(
            &'a self,
            meta: &'a Self::Meta,
            hash_algo: Option<GpgHashAlgo>,
            _digest: &'a [u8],
        ) -> smith_core::BoxFuture<'a, SignResult> {
            let mut state = self.state.lock().unwrap();
            state.sign_calls.push((*meta, hash_algo));
            Box::pin(std::future::ready(
                state
                    .sign_responses
                    .pop_front()
                    .expect("unexpected sign_with_meta call"),
            ))
        }

        fn decrypt_with_meta<'a>(
            &'a self,
            meta: &'a Self::Meta,
            _enc_val: &'a EncVal,
        ) -> smith_core::BoxFuture<'a, DecryptResult> {
            let mut state = self.state.lock().unwrap();
            state.decrypt_calls.push(*meta);
            Box::pin(std::future::ready(
                state
                    .decrypt_responses
                    .pop_front()
                    .expect("unexpected decrypt_with_meta call"),
            ))
        }

        fn read_public_key_sexp<'a>(
            &'a self,
            _keyref: &'a str,
        ) -> smith_core::BoxFuture<'a, Result<Option<Vec<u8>>, GpgOpError>> {
            Box::pin(std::future::ready(Ok(None)))
        }
    }

    fn decrypt_output(byte: u8) -> GpgDecryptOutput {
        GpgDecryptOutput {
            plaintext: Zeroizing::new(vec![byte; 32]),
            emit_padding_zero: false,
        }
    }

    #[tokio::test]
    async fn cache_hit_skips_list_keys() {
        let info = test_keyinfo(0x11);
        let applet = MockApplet::new(
            vec![Ok(vec![(info.clone(), TestMeta(1))])],
            vec![Ok(CardOperationOutcome::Completed(vec![0xAA; 64]))],
            vec![],
        );
        let backend = CachedGpgBackend::new(applet.clone());

        backend.list_keys().await.unwrap();
        let outcome = backend
            .sign(info.keygrip, Some(GpgHashAlgo::Sha256), &[0xBB; 32])
            .await
            .unwrap();

        assert!(matches!(outcome, CardOperationOutcome::Completed(sig) if sig == vec![0xAA; 64]));
        assert_eq!(applet.list_calls(), 1);
        assert_eq!(
            applet.sign_calls(),
            vec![(TestMeta(1), Some(GpgHashAlgo::Sha256))]
        );
        assert_eq!(backend.cached_key(info.keygrip), Some(info));
    }

    #[tokio::test]
    async fn stale_not_found_rescans_and_retries() {
        let info_old = test_keyinfo(0x22);
        let keygrip = info_old.keygrip;
        let info_new = test_keyinfo(0x22);
        let applet = MockApplet::new(
            vec![
                Ok(vec![(info_old, TestMeta(1))]),
                Ok(vec![(info_new, TestMeta(2))]),
            ],
            vec![
                Ok(CardOperationOutcome::NotFound),
                Ok(CardOperationOutcome::Completed(vec![0xBB; 64])),
            ],
            vec![],
        );
        let backend = CachedGpgBackend::new(applet.clone());

        backend.list_keys().await.unwrap();
        let outcome = backend.sign(keygrip, None, &[0xCC; 32]).await.unwrap();

        assert!(matches!(outcome, CardOperationOutcome::Completed(sig) if sig == vec![0xBB; 64]));
        assert_eq!(applet.list_calls(), 2);
        assert_eq!(
            applet.sign_calls(),
            vec![(TestMeta(1), None), (TestMeta(2), None)]
        );
    }

    #[tokio::test]
    async fn transport_error_on_cached_sign_triggers_rescan_and_retry() {
        let info = test_keyinfo(0x33);
        let keygrip = info.keygrip;
        let applet = MockApplet::new(
            vec![
                Ok(vec![(info, TestMeta(10))]),
                Ok(vec![(test_keyinfo(0x33), TestMeta(20))]),
            ],
            vec![
                Err(transport_error()),
                Ok(CardOperationOutcome::Completed(vec![0xDD; 64])),
            ],
            vec![],
        );
        let backend = CachedGpgBackend::new(applet.clone());

        backend.list_keys().await.unwrap();
        let outcome = backend.sign(keygrip, None, &[0xEE; 32]).await.unwrap();

        assert!(matches!(outcome, CardOperationOutcome::Completed(sig) if sig == vec![0xDD; 64]));
        assert_eq!(applet.list_calls(), 2);
        assert_eq!(
            applet.sign_calls(),
            vec![(TestMeta(10), None), (TestMeta(20), None)]
        );
    }

    #[tokio::test]
    async fn user_cancelled_returns_without_rescan() {
        let info = test_keyinfo(0x55);
        let applet = MockApplet::new(
            vec![Ok(vec![(info.clone(), TestMeta(1))])],
            vec![Ok(CardOperationOutcome::UserCancelled)],
            vec![],
        );
        let backend = CachedGpgBackend::new(applet.clone());

        backend.list_keys().await.unwrap();
        let outcome = backend.sign(info.keygrip, None, &[0xEE; 32]).await.unwrap();

        assert!(matches!(outcome, CardOperationOutcome::UserCancelled));
        assert_eq!(applet.list_calls(), 1);
        assert_eq!(applet.sign_calls(), vec![(TestMeta(1), None)]);
    }

    #[tokio::test]
    async fn non_transport_error_propagates_without_rescan() {
        let info = test_keyinfo(0x44);
        let applet = MockApplet::new(
            vec![Ok(vec![(info.clone(), TestMeta(1))])],
            vec![Err(GpgOpError::Card(Error::from(
                TransportError::PivSecurityNotSatisfied,
            )))],
            vec![],
        );
        let backend = CachedGpgBackend::new(applet.clone());

        backend.list_keys().await.unwrap();
        let err = backend
            .sign(info.keygrip, None, &[0x11; 32])
            .await
            .unwrap_err();

        assert!(!matches!(err, GpgOpError::Card(e) if e.is_transport_error()));
        assert_eq!(applet.list_calls(), 1);
        assert_eq!(applet.sign_calls(), vec![(TestMeta(1), None)]);
    }

    #[tokio::test]
    async fn cached_decrypt_not_found_rescans_and_retries() {
        let info = test_keyinfo(0x66);
        let keygrip = info.keygrip;
        let enc_val = EncVal::Ecdh { e: vec![0x40; 33] };
        let applet = MockApplet::new(
            vec![
                Ok(vec![(info.clone(), TestMeta(1))]),
                Ok(vec![(info, TestMeta(2))]),
            ],
            vec![],
            vec![
                Ok(CardOperationOutcome::NotFound),
                Ok(CardOperationOutcome::Completed(decrypt_output(0x77))),
            ],
        );
        let backend = CachedGpgBackend::new(applet.clone());

        backend.list_keys().await.unwrap();
        let outcome = backend.decrypt(keygrip, &enc_val).await.unwrap();

        match outcome {
            CardOperationOutcome::Completed(out) => assert_eq!(&*out.plaintext, &[0x77; 32]),
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(applet.list_calls(), 2);
        assert_eq!(applet.decrypt_calls(), vec![TestMeta(1), TestMeta(2)]);
    }

    #[tokio::test]
    async fn sign_without_cache_hit_scans_and_reports_missing_key() {
        let info = test_keyinfo(0x77);
        let applet = MockApplet::new(vec![Ok(vec![(info, TestMeta(1))])], vec![], vec![]);
        let backend = CachedGpgBackend::new(applet.clone());

        let outcome = backend
            .sign(test_keyinfo(0x88).keygrip, None, &[0x22; 32])
            .await
            .unwrap();

        assert!(matches!(outcome, CardOperationOutcome::NotFound));
        assert_eq!(applet.list_calls(), 1);
        assert_eq!(applet.sign_calls().len(), 0);
    }

    #[tokio::test]
    async fn clear_cache_drops_cached_entries() {
        let info = test_keyinfo(0x99);
        let applet = MockApplet::new(vec![Ok(vec![(info.clone(), TestMeta(1))])], vec![], vec![]);
        let backend = CachedGpgBackend::new(applet.clone());

        backend.list_keys().await.unwrap();
        assert!(backend.cached_key(info.keygrip).is_some());

        backend.clear_cache();
        assert!(backend.cached_key(info.keygrip).is_none());
    }
}
