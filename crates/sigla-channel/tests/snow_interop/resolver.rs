//! A `snow` resolver whose P-256, AES-256-GCM and SHA-256 come from `aws-lc-rs`.

use std::sync::{Arc, Mutex};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, ECDH_P256, PrivateKey, UnparsedPublicKey};
use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use snow::Error;
use snow::params::{CipherChoice, DHChoice, HashChoice};
use snow::resolvers::CryptoResolver;
use snow::types::{Cipher, Dh, Hash, Random};

pub(crate) const POINT: usize = 65;
const TAG: usize = 16;

pub(crate) struct P256Key {
    pub(crate) public: [u8; POINT],
    private: PrivateKey,
}

impl P256Key {
    pub(crate) fn from_scalar(scalar: &[u8]) -> Self {
        let private = PrivateKey::from_private_key(&ECDH_P256, scalar).unwrap();
        let public = private.compute_public_key().unwrap();
        Self {
            public: public.as_ref().try_into().unwrap(),
            private,
        }
    }
}

/// The ephemeral key that the next `Dh::generate` takes. Vectors need fixed ones.
pub(crate) type EphemeralSlot = Arc<Mutex<Option<P256Key>>>;

struct P256Dh {
    key: Option<P256Key>,
    slot: EphemeralSlot,
    dh_len: usize,
}

impl Dh for P256Dh {
    fn name(&self) -> &'static str {
        "P256"
    }
    fn pub_len(&self) -> usize {
        POINT
    }
    fn priv_len(&self) -> usize {
        32
    }
    // The trait's default is `pub_len()`, 65. A P-256 DH output is the 32-byte X coordinate, so
    // without this override 33 zero bytes are mixed into the key as well.
    fn dh_len(&self) -> usize {
        self.dh_len
    }
    fn set(&mut self, privkey: &[u8]) {
        self.key = Some(P256Key::from_scalar(privkey));
    }
    fn generate(&mut self, _rng: &mut dyn Random) -> Result<(), Error> {
        self.key = self.slot.lock().unwrap().take();
        self.key.as_ref().map(|_| ()).ok_or(Error::Rng)
    }
    fn pubkey(&self) -> &[u8] {
        self.key.as_ref().map_or(&[0; POINT], |key| &key.public)
    }
    fn privkey(&self) -> &[u8] {
        &[]
    }
    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let key = self.key.as_ref().ok_or(Error::Dh)?;
        let peer = UnparsedPublicKey::new(&ECDH_P256, &pubkey[..POINT]);
        agreement::agree(&key.private, peer, Error::Dh, |shared| {
            out[..32].copy_from_slice(shared);
            Ok(())
        })
    }
}

struct AesGcm(Option<LessSafeKey>);

/// Noise section 12.4: four zero bytes, then the counter as 8 big-endian bytes.
fn aes_nonce(counter: u64) -> Nonce {
    let mut iv = [0; 12];
    iv[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(iv)
}

impl Cipher for AesGcm {
    fn name(&self) -> &'static str {
        "AESGCM"
    }
    fn set(&mut self, key: &[u8; 32]) {
        self.0 = Some(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, key).unwrap(),
        ));
    }
    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let len = plaintext.len();
        out[..len].copy_from_slice(plaintext);
        let tag = self
            .0
            .as_ref()
            .unwrap()
            .seal_in_place_separate_tag(aes_nonce(nonce), Aad::from(authtext), &mut out[..len])
            .unwrap();
        out[len..len + TAG].copy_from_slice(tag.as_ref());
        len + TAG
    }
    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let len = ciphertext.len().checked_sub(TAG).ok_or(Error::Decrypt)?;
        let (body, tag) = ciphertext.split_at(len);
        self.0
            .as_ref()
            .ok_or(Error::Decrypt)?
            .open_separate_gather(
                aes_nonce(nonce),
                Aad::from(authtext),
                body,
                tag,
                &mut out[..len],
            )
            .map_err(|_| Error::Decrypt)?;
        Ok(len)
    }
}

struct Sha256(Context);

impl Hash for Sha256 {
    fn name(&self) -> &'static str {
        "SHA256"
    }
    fn block_len(&self) -> usize {
        64
    }
    fn hash_len(&self) -> usize {
        32
    }
    fn reset(&mut self) {
        self.0 = Context::new(&SHA256);
    }
    fn input(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn result(&mut self, out: &mut [u8]) {
        let digest = std::mem::replace(&mut self.0, Context::new(&SHA256)).finish();
        out[..32].copy_from_slice(digest.as_ref());
    }
}

struct Rng(SystemRandom);

impl Random for Rng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.0.fill(dest).map_err(|_| Error::Rng)
    }
}

pub(crate) struct AwsLcResolver {
    slot: EphemeralSlot,
    dh_len: usize,
}

impl AwsLcResolver {
    pub(crate) fn new(slot: EphemeralSlot) -> Self {
        Self { slot, dh_len: 32 }
    }

    /// Leaves `Dh::dh_len` at the trait's default.
    pub(crate) fn with_default_dh_len(slot: EphemeralSlot) -> Self {
        Self {
            slot,
            dh_len: POINT,
        }
    }
}

impl CryptoResolver for AwsLcResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(Rng(SystemRandom::new())))
    }
    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        matches!(choice, DHChoice::P256).then(|| -> Box<dyn Dh> {
            Box::new(P256Dh {
                key: None,
                slot: Arc::clone(&self.slot),
                dh_len: self.dh_len,
            })
        })
    }
    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        (*choice == HashChoice::SHA256)
            .then(|| -> Box<dyn Hash> { Box::new(Sha256(Context::new(&SHA256))) })
    }
    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        (*choice == CipherChoice::AESGCM).then(|| -> Box<dyn Cipher> { Box::new(AesGcm(None)) })
    }
}
