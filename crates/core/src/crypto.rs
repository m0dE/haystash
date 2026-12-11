//! Primitive wrappers. Only well-reviewed implementations are used: RustCrypto, dalek, and
//! libcrux (Cryspen) for the post-quantum halves.
//!
//! * AES-256-GCM                   — content encryption and key wrapping
//! * HKDF-SHA256                   — key derivation
//! * HMAC-SHA256                   — keyed tokens
//! * Ed25519 + ML-DSA-87 (FIPS 204) — hybrid signatures (devices, senders, relays, nodes)
//! * X25519 + ML-KEM-1024 (FIPS 203) — hybrid sealed boxes (device approval, space secrets, inbox
//!   deliveries, the gate's answer at unlock)
//!
//! Each hybrid holds only if both of its halves hold: a signature verifies only if both halves
//! verify, and a box key is derived from both shared secrets.

use crate::encoding::{self, Transcript};
use crate::error::{Error, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::Signer;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use libcrux_ml_dsa::ml_dsa_87::{
    self, MLDSA87Signature, MLDSA87SigningKey, MLDSA87VerificationKey,
};
use libcrux_ml_kem::mlkem1024::{
    self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// `N` bytes from the operating system's (or, in WebAssembly, the browser's) randomness.
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS randomness unavailable");
    b
}

/// Overwrite key bytes with zeros (review L4). `black_box` keeps the compiler from removing the
/// writes as dead stores; there is no stronger guarantee in safe Rust, and copies made earlier
/// (by `seed()`, `derive()`, or a move) are not reached.
pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

// ---- Secrets -------------------------------------------------------------------------------

/// A 32-byte secret (a user's root, a device or gate factor).
///
/// Rule M4: it has no `Serialize`, `Debug` or `Display`. The only ways out are `seal_secret`
/// (to a recipient's public key), `Wrap::seal` (under two factors), and the one named exception
/// for a device's own storage (`export_factor`). It wipes itself when dropped.
#[derive(Clone, PartialEq, Eq)]
#[repr(transparent)]
pub struct Secret([u8; 32]);

impl Secret {
    pub fn random() -> Self {
        Secret(random())
    }
    pub fn derive(&self, label: &str) -> [u8; 32] {
        hkdf32(&self.0, label)
    }
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
    /// From 32 raw bytes (a passkey's PRF output, say); importing is always safe (rule M4).
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Secret(b)
    }
    /// Named exception: a *factor* (a device secret, never a root) persisted by the device that
    /// owns it.
    pub fn export_factor(&self) -> String {
        encoding::b64(&self.0)
    }
    /// Importing is always safe; only exporting is restricted.
    pub fn from_b64(s: &str) -> Result<Self> {
        Ok(Secret(encoding::unb64_fixed(s)?))
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

// ---- Hashes, key derivation, AEAD ----------------------------------------------------------

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HKDF-SHA256 with the fixed salt `haystash:v3`, expanded to 32 bytes under `info`.
pub fn hkdf32(ikm: &[u8], info: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"haystash:v3"), ikm);
    let mut out = [0u8; 32];
    hk.expand(info.as_bytes(), &mut out)
        .expect("32 bytes is a valid HKDF length");
    out
}

pub fn hmac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// HMAC-SHA256 under a key of any length. Used only where another party's protocol sets the
/// key (signing requests to a storage bucket); Haystash's own keys are always 32 bytes.
pub fn hmac_any(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Constant-time equality (the time depends on the lengths only).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// AES-256-GCM under a fresh random 96-bit iv: `(iv, ciphertext ‖ tag)`.
pub fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> ([u8; 12], Vec<u8>) {
    let iv = random::<12>();
    let c = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let ct = c
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("encryption cannot fail");
    (iv, ct)
}

pub fn open(key: &[u8; 32], iv: &[u8; 12], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let c = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    c.decrypt(Nonce::from_slice(iv), Payload { msg: ct, aad })
        .map_err(|_| Error::Crypto("decryption failed (wrong key or tampered data)"))
}

// ---- Hybrid signatures: Ed25519 + ML-DSA-87 (FIPS 204) -------------------------------------
//
// Public key = ed25519 (32) ‖ ML-DSA-87 verifying key (2592)
// Signature  = ed25519 (64) ‖ ML-DSA-87 signature (4627)
// A signature is valid only if BOTH verify: an attacker must break the classical *and* the
// post-quantum scheme. Both halves are deterministic, so identical inputs give identical
// signatures.

pub const ED_PUB: usize = 32;
pub const PQ_PUB: usize = 2592;
pub const SIGN_PUB_LEN: usize = ED_PUB + PQ_PUB;
pub const SIG_LEN: usize = 64 + 4627;
const MLDSA_CONTEXT: &[u8] = b"haystash:v3";

/// An expanded ML-DSA-87 signing key that overwrites itself with zeros when dropped. It sits
/// behind an `Arc`, so the wipe runs when the last clone of the `SigningKey` goes.
struct PqSigningKey(MLDSA87SigningKey);

impl Drop for PqSigningKey {
    fn drop(&mut self) {
        wipe(self.0.as_mut_slice());
        #[cfg(test)]
        tests::PQ_WIPES.with(|n| n.set(n.get() + 1));
    }
}

#[derive(Clone)]
pub struct SigningKey {
    seed: [u8; 32],
    ed: ed25519_dalek::SigningKey,
    pq: Arc<PqSigningKey>,
    public: Arc<Vec<u8>>,
}

impl SigningKey {
    /// Both halves are derived from one 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ed = ed25519_dalek::SigningKey::from_bytes(&hkdf32(seed, "sign/ed25519"));
        let mut pq_seed = hkdf32(seed, "sign/ml-dsa-87");
        let mut kp = ml_dsa_87::generate_key_pair(pq_seed);
        wipe(&mut pq_seed);
        // Copy the private key straight into its heap home, then wipe the returned copy.
        let mut pq = Arc::new(PqSigningKey(MLDSA87SigningKey::zero()));
        Arc::get_mut(&mut pq)
            .expect("just created")
            .0
            .as_mut_slice()
            .copy_from_slice(kp.signing_key.as_slice());
        wipe(kp.signing_key.as_mut_slice());
        let mut public = Vec::with_capacity(SIGN_PUB_LEN);
        public.extend_from_slice(&ed.verifying_key().to_bytes());
        public.extend_from_slice(kp.verification_key.as_slice());
        SigningKey {
            seed: *seed,
            ed,
            pq,
            public: Arc::new(public),
        }
    }
    pub fn generate() -> Self {
        Self::from_seed(&random())
    }
    pub fn public(&self) -> &[u8] {
        &self.public
    }
    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIG_LEN);
        out.extend_from_slice(&self.ed.sign(msg).to_bytes());
        // Deterministic variant (zero randomness): one message, one signature.
        let pq =
            ml_dsa_87::sign(&self.pq.0, msg, MLDSA_CONTEXT, [0u8; 32]).expect("context is short");
        out.extend_from_slice(pq.as_slice());
        out
    }
}

/// The seed is wiped; the Ed25519 half wipes itself (ed25519-dalek's `zeroize` feature); the
/// ML-DSA signing key is wiped by `PqSigningKey` when the last clone drops. Working copies that
/// libcrux makes on the stack while signing are not reached.
impl Drop for SigningKey {
    fn drop(&mut self) {
        wipe(&mut self.seed);
    }
}

/// A parsed hybrid public key, for verifying many signatures cheaply.
#[derive(Clone)]
pub struct VerifyKey {
    ed: ed25519_dalek::VerifyingKey,
    pq: Arc<MLDSA87VerificationKey>,
    id: String,
    public: Arc<Vec<u8>>,
}

impl VerifyKey {
    pub fn id(&self) -> String {
        self.id.clone()
    }
    pub fn public(&self) -> &[u8] {
        &self.public
    }
    pub fn from_bytes(public: &[u8]) -> Result<Self> {
        if public.len() != SIGN_PUB_LEN {
            return Err(Error::Crypto("invalid public key length"));
        }
        let ed = ed25519_dalek::VerifyingKey::from_bytes(public[..ED_PUB].try_into().unwrap())
            .map_err(|_| Error::Crypto("invalid public key"))?;
        let pq = MLDSA87VerificationKey::new(
            public[ED_PUB..]
                .try_into()
                .map_err(|_| Error::Crypto("invalid public key"))?,
        );
        Ok(VerifyKey {
            ed,
            pq: Arc::new(pq),
            id: key_id(public),
            public: Arc::new(public.to_vec()),
        })
    }
    /// Both halves must verify: Ed25519 (strict) first, then ML-DSA-87.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        if sig.len() != SIG_LEN {
            return Err(Error::Crypto("bad signature length"));
        }
        let ed_sig = ed25519_dalek::Signature::from_bytes(sig[..64].try_into().unwrap());
        self.ed
            .verify_strict(msg, &ed_sig)
            .map_err(|_| Error::Crypto("bad signature"))?;
        let pq_sig = MLDSA87Signature::new(
            sig[64..]
                .try_into()
                .map_err(|_| Error::Crypto("bad signature"))?,
        );
        ml_dsa_87::verify(&self.pq, msg, MLDSA_CONTEXT, &pq_sig)
            .map_err(|_| Error::Crypto("bad signature"))
    }
    /// Only the classical half: `sig` must be exactly the 64-byte Ed25519 signature (strict).
    ///
    /// For archived objects whose post-quantum half was removed because a hybrid signature over
    /// their hash covers them (a network segment manifest). Never enough on its own: a caller
    /// must also check the object's hash against such a hybrid-signed list.
    pub fn verify_classical(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        if sig.len() != ED_SIG_LEN {
            return Err(Error::Crypto("bad signature length"));
        }
        let ed_sig = ed25519_dalek::Signature::from_bytes(sig.try_into().unwrap());
        self.ed
            .verify_strict(msg, &ed_sig)
            .map_err(|_| Error::Crypto("bad signature"))
    }
}

/// Length of the classical (Ed25519) half of a hybrid signature; it comes first.
pub const ED_SIG_LEN: usize = 64;

/// Short identifier of a public key. Claims name their signer by this id.
pub fn key_id(public: &[u8]) -> String {
    encoding::b64(&sha256(public)[..18])
}

// ---- Hybrid sealed boxes: X25519 + ML-KEM-1024 (FIPS 203) ----------------------------------
//
// Public key = x25519 (32) ‖ ML-KEM-1024 encapsulation key (1568)
// Sealed     = ephemeral x25519 (32) ‖ ML-KEM ciphertext (1568) ‖ iv (12) ‖ AES-256-GCM
// The content key is derived from BOTH shared secrets (plus the full transcript), so
// recovering it requires breaking X25519 *and* ML-KEM. This is what defeats
// "harvest now, decrypt later".

pub const KEM_PUB: usize = 1568;
pub const KEM_CT: usize = 1568;
pub const BOX_PUB_LEN: usize = 32 + KEM_PUB;
/// Ephemeral key, KEM ciphertext and iv: everything in a sealed box before the AES-GCM output.
const BOX_HEADER: usize = 32 + KEM_CT + 12;

/// An expanded ML-KEM-1024 private key that overwrites itself with zeros when dropped. It sits
/// behind an `Arc`, so the wipe runs when the last clone of the `BoxKey` goes.
struct PqBoxKey(MlKem1024PrivateKey);

impl Drop for PqBoxKey {
    fn drop(&mut self) {
        wipe(&mut self.0[0..]);
        #[cfg(test)]
        tests::PQ_WIPES.with(|n| n.set(n.get() + 1));
    }
}

#[derive(Clone)]
pub struct BoxKey {
    seed: [u8; 32],
    x: x25519_dalek::StaticSecret,
    kem: Arc<PqBoxKey>,
    public: Arc<Vec<u8>>,
}

impl BoxKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let x = x25519_dalek::StaticSecret::from(hkdf32(seed, "box/x25519"));
        let mut kem_seed = [0u8; 64];
        kem_seed[..32].copy_from_slice(&hkdf32(seed, "box/ml-kem-1024/d"));
        kem_seed[32..].copy_from_slice(&hkdf32(seed, "box/ml-kem-1024/z"));
        let (mut sk, pk) = mlkem1024::generate_key_pair(kem_seed).into_parts();
        wipe(&mut kem_seed);
        // Copy the private key straight into its heap home, then wipe the returned copy.
        let mut kem = Arc::new(PqBoxKey(MlKem1024PrivateKey::default()));
        Arc::get_mut(&mut kem).expect("just created").0[0..].copy_from_slice(sk.as_slice());
        wipe(&mut sk[0..]);
        let mut public = Vec::with_capacity(BOX_PUB_LEN);
        public.extend_from_slice(x25519_dalek::PublicKey::from(&x).as_bytes());
        public.extend_from_slice(pk.as_slice());
        BoxKey {
            seed: *seed,
            x,
            kem,
            public: Arc::new(public),
        }
    }
    pub fn generate() -> Self {
        Self::from_seed(&random())
    }
    pub fn public(&self) -> &[u8] {
        &self.public
    }
    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }
}

/// The seed is wiped; the X25519 half wipes itself (x25519-dalek's `zeroize` feature); the
/// ML-KEM private key is wiped by `PqBoxKey` when the last clone drops. Working copies that
/// libcrux makes on the stack while opening are not reached.
impl Drop for BoxKey {
    fn drop(&mut self) {
        wipe(&mut self.seed);
    }
}

/// The content key of a sealed box: both shared secrets and the whole transcript.
fn box_key(
    ss_kem: &[u8],
    ss_x: &[u8],
    eph: &[u8],
    kem_ct: &[u8],
    recipient: &[u8],
    context: &str,
) -> [u8; 32] {
    let mut t = Transcript::new("haystash-box:v3");
    t.field(ss_kem)
        .field(ss_x)
        .field(eph)
        .field(kem_ct)
        .field(recipient)
        .str(context);
    hkdf32(&t.into_bytes(), "box/key")
}

/// Seal `plaintext` to `recipient`'s hybrid box key under `context`.
pub fn box_seal(recipient: &[u8], plaintext: &[u8], context: &str) -> Result<Vec<u8>> {
    if recipient.len() != BOX_PUB_LEN {
        return Err(Error::Crypto("invalid box public key"));
    }
    let rx: [u8; 32] = recipient[..32].try_into().unwrap();
    let ek = MlKem1024PublicKey::from(
        <[u8; KEM_PUB]>::try_from(&recipient[32..])
            .map_err(|_| Error::Crypto("invalid box public key"))?,
    );
    if !mlkem1024::validate_public_key(&ek) {
        return Err(Error::Crypto("invalid box public key"));
    }
    let eph = x25519_dalek::StaticSecret::from(random::<32>());
    let eph_pub = x25519_dalek::PublicKey::from(&eph).to_bytes();
    let ss_x = eph.diffie_hellman(&x25519_dalek::PublicKey::from(rx));
    let (ct, ss_kem) = mlkem1024::encapsulate(&ek, random::<32>());
    let kem_ct = ct.as_slice();
    let key = box_key(
        &ss_kem,
        ss_x.as_bytes(),
        &eph_pub,
        kem_ct,
        recipient,
        context,
    );
    let (iv, ct) = seal(&key, plaintext, context.as_bytes());
    let mut out = Vec::with_capacity(BOX_HEADER + ct.len());
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(kem_ct);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a box sealed to `me` under `context`.
pub fn box_open(me: &BoxKey, sealed: &[u8], context: &str) -> Result<Vec<u8>> {
    if sealed.len() < BOX_HEADER + 16 {
        return Err(Error::Crypto("sealed box too short"));
    }
    let eph: [u8; 32] = sealed[..32].try_into().unwrap();
    let kem_ct = &sealed[32..32 + KEM_CT];
    let iv: [u8; 12] = sealed[32 + KEM_CT..BOX_HEADER].try_into().unwrap();
    let ss_x = me.x.diffie_hellman(&x25519_dalek::PublicKey::from(eph));
    if ss_x.as_bytes().iter().all(|&b| b == 0) {
        return Err(Error::Crypto("degenerate key exchange"));
    }
    let ss_kem = mlkem1024::decapsulate(
        &me.kem.0,
        &MlKem1024Ciphertext::from(
            <[u8; KEM_CT]>::try_from(kem_ct).map_err(|_| Error::Crypto("bad KEM ciphertext"))?,
        ),
    );
    let key = box_key(&ss_kem, ss_x.as_bytes(), &eph, kem_ct, me.public(), context);
    open(&key, &iv, &sealed[BOX_HEADER..], context.as_bytes())
}

/// Seal a secret to a recipient's hybrid box key (rule M4, first exit).
pub fn seal_secret(recipient: &[u8], secret: &Secret, context: &str) -> Result<Vec<u8>> {
    box_seal(recipient, &secret.0, context)
}

pub fn open_secret(me: &BoxKey, sealed: &[u8], context: &str) -> Result<Secret> {
    let pt = box_open(me, sealed, context)?;
    Ok(Secret(pt.try_into().map_err(|_| {
        Error::Crypto("sealed secret has wrong length")
    })?))
}

// ---- Size padding --------------------------------------------------------------------------

/// Pad to fixed buckets so ciphertext length reveals little about content.
/// Format: `[u32 BE real length][data][zero padding]`.
pub fn pad(data: &[u8]) -> Vec<u8> {
    let need = data.len() + 4;
    // 256 B, 1 KiB, 2 KiB, then 4 KiB steps to 64 KiB, then 64 KiB steps.
    let bucket = if need <= 256 {
        256
    } else if need <= 1024 {
        1024
    } else if need <= 2048 {
        2048
    } else if need <= 65536 {
        need.div_ceil(4096) * 4096
    } else {
        need.div_ceil(65536) * 65536
    };
    let mut out = Vec::with_capacity(bucket);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out.resize(bucket, 0);
    out
}

pub fn unpad(padded: &[u8]) -> Result<&[u8]> {
    if padded.len() < 4 {
        return Err(Error::Crypto("bad padding"));
    }
    let n = u32::from_be_bytes(padded[..4].try_into().unwrap()) as usize;
    let end = 4usize.checked_add(n).ok_or(Error::Crypto("bad padding"))?; // overflows on 32-bit
    padded.get(4..end).ok_or(Error::Crypto("bad padding"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, MaybeUninit};

    /// Drop `value` in place and read back the 32 bytes at `offset` of what it leaves behind.
    fn left_after_drop<T>(value: T, offset: usize) -> [u8; 32] {
        let mut slot = MaybeUninit::new(value);
        // SAFETY: the slot holds an initialised T, dropped exactly once and never used as a T
        // again; the 32 bytes read are plain bytes inside the slot, written by the drop.
        unsafe {
            std::ptr::drop_in_place(slot.as_mut_ptr());
            std::ptr::read(slot.as_ptr().cast::<u8>().add(offset).cast::<[u8; 32]>())
        }
    }

    /// Drop `value` in place and say whether every byte it leaves behind is zero. Only for
    /// types made of plain bytes with no padding, so every byte is written by the drop.
    fn all_zero_after_drop<T>(value: T) -> bool {
        let mut slot = MaybeUninit::new(value);
        // SAFETY: as in `left_after_drop`; the slot stays alive, and T has no padding.
        unsafe {
            std::ptr::drop_in_place(slot.as_mut_ptr());
            let bytes =
                std::slice::from_raw_parts(slot.as_ptr().cast::<u8>(), std::mem::size_of::<T>());
            bytes.iter().all(|&b| b == 0)
        }
    }

    thread_local! {
        /// How many post-quantum private keys this thread has wiped.
        pub(super) static PQ_WIPES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// Verify `sig` over `msg` with the public key `public`.
    fn verify(public: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        VerifyKey::from_bytes(public)?.verify(msg, sig)
    }

    /// The wire sizes match the library's own ML-DSA-87 / ML-KEM-1024 (NIST level 5) sizes.
    #[test]
    fn wire_sizes_match_the_level_5_parameter_sets() {
        assert_eq!(PQ_PUB, MLDSA87VerificationKey::len());
        assert_eq!(SIG_LEN, 64 + MLDSA87Signature::len());
        assert_eq!(KEM_PUB, MlKem1024PublicKey::len());
        assert_eq!(KEM_CT, MlKem1024Ciphertext::len());
        let sk = SigningKey::from_seed(&[5; 32]);
        assert_eq!(sk.public().len(), SIGN_PUB_LEN);
        assert_eq!(sk.sign(b"m").len(), SIG_LEN);
        let bk = BoxKey::from_seed(&[6; 32]);
        assert_eq!(bk.public().len(), BOX_PUB_LEN);
        assert_eq!(
            box_seal(bk.public(), b"", "c").unwrap().len(),
            32 + KEM_CT + 12 + 16
        );
    }

    /// The post-quantum private keys are overwritten too: all their bytes, and only when the
    /// last clone of the key drops (earlier clones still sign and open).
    #[test]
    fn post_quantum_keys_are_wiped_when_the_last_clone_drops() {
        let sk = SigningKey::from_seed(&[3; 32]);
        let bk = BoxKey::from_seed(&[4; 32]);
        assert!(sk.pq.0.as_slice().iter().any(|&b| b != 0));
        assert!(bk.kem.0.as_slice().iter().any(|&b| b != 0));
        // The wrappers zero every byte of the key they hold.
        assert_eq!(
            std::mem::size_of::<PqSigningKey>(),
            MLDSA87SigningKey::len()
        );
        assert_eq!(std::mem::size_of::<PqBoxKey>(), MlKem1024PrivateKey::len());
        assert!(all_zero_after_drop(PqSigningKey(sk.pq.0.clone())));
        assert!(all_zero_after_drop(PqBoxKey(bk.kem.0.clone())));

        let wipes = || PQ_WIPES.with(|n| n.get());
        let start = wipes();
        let (sk2, bk2) = (sk.clone(), bk.clone());
        drop((sk, bk));
        assert_eq!(wipes(), start, "a clone is still alive");
        verify(sk2.public(), b"m", &sk2.sign(b"m")).unwrap();
        let sealed = box_seal(bk2.public(), b"x", "c").unwrap();
        assert_eq!(box_open(&bk2, &sealed, "c").unwrap(), b"x");
        drop(sk2);
        assert_eq!(wipes(), start + 1);
        drop(bk2);
        assert_eq!(wipes(), start + 2);
    }

    /// Review L4: key material is overwritten when it is dropped.
    #[test]
    fn key_material_is_wiped_on_drop() {
        assert_eq!(left_after_drop(Secret::from_bytes([7; 32]), 0), [0; 32]);
        let seed = [9u8; 32];
        let at = offset_of!(SigningKey, seed);
        assert_eq!(left_after_drop(SigningKey::from_seed(&seed), at), [0; 32]);
        let at = offset_of!(BoxKey, seed);
        assert_eq!(left_after_drop(BoxKey::from_seed(&seed), at), [0; 32]);
    }

    #[test]
    fn aead_detects_tampering_and_wrong_aad() {
        let k = random::<32>();
        let (iv, mut ct) = seal(&k, b"secret", b"aad");
        assert_eq!(open(&k, &iv, &ct, b"aad").unwrap(), b"secret");
        assert!(open(&k, &iv, &ct, b"other").is_err());
        ct[0] ^= 1;
        assert!(open(&k, &iv, &ct, b"aad").is_err());
    }

    #[test]
    fn sealed_box_roundtrip_and_isolation() {
        let alice = BoxKey::generate();
        let eve = BoxKey::generate();
        let s = box_seal(alice.public(), b"column key", "approval").unwrap();
        assert_eq!(box_open(&alice, &s, "approval").unwrap(), b"column key");
        assert!(box_open(&eve, &s, "approval").is_err());
        assert!(box_open(&alice, &s, "other-context").is_err());
        assert_eq!(alice.public().len(), BOX_PUB_LEN);
        // Tampering with either the classical or the post-quantum part breaks it.
        for i in [5usize, 32 + 100] {
            let mut t = s.clone();
            t[i] ^= 1;
            assert!(box_open(&alice, &t, "approval").is_err());
        }
        assert_eq!(BoxKey::from_seed(&alice.seed()).public(), alice.public());
    }

    #[test]
    fn sealed_secrets_round_trip_only_at_their_length() {
        let me = BoxKey::generate();
        let s = Secret::random();
        let sealed = seal_secret(me.public(), &s, "ctx").unwrap();
        assert!(open_secret(&me, &sealed, "ctx").unwrap() == s);
        assert!(open_secret(&me, &sealed, "other").is_err());
        let short = box_seal(me.public(), &[1; 31], "ctx").unwrap();
        assert!(open_secret(&me, &short, "ctx").is_err());
    }

    #[test]
    fn signatures() {
        let k = SigningKey::generate();
        let sig = k.sign(b"m");
        assert_eq!(sig.len(), SIG_LEN);
        assert_eq!(k.public().len(), SIGN_PUB_LEN);
        verify(k.public(), b"m", &sig).unwrap();
        assert!(verify(k.public(), b"n", &sig).is_err());
        assert_eq!(sig, k.sign(b"m"), "deterministic");
        // Each half is necessary: breaking one scheme is not enough.
        let other = SigningKey::generate().sign(b"m");
        let mut mixed = sig.clone();
        mixed[..64].copy_from_slice(&other[..64]);
        assert!(
            verify(k.public(), b"m", &mixed).is_err(),
            "forged classical half"
        );
        let mut mixed = sig.clone();
        mixed[64..].copy_from_slice(&other[64..]);
        assert!(
            verify(k.public(), b"m", &mixed).is_err(),
            "forged post-quantum half"
        );
        assert_eq!(SigningKey::from_seed(&k.seed()).public(), k.public());
    }

    #[test]
    fn padding_buckets_hide_size() {
        assert_eq!(pad(b"a").len(), 256);
        assert_eq!(pad(&[1u8; 200]).len(), 256);
        assert_eq!(pad(&[1u8; 300]).len(), 1024);
        assert_eq!(pad(&[1u8; 3000]).len(), 4096);
        assert_eq!(pad(&[1u8; 9000]).len(), 12288);
        assert_eq!(pad(&[1u8; 70000]).len(), 131072);
        let d = vec![7u8; 5000];
        assert_eq!(unpad(&pad(&d)).unwrap(), &d[..]);
    }

    #[test]
    fn unpad_refuses_a_length_past_the_end() {
        let mut p = u32::MAX.to_be_bytes().to_vec();
        p.extend_from_slice(&[0u8; 16]);
        assert!(unpad(&p).is_err());
        assert!(unpad(&[0, 0, 0]).is_err());
    }
}
