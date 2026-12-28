//! The two handshakes and the transport messages (08 section 2.2), on `snow`'s state machine.
//!
//! `snow` gets its primitives from here: the crates that the rest of Arg uses, with keys that are
//! wiped when they are dropped. What `snow` copies for itself is not wiped (08 section 3.11).

use core::cell::Cell;

use arg_proto::Error as Spec;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce};
use curve25519_dalek::MontgomeryPoint;
use sha2::{Digest, Sha256};
use snow::params::{CipherChoice, DHChoice, HashChoice};
use snow::resolvers::CryptoResolver;
use snow::types::{Cipher, Dh, Hash, Random};
use snow::{Builder, HandshakeState, TransportState};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Key};

/// The pairing handshake: neither side knows the other's key, both have the code.
const PAIRING: &str = "Noise_XXpsk3_25519_ChaChaPoly_SHA256";
/// The session handshake: both sides know the other's key.
const SESSION: &str = "Noise_KK_25519_ChaChaPoly_SHA256";
const TAG: usize = 16;

/// The end of a port. The extension starts both handshakes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Noise's initiator.
    Extension,
    /// Noise's responder.
    App,
}

/// The X25519 public key of `private`.
pub fn public_key(private: &Key) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(**private).to_bytes()
}

/// A handshake that has not finished. Boxed, so that moving it leaves no copy of its keys behind.
pub struct Handshake(Box<HandshakeState>);

fn failed(_: snow::Error) -> Error {
    Spec::HandshakeFailed.into()
}

impl Handshake {
    /// The pairing handshake. [`Handshake::set_psk`] must follow before message 3.
    pub fn pairing(
        role: Role,
        prologue: &[u8],
        private: &Key,
        one_time: Key,
    ) -> Result<Self, Error> {
        Self::start(PAIRING, role, prologue, private, None, one_time)
    }

    /// The session handshake with the holder of the key `peer`.
    pub fn session(
        role: Role,
        prologue: &[u8],
        private: &Key,
        peer: &[u8; 32],
        one_time: Key,
    ) -> Result<Self, Error> {
        Self::start(SESSION, role, prologue, private, Some(peer), one_time)
    }

    fn start(
        name: &str,
        role: Role,
        prologue: &[u8],
        private: &Key,
        peer: Option<&[u8; 32]>,
        one_time: Key,
    ) -> Result<Self, Error> {
        let primitives = Primitives(Cell::new(Some(one_time)));
        let mut b = Builder::with_resolver(name.parse().map_err(failed)?, Box::new(primitives))
            .prologue(prologue)
            .and_then(|b| b.local_private_key(&private[..]))
            .map_err(failed)?;
        if let Some(peer) = peer {
            b = b.remote_public_key(peer).map_err(failed)?;
        }
        match role {
            Role::Extension => b.build_initiator(),
            Role::App => b.build_responder(),
        }
        .map(|state| Self(Box::new(state)))
        .map_err(failed)
    }

    /// The key that pairing message 3 mixes in.
    pub fn set_psk(&mut self, psk: &Key) -> Result<(), Error> {
        #[cfg(feature = "lock-scan")]
        crate::scan::note("the pre-shared key", &psk[..]);
        self.0.set_psk(3, &psk[..]).map_err(failed)
    }

    /// The next message, with an empty payload. Each has a fixed length `N`.
    pub fn write<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0; N];
        match self.0.write_message(&[], &mut out) {
            Ok(len) if len == N => Ok(out),
            _ => Err(Spec::HandshakeFailed.into()),
        }
    }

    /// Verifies the other side's message, which must be `N` bytes long and so has no payload.
    pub fn read<const N: usize>(&mut self, message: &[u8]) -> Result<(), Error> {
        if message.len() != N {
            return Err(Spec::HandshakeFailed.into());
        }
        self.0
            .read_message(message, &mut [])
            .map(|_| ())
            .map_err(failed)
    }

    /// The other side's static public key, once it is known.
    pub fn peer(&self) -> Result<[u8; 32], Error> {
        self.0
            .get_remote_static()
            .and_then(|k| k.try_into().ok())
            .ok_or(Error::Protocol(Spec::HandshakeFailed))
    }

    /// The hash that both sides have after the last message, for the vectors.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn hash(&self) -> [u8; 32] {
        self.0
            .get_handshake_hash()
            .try_into()
            .expect("SHA-256 has 32 bytes")
    }

    /// The transport keys, after the last message.
    pub fn finish(self) -> Result<Transport, Error> {
        (*self.0)
            .into_transport_mode()
            .map(Transport)
            .map_err(failed)
    }
}

/// A finished handshake's two keys and their counters.
pub struct Transport(TransportState);

impl Transport {
    /// Encrypts the next message. Fails with `Malformed` above 65,519 bytes.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = vec![0; plaintext.len() + TAG];
        self.0
            .write_message(plaintext, &mut out)
            .map_err(|_| Spec::Malformed)?;
        Ok(out)
    }

    /// Decrypts the other side's next message, or fails with `DecryptFailed`.
    pub fn open(&mut self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut out = Zeroizing::new(vec![0; message.len().saturating_sub(TAG)]);
        self.0
            .read_message(message, &mut out)
            .map_err(|_| Spec::DecryptFailed)?;
        Ok(out)
    }
}

/// The primitives, and the one-time private key of one handshake.
struct Primitives(Cell<Option<Key>>);

impl CryptoResolver for Primitives {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(OneTime(self.0.take())))
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        matches!(choice, DHChoice::Curve25519).then(|| Box::<X25519>::default() as _)
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        matches!(choice, HashChoice::SHA256).then(|| Box::<Sha>::default() as _)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        matches!(choice, CipherChoice::ChaChaPoly)
            .then(|| Box::new(ChaChaPoly(ChaCha20Poly1305::new(&[0; 32].into()))) as _)
    }
}

/// `snow`'s only source of randomness: it hands out the one-time private key once.
struct OneTime(Option<Key>);

impl Random for OneTime {
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), snow::Error> {
        match self.0.take() {
            Some(key) if key.len() == out.len() => out.copy_from_slice(&key[..]),
            _ => return Err(snow::Error::Rng),
        }
        Ok(())
    }
}

#[derive(Default)]
struct X25519 {
    private: Key,
    public: [u8; 32],
}

impl Dh for X25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        32
    }

    fn priv_len(&self) -> usize {
        32
    }

    fn set(&mut self, private: &[u8]) {
        // `snow` has compared the length with `priv_len`.
        self.private.copy_from_slice(private);
        #[cfg(feature = "lock-scan")]
        crate::scan::note("a browser's channel key", private);
        self.public = public_key(&self.private);
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        rng.try_fill_bytes(&mut self.private[..])?;
        #[cfg(feature = "lock-scan")]
        crate::scan::note("a one-time private key", &self.private[..]);
        self.public = public_key(&self.private);
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn privkey(&self) -> &[u8] {
        &self.private[..]
    }

    /// An all-zero result is not an error (08 section 2.2, rule 3).
    fn dh(&self, public: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        // `snow` passes a buffer with room for longer keys.
        let public = public.first_chunk::<32>().ok_or(snow::Error::Dh)?;
        let mut shared = MontgomeryPoint(*public).mul_clamped(*self.private);
        out[..32].copy_from_slice(shared.as_bytes());
        #[cfg(feature = "lock-scan")]
        crate::scan::note("a shared secret", shared.as_bytes());
        shared.zeroize();
        Ok(())
    }
}

struct ChaChaPoly(ChaCha20Poly1305);

/// Four zero bytes, then the counter, least significant byte first (Noise section 12.3).
fn nonce(n: u64) -> Nonce {
    let mut b = [0; 12];
    b[4..].copy_from_slice(&n.to_le_bytes());
    b.into()
}

impl Cipher for ChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; 32]) {
        self.0 = ChaCha20Poly1305::new(key.into());
    }

    fn encrypt(&self, n: u64, ad: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let (text, rest) = out.split_at_mut(plaintext.len());
        text.copy_from_slice(plaintext);
        let tag = self
            .0
            .encrypt_inout_detached(&nonce(n), ad, text.into())
            .expect("a Noise message is far below the cipher's limit");
        rest[..TAG].copy_from_slice(&tag);
        plaintext.len() + TAG
    }

    fn decrypt(
        &self,
        n: u64,
        ad: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let (text, tag) = ciphertext
            .split_last_chunk::<TAG>()
            .ok_or(snow::Error::Decrypt)?;
        let out = &mut out[..text.len()];
        out.copy_from_slice(text);
        self.0
            .decrypt_inout_detached(&nonce(n), ad, out.into(), tag.into())
            .map_err(|_| snow::Error::Decrypt)?;
        Ok(text.len())
    }
}

#[derive(Default)]
struct Sha(Sha256);

impl Hash for Sha {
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
        self.0 = Sha256::new();
    }

    fn input(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn result(&mut self, out: &mut [u8]) {
        out[..32].copy_from_slice(&self.0.finalize_reset());
    }

    /// The same as `snow`'s own (Noise section 4.3), which cannot say what it returns.
    #[cfg(feature = "lock-scan")]
    fn hkdf(
        &mut self,
        chaining_key: &[u8],
        input: &[u8],
        outputs: usize,
        out1: &mut [u8],
        out2: &mut [u8],
        out3: &mut [u8],
    ) {
        let mut key = Key::default();
        self.hmac(chaining_key, input, &mut key[..]);
        let mut data = Zeroizing::new([0; 33]);
        let mut before = 0;
        for (n, out) in (1..=outputs).zip([&mut *out1, &mut *out2, &mut *out3]) {
            data[before] = n as u8;
            self.hmac(&key[..], &data[..=before], out);
            data[..32].copy_from_slice(&out[..32]);
            before = 32;
        }
        let names = match (outputs, input) {
            // `Split()`, at the end of a handshake.
            (2, []) => ["a transport key", "a transport key"],
            _ => ["a chaining key", "a handshake key"],
        };
        crate::scan::note(names[0], out1);
        crate::scan::note(names[1], if outputs == 3 { out3 } else { out2 });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// From `snow` 0.10.3, `tests/vectors/`: the vectors of the two protocols used here, by
    /// `cacophony` (an independent implementation in Haskell) and by `snow`.
    const VECTORS: &str = include_str!("../tests/noise-vectors.json");

    fn hex(v: &Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(v: &Value) -> Key {
        Key::new(hex(v).try_into().unwrap())
    }

    fn side(v: &Value, role: Role) -> Handshake {
        let name = &v["protocol_name"];
        let me = match role {
            Role::Extension => "init",
            Role::App => "resp",
        };
        let field = |f: &str| &v[format!("{me}_{f}")];
        let peer = &v[format!("{me}_remote_static")];
        let peer: Option<[u8; 32]> = (!peer.is_null()).then(|| hex(peer).try_into().unwrap());
        let mut h = Handshake::start(
            name.as_str().unwrap(),
            role,
            &hex(field("prologue")),
            &key(field("static")),
            peer.as_ref(),
            key(field("ephemeral")),
        )
        .unwrap();
        if name == PAIRING {
            h.set_psk(&key(&field("psks")[0])).unwrap();
        }
        h
    }

    #[test]
    fn official_vectors() {
        let all: Value = serde_json::from_str(VECTORS).unwrap();
        let all = all["vectors"].as_array().unwrap();
        let mut seen = Vec::new();
        for v in all {
            let (mut i, mut r) = (side(v, Role::Extension), side(v, Role::App));
            seen.push(v["protocol_name"].as_str().unwrap());
            let mut messages = v["messages"].as_array().unwrap().iter().enumerate();
            let mut out = [0; 1024];
            let mut got = [0; 1024];
            while !i.0.is_handshake_finished() {
                let (at, m) = messages.next().unwrap();
                let (from, to) = if at % 2 == 0 {
                    (&mut i, &mut r)
                } else {
                    (&mut r, &mut i)
                };
                let len = from.0.write_message(&hex(&m["payload"]), &mut out).unwrap();
                assert_eq!(out[..len], hex(&m["ciphertext"]), "message {at}");
                let len = to.0.read_message(&out[..len], &mut got).unwrap();
                assert_eq!(got[..len], hex(&m["payload"]));
            }
            assert_eq!(i.hash(), r.hash());
            if !v["handshake_hash"].is_null() {
                assert_eq!(i.hash().to_vec(), hex(&v["handshake_hash"]));
            }
            assert_eq!(i.peer().unwrap(), public_key(&key(&v["resp_static"])));
            assert_eq!(r.peer().unwrap(), public_key(&key(&v["init_static"])));
            let (mut i, mut r) = (i.finish().unwrap(), r.finish().unwrap());
            for (at, m) in messages {
                let (from, to) = if at % 2 == 0 {
                    (&mut i, &mut r)
                } else {
                    (&mut r, &mut i)
                };
                let sealed = from.seal(&hex(&m["payload"])).unwrap();
                assert_eq!(sealed, hex(&m["ciphertext"]), "message {at}");
                assert_eq!(to.open(&sealed).unwrap()[..], hex(&m["payload"]));
            }
        }
        assert_eq!(seen, [SESSION, PAIRING, SESSION]);
    }

    /// RFC 7748 section 6.1, and the all-zero result, which is not an error.
    #[test]
    fn x25519() {
        let bytes = |s: &str| hex(&Value::from(s));
        let end = |private: &str| {
            let mut dh = X25519::default();
            dh.set(&bytes(private));
            dh
        };
        let a = end("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b = end("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        assert_eq!(
            a.pubkey(),
            bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            b.pubkey(),
            bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        let shared = bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        let mut out = [0; 56];
        for (me, them) in [(&a, &b), (&b, &a)] {
            me.dh(them.pubkey(), &mut out).unwrap();
            assert_eq!(out[..32], shared);
        }
        a.dh(&[0; 32], &mut out).unwrap();
        assert_eq!(out[..32], [0; 32]);
    }

    #[test]
    fn the_one_time_key_is_handed_out_once() {
        let mut rng = OneTime(Some(Key::new([5; 32])));
        let mut out = [0; 32];
        rng.try_fill_bytes(&mut out).unwrap();
        assert_eq!(out, [5; 32]);
        assert_eq!(rng.try_fill_bytes(&mut out), Err(snow::Error::Rng));
    }
}
