//! Shared test helpers: the RFC 9180 fixture, hex decoding, a fixed-output RNG.
#![allow(dead_code)]

use std::convert::Infallible;

use hpke::rand_core::{TryCryptoRng, TryRng};

pub const FIXTURE: &str = include_str!("../fixtures/rfc9180-p256-hkdfsha256-base.json");

pub const AEAD_AES128GCM: u64 = 1;
pub const AEAD_CHACHA20POLY1305: u64 = 3;

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub struct Encryption {
    pub aad: Vec<u8>,
    pub ct: Vec<u8>,
    pub nonce: Vec<u8>,
    pub pt: Vec<u8>,
}

pub struct Export {
    pub context: Vec<u8>,
    pub len: usize,
    pub value: Vec<u8>,
}

/// One RFC 9180 base-mode vector, decoded.
pub struct Vector {
    pub aead_id: u64,
    pub info: Vec<u8>,
    pub ikm_r: Vec<u8>,
    pub ikm_e: Vec<u8>,
    pub sk_rm: Vec<u8>,
    pub sk_em: Vec<u8>,
    pub pk_rm: Vec<u8>,
    pub pk_em: Vec<u8>,
    pub enc: Vec<u8>,
    pub base_nonce: Vec<u8>,
    pub encryptions: Vec<Encryption>,
    pub exports: Vec<Export>,
}

pub fn vectors() -> Vec<Vector> {
    let doc: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture parses");
    let f = |v: &serde_json::Value, k: &str| hex(v[k].as_str().unwrap_or_else(|| panic!("{k}")));
    doc["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .map(|v| {
            assert_eq!(v["mode"], 0);
            assert_eq!(v["kem_id"], 16);
            assert_eq!(v["kdf_id"], 1);
            Vector {
                aead_id: v["aead_id"].as_u64().unwrap(),
                info: f(v, "info"),
                ikm_r: f(v, "ikmR"),
                ikm_e: f(v, "ikmE"),
                sk_rm: f(v, "skRm"),
                sk_em: f(v, "skEm"),
                pk_rm: f(v, "pkRm"),
                pk_em: f(v, "pkEm"),
                enc: f(v, "enc"),
                base_nonce: f(v, "base_nonce"),
                encryptions: v["encryptions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| Encryption {
                        aad: f(e, "aad"),
                        ct: f(e, "ct"),
                        nonce: f(e, "nonce"),
                        pt: f(e, "pt"),
                    })
                    .collect(),
                exports: v["exports"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| Export {
                        context: f(e, "exporter_context"),
                        len: e["L"].as_u64().unwrap() as usize,
                        value: f(e, "exported_value"),
                    })
                    .collect(),
            }
        })
        .collect()
}

pub fn vector(aead_id: u64) -> Vector {
    vectors()
        .into_iter()
        .find(|v| v.aead_id == aead_id)
        .expect("vector present")
}

/// Returns the given bytes once, then panics. Used to make the sender's ephemeral key equal to
/// DeriveKeyPair(ikmE) as in the vectors: `hpke` generates P-256 keys as
/// DeriveKeyPair(32 random bytes) (`hpke-0.15.1/src/kem.rs`, `gen_keypair_with_rng`).
pub struct FixedRng {
    bytes: Vec<u8>,
    pos: usize,
}

impl FixedRng {
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            pos: 0,
        }
    }

    pub fn fully_consumed(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

impl TryRng for FixedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self.pos + dst.len();
        assert!(
            end <= self.bytes.len(),
            "FixedRng asked for more bytes than it holds"
        );
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}
