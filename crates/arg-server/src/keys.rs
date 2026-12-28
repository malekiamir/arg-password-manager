//! Server secrets (spec 02 section 4.1): the OPAQUE server setup (`oprf_seed` and key pair) and
//! `enum_key`. They stay in a file until the cloud deployment, when a KMS or HSM backend takes
//! over (docs/m2/DESIGN.md section 6).

use std::io::{self, Write};
use std::path::Path;

use arg_crypto::opaque::{ArgS1, opaque_ke::ServerSetup};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The server's long-term secrets.
pub struct ServerKeys {
    pub(crate) setup: ServerSetup<ArgS1>,
    enum_key: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for ServerKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerKeys").finish_non_exhaustive()
    }
}

impl ServerKeys {
    /// Fresh secrets from the OS generator.
    pub fn generate() -> Result<Self, arg_crypto::Error> {
        Ok(Self {
            setup: ServerSetup::new(&mut arg_crypto::random::os_rng()),
            enum_key: Zeroizing::new(arg_crypto::random::array()?),
        })
    }

    /// `serialize(setup) || enum_key`.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(self.setup.serialize().to_vec());
        out.extend_from_slice(&*self.enum_key);
        out
    }

    /// The inverse of [`Self::to_bytes`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, arg_proto::Error> {
        let split = b.len().checked_sub(32).ok_or(arg_proto::Error::Malformed)?;
        let setup =
            ServerSetup::deserialize(&b[..split]).map_err(|_| arg_proto::Error::Malformed)?;
        let mut enum_key = Zeroizing::new([0u8; 32]);
        enum_key.copy_from_slice(&b[split..]);
        Ok(Self { setup, enum_key })
    }

    /// Reads the key file, or creates it with mode 0600 if it does not exist.
    pub fn load_or_create(path: &Path) -> io::Result<Self> {
        match std::fs::read(path) {
            Ok(b) => {
                let b = Zeroizing::new(b);
                Self::from_bytes(&b)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad key file"))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let keys = Self::generate().map_err(|_| io::Error::other("no randomness"))?;
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                options.open(path)?.write_all(&keys.to_bytes())?;
                Ok(keys)
            }
            Err(e) => Err(e),
        }
    }

    /// `server_s_pk`, which clients pin (spec 02 section 2.4).
    pub fn public_key(&self) -> Vec<u8> {
        self.setup.keypair().public().serialize().to_vec()
    }

    /// `HMAC-SHA256(enum_key, len(domain) || domain || "key")`: a server-only key, such as the
    /// one sealing session keys at rest (DESIGN M2 section 6).
    pub(crate) fn derive_key(&self, domain: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&*self.enum_key).expect("32-byte key");
        mac.update(&(domain.len() as u32).to_be_bytes());
        mac.update(domain);
        mac.update(b"key");
        Zeroizing::new(mac.finalize().into_bytes().into())
    }

    /// First 16 bytes of `HMAC-SHA256(enum_key, domain || m)` (spec 02 section 4.4, item 1).
    pub(crate) fn enum_prf(&self, domain: &[u8], m: &[u8]) -> [u8; 16] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&*self.enum_key).expect("32-byte key");
        mac.update(&(domain.len() as u32).to_be_bytes());
        mac.update(domain);
        mac.update(m);
        let full: [u8; 32] = mac.finalize().into_bytes().into();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        // An Id is never zero (spec 00 section 5); the chance is 2^-128.
        if out == [0; 16] {
            out[15] = 1;
        }
        out
    }
}
