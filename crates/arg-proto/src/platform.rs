//! Structures of spec 07 that are in use: the key health check (3.3) and the record that a
//! `device_activation` entry carries (2.5, 3.17). The activation exchange itself comes with M6.

use crate::types::{Hash, Id};

arg_struct! {
    /// What the key health check signs (spec 07 section 3.3, step 3), under
    /// `arg/S1/sig/key-self-test`.
    pub struct KeySelfTest {
        /// The suite.
        pub suite: u16,
        /// The device whose `DK_sig` is checked.
        pub device_id: Id,
        /// `Random(32)`.
        pub challenge: [u8; 32],
    }
}

arg_struct! {
    /// `ActivationRecord` (spec 07 section 2.5), 170 bytes: what an activator confirmed about a
    /// device's TPM. The activator is the signer of the statement that carries it.
    pub struct ActivationRecord {
        /// Blinded commitment to the endorsement key.
        pub ek_commit: [u8; 32],
        /// The attestation key's TPM name.
        pub ak_name: [u8; 34],
        /// SHA-256 of the DER root certificate that ended the endorsement chain.
        pub root_id: [u8; 32],
        /// `KeyHash(0x0001, sig_pk)` of the device.
        pub sig_key_hash: Hash,
        /// `KeyHash(0x0002, enc_pk)` of the device.
        pub enc_key_hash: Hash,
        /// The activator's clock, advisory.
        pub activated_at: u64,
    }
}
