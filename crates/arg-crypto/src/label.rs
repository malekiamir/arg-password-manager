//! Domain-separation labels (docs/spec/00-overview.md section 6).
//!
//! Each function class has its own label type, so a label can only be passed to the function
//! family it was registered for (section 6.1, rule 2). The constructors check the
//! `arg/S1/<class>/` prefix, the length limit and the character set at compile time.

/// `EncLabel(l) = u32(len(l)) || l` (section 2.1).
pub fn enc_label(label: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + label.len());
    out.extend_from_slice(&(label.len() as u32).to_be_bytes());
    out.extend_from_slice(label.as_bytes());
    out
}

const fn valid(label: &str, class: &str) -> bool {
    let l = label.as_bytes();
    let c = class.as_bytes();
    let head = b"arg/S1/";
    if l.len() > 60 || l.len() <= head.len() + c.len() + 1 {
        return false;
    }
    let mut i = 0;
    while i < head.len() {
        if l[i] != head[i] {
            return false;
        }
        i += 1;
    }
    let mut j = 0;
    while j < c.len() {
        if l[head.len() + j] != c[j] {
            return false;
        }
        j += 1;
    }
    if l[head.len() + c.len()] != b'/' {
        return false;
    }
    let mut k = head.len() + c.len() + 1;
    while k < l.len() {
        let b = l[k];
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'/') {
            return false;
        }
        k += 1;
    }
    true
}

macro_rules! label_class {
    ($(#[$doc:meta])* $name:ident, $class:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $name(&'static str);

        impl $name {
            /// Checks the label at compile time when used in a `const`.
            pub const fn new(label: &'static str) -> Self {
                assert!(valid(label, $class), "label violates docs/spec/00-overview.md section 6.1");
                Self(label)
            }
            /// The label text.
            pub const fn as_str(&self) -> &'static str {
                self.0
            }
            /// `EncLabel(l)`.
            pub fn encoded(&self) -> Vec<u8> {
                enc_label(self.0)
            }
        }
    };
}

label_class!(
    /** `hash` class: labelled hashes. */
    HashLabel,
    "hash"
);
label_class!(
    /** `kdf` class: HKDF `info` prefixes. */
    KdfLabel,
    "kdf"
);
label_class!(
    /** `aead` class: AEAD associated-data prefixes. */
    AeadLabel,
    "aead"
);
label_class!(
    /** `hpke` class: HPKE `info`. */
    HpkeLabel,
    "hpke"
);
label_class!(
    /** `sig` class: signature message prefixes. */
    SigLabel,
    "sig"
);
label_class!(
    /** `mac` class: HMAC message prefixes. */
    MacLabel,
    "mac"
);
label_class!(
    /** `opaque` class: the RFC 9807 `Context`. */
    OpaqueLabel,
    "opaque"
);
label_class!(
    /** `noise` class: Noise prologue prefixes (docs/spec/08-extension.md section 2.2). */
    NoiseLabel,
    "noise"
);
label_class!(
    /** `test` class: accepted only by test builds (section 6.1, rule 7). */
    TestLabel,
    "test"
);

/// The label registry of docs/spec/00-overview.md section 6.2. Retired labels are listed as
/// comments only, so they cannot be used. "Foreseen" labels are not defined until their owning
/// section confirms them.
#[allow(missing_docs)]
pub mod reg {
    use super::*;

    // Hashes
    pub const HASH_STATEMENT: HashLabel = HashLabel::new("arg/S1/hash/statement");
    pub const HASH_PUBLIC_KEY: HashLabel = HashLabel::new("arg/S1/hash/public-key");
    pub const HASH_CIPHERTEXT: HashLabel = HashLabel::new("arg/S1/hash/ciphertext");
    pub const HASH_ENROLLMENT_QR: HashLabel = HashLabel::new("arg/S1/hash/enrollment-qr");
    pub const HASH_SAS_COMMIT: HashLabel = HashLabel::new("arg/S1/hash/sas-commit");
    pub const HASH_RECOVERY_KIT_CHECKSUM: HashLabel =
        HashLabel::new("arg/S1/hash/recovery-kit-checksum");
    pub const HASH_ATTESTATION_NONCE: HashLabel = HashLabel::new("arg/S1/hash/attestation-nonce");
    pub const HASH_EK_COMMITMENT: HashLabel = HashLabel::new("arg/S1/hash/ek-commitment");
    pub const HASH_FINGERPRINT: HashLabel = HashLabel::new("arg/S1/hash/fingerprint");
    pub const HASH_ITEM_KEY_COMMIT: HashLabel = HashLabel::new("arg/S1/hash/item-key-commit");
    pub const HASH_VAULT_KEY_COMMIT: HashLabel = HashLabel::new("arg/S1/hash/vault-key-commit");
    pub const HASH_PAIRING_CODE_CHECKSUM: HashLabel =
        HashLabel::new("arg/S1/hash/pairing-code-checksum");
    // M4-05: a device list keeps only this hash of the evidence (07 section 2.3; spec v0.13).
    pub const HASH_ATTESTATION_EVIDENCE: HashLabel =
        HashLabel::new("arg/S1/hash/attestation-evidence");

    // Key derivation. Retired: arg/S1/kdf/cache-key.
    pub const KDF_KEK_MP: KdfLabel = KdfLabel::new("arg/S1/kdf/kek-mp");
    pub const KDF_AK_WRAP: KdfLabel = KdfLabel::new("arg/S1/kdf/ak-wrap");
    pub const KDF_UEK: KdfLabel = KdfLabel::new("arg/S1/kdf/uek");
    pub const KDF_RECOVERY_SIG: KdfLabel = KdfLabel::new("arg/S1/kdf/recovery-sig");
    pub const KDF_RECOVERY_ENC: KdfLabel = KdfLabel::new("arg/S1/kdf/recovery-enc");
    pub const KDF_GROUP: KdfLabel = KdfLabel::new("arg/S1/kdf/group");
    pub const KDF_LOCAL_UNLOCK_AUTH: KdfLabel = KdfLabel::new("arg/S1/kdf/local-unlock-auth");
    pub const KDF_LOCAL_UNLOCK_KEY: KdfLabel = KdfLabel::new("arg/S1/kdf/local-unlock-key");
    pub const KDF_INVITE_MAC_KEY: KdfLabel = KdfLabel::new("arg/S1/kdf/invite-mac-key");
    pub const KDF_SAS: KdfLabel = KdfLabel::new("arg/S1/kdf/sas");
    pub const KDF_SESSION: KdfLabel = KdfLabel::new("arg/S1/kdf/session");
    pub const KDF_PAIRING_PSK: KdfLabel = KdfLabel::new("arg/S1/kdf/pairing-psk");

    // AEAD. Retired: arg/S1/aead/org-metadata.
    pub const AEAD_ITEM: AeadLabel = AeadLabel::new("arg/S1/aead/item");
    pub const AEAD_ITEM_KEY: AeadLabel = AeadLabel::new("arg/S1/aead/item-key");
    pub const AEAD_AK_UNDER_KEK: AeadLabel = AeadLabel::new("arg/S1/aead/ak-under-kek");
    pub const AEAD_AK_CHAIN: AeadLabel = AeadLabel::new("arg/S1/aead/ak-chain");
    pub const AEAD_VAULT_KEY_UNDER_AK: AeadLabel = AeadLabel::new("arg/S1/aead/vault-key-under-ak");
    pub const AEAD_VAULT_KEY_CHAIN: AeadLabel = AeadLabel::new("arg/S1/aead/vault-key-chain");
    pub const AEAD_LOCAL_UNLOCK: AeadLabel = AeadLabel::new("arg/S1/aead/local-unlock");
    pub const AEAD_LOCAL_UNLOCK_LUK: AeadLabel = AeadLabel::new("arg/S1/aead/local-unlock-luk");
    pub const AEAD_CACHE_KEY: AeadLabel = AeadLabel::new("arg/S1/aead/cache-key");
    // DECISIONS.md M-08: each value of the plain SQLite cache, under `CK` (spec v0.3).
    pub const AEAD_CACHE_RECORD: AeadLabel = AeadLabel::new("arg/S1/aead/cache-record");
    pub const AEAD_VAULT_METADATA: AeadLabel = AeadLabel::new("arg/S1/aead/vault-metadata");

    // HPKE. Foreseen and not defined: vault-key-to-device, item-key-to-device-inner.
    pub const HPKE_AK_TO_DEVICE: HpkeLabel = HpkeLabel::new("arg/S1/hpke/ak-to-device");
    pub const HPKE_AK_TO_RECOVERY_KIT: HpkeLabel = HpkeLabel::new("arg/S1/hpke/ak-to-recovery-kit");
    pub const HPKE_AK_TO_RECOVERY_DESIGNEE: HpkeLabel =
        HpkeLabel::new("arg/S1/hpke/ak-to-recovery-designee");
    pub const HPKE_AK_TO_RECOVERED_DEVICE: HpkeLabel =
        HpkeLabel::new("arg/S1/hpke/ak-to-recovered-device");
    pub const HPKE_VAULT_KEY_TO_USER: HpkeLabel = HpkeLabel::new("arg/S1/hpke/vault-key-to-user");
    pub const HPKE_VAULT_KEY_TO_GROUP: HpkeLabel = HpkeLabel::new("arg/S1/hpke/vault-key-to-group");
    pub const HPKE_GROUP_KEY_TO_USER: HpkeLabel = HpkeLabel::new("arg/S1/hpke/group-key-to-user");
    pub const HPKE_ITEM_KEY_TO_USER: HpkeLabel = HpkeLabel::new("arg/S1/hpke/item-key-to-user");
    pub const HPKE_ITEM_KEY_TO_DEVICE: HpkeLabel = HpkeLabel::new("arg/S1/hpke/item-key-to-device");
    pub const HPKE_CACHE_KEY_TO_DEVICE: HpkeLabel =
        HpkeLabel::new("arg/S1/hpke/cache-key-to-device");
    pub const HPKE_EMERGENCY_ACCESS: HpkeLabel = HpkeLabel::new("arg/S1/hpke/emergency-access");
    pub const HPKE_LOCAL_UNLOCK: HpkeLabel = HpkeLabel::new("arg/S1/hpke/local-unlock");
    pub const HPKE_QUICK_UNLOCK: HpkeLabel = HpkeLabel::new("arg/S1/hpke/quick-unlock");
    pub const HPKE_ACTIVATION_EK: HpkeLabel = HpkeLabel::new("arg/S1/hpke/activation-ek");

    // Signatures
    pub const SIG_DEVICE_LIST_ENTRY: SigLabel = SigLabel::new("arg/S1/sig/device-list-entry");
    pub const SIG_ROSTER_ENTRY: SigLabel = SigLabel::new("arg/S1/sig/roster-entry");
    pub const SIG_CHECKPOINT: SigLabel = SigLabel::new("arg/S1/sig/checkpoint");
    pub const SIG_KEY_WRAP: SigLabel = SigLabel::new("arg/S1/sig/key-wrap");
    pub const SIG_GRANT: SigLabel = SigLabel::new("arg/S1/sig/grant");
    pub const SIG_GRANT_REVOCATION: SigLabel = SigLabel::new("arg/S1/sig/grant-revocation");
    pub const SIG_ROTATION_QUEUE_ENTRY: SigLabel = SigLabel::new("arg/S1/sig/rotation-queue-entry");
    pub const SIG_VAULT_WRITE: SigLabel = SigLabel::new("arg/S1/sig/vault-write");
    pub const SIG_ENROLLMENT_HANDOVER: SigLabel = SigLabel::new("arg/S1/sig/enrollment-handover");
    pub const SIG_RECOVERY_REQUEST: SigLabel = SigLabel::new("arg/S1/sig/recovery-request");
    pub const SIG_EMERGENCY_ACCESS_REQUEST: SigLabel =
        SigLabel::new("arg/S1/sig/emergency-access-request");
    pub const SIG_INVITE_ACCEPTANCE: SigLabel = SigLabel::new("arg/S1/sig/invite-acceptance");
    pub const SIG_SESSION_AUTH: SigLabel = SigLabel::new("arg/S1/sig/session-auth");
    pub const SIG_REQUEST: SigLabel = SigLabel::new("arg/S1/sig/request");
    pub const SIG_KEY_POSSESSION: SigLabel = SigLabel::new("arg/S1/sig/key-possession");
    pub const SIG_RECOVERY_SESSION: SigLabel = SigLabel::new("arg/S1/sig/recovery-session");
    pub const SIG_KEY_SELF_TEST: SigLabel = SigLabel::new("arg/S1/sig/key-self-test");
    pub const SIG_ACTIVATION_OFFER: SigLabel = SigLabel::new("arg/S1/sig/activation-offer");
    pub const SIG_ACTIVATION_CHALLENGE: SigLabel = SigLabel::new("arg/S1/sig/activation-challenge");

    // MAC, OPAQUE
    pub const MAC_INVITE_ORG: MacLabel = MacLabel::new("arg/S1/mac/invite-org");
    pub const MAC_INVITE_JOINER: MacLabel = MacLabel::new("arg/S1/mac/invite-joiner");
    pub const MAC_REQUEST: MacLabel = MacLabel::new("arg/S1/mac/request");
    pub const MAC_ENROLLMENT_OFFER: MacLabel = MacLabel::new("arg/S1/mac/enrollment-offer");
    pub const MAC_ACTIVATION_RESPONSE: MacLabel = MacLabel::new("arg/S1/mac/activation-response");
    pub const OPAQUE_CONTEXT: OpaqueLabel = OpaqueLabel::new("arg/S1/opaque/context");

    // Noise prologues. `arg-channel` uses them, and also compiles without this crate.
    pub const NOISE_PAIRING: NoiseLabel = NoiseLabel::new("arg/S1/noise/pairing");
    pub const NOISE_SESSION: NoiseLabel = NoiseLabel::new("arg/S1/noise/session");

    // Test only
    #[cfg(any(test, feature = "test-vectors"))]
    pub const TEST_EXAMPLE: TestLabel = TestLabel::new("arg/S1/test/example");
    #[cfg(any(test, feature = "test-vectors"))]
    pub const TEST_STATE_DIGEST: TestLabel = TestLabel::new("arg/S1/test/state-digest");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enc_label_matches_spec_example() {
        // docs/spec/00-overview.md section 4.5, item 2.
        let e = reg::TEST_EXAMPLE.encoded();
        assert_eq!(e[..4], [0, 0, 0, 0x13]);
        assert_eq!(&e[4..], b"arg/S1/test/example");
        assert_eq!(reg::OPAQUE_CONTEXT.encoded().len(), 25);
    }

    #[test]
    fn validity_rules() {
        assert!(valid("arg/S1/aead/item", "aead"));
        assert!(!valid("arg/S1/aead/item", "hpke"));
        assert!(!valid("arg/S1/aead/Item", "aead"));
        assert!(!valid("arg/S1/aead/", "aead"));
        assert!(!valid("arg/S2/aead/item", "aead"));
        assert!(!valid(&"arg/S1/aead/x".repeat(6), "aead"));
    }
}
