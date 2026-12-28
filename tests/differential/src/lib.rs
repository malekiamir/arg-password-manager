//! Differential tests: arg-crypto (RustCrypto) against aws-lc-rs (AWS-LC) on the same inputs
//! (docs/m1/DESIGN.md section 8.6, "Differential cryptography"). Every disagreement is a bug
//! in one of the two, or in how Arg calls it.
//!
//! Inputs are deterministic: each is a SHA-256 chain from a fixed seed, so a failure names an
//! iteration that reproduces.

#[cfg(test)]
mod tests {
    use arg_crypto::ecdsa;
    use arg_crypto::kdf;
    use arg_crypto::keys::SoftwareKeyPair;
    use arg_crypto::label::reg::{KDF_AK_WRAP, KDF_SESSION, SIG_DEVICE_LIST_ENTRY, SIG_KEY_WRAP};
    use aws_lc_rs::{agreement, digest, hkdf, signature};
    use signature::KeyPair as _;

    const ROUNDS: u32 = 1000;

    /// `len` deterministic bytes for (`what`, `i`).
    fn bytes(what: &str, i: u32, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut block = 0u32;
        while out.len() < len {
            let mut input = what.as_bytes().to_vec();
            input.extend_from_slice(&i.to_be_bytes());
            input.extend_from_slice(&block.to_be_bytes());
            out.extend_from_slice(digest::digest(&digest::SHA256, &input).as_ref());
            block += 1;
        }
        out.truncate(len);
        out
    }

    /// A valid private scalar for (`what`, `i`): retries until arg-crypto accepts one.
    fn key_pair(what: &str, i: u32) -> (Vec<u8>, SoftwareKeyPair) {
        (0..)
            .map(|k| bytes(what, i * 16 + k, 32))
            .find_map(|b| SoftwareKeyPair::from_private(&b).ok().map(|kp| (b, kp)))
            .expect("a valid scalar")
    }

    fn aws_ecdh_public(private: &[u8]) -> Vec<u8> {
        let sk = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, private)
            .expect("aws-lc accepts the scalar");
        sk.compute_public_key()
            .expect("public key")
            .as_ref()
            .to_vec()
    }

    fn aws_ecdh(private: &[u8], peer: &[u8]) -> Option<Vec<u8>> {
        let sk = agreement::PrivateKey::from_private_key(&agreement::ECDH_P256, private).ok()?;
        let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, peer);
        agreement::agree(&sk, peer, (), |z| Ok(z.to_vec())).ok()
    }

    #[test]
    fn ecdh_agrees() {
        for i in 0..ROUNDS {
            let (a_raw, a) = key_pair("ecdh-a", i);
            let (b_raw, b) = key_pair("ecdh-b", i);
            // Public-key derivation.
            assert_eq!(
                a.public().to_vec(),
                aws_ecdh_public(&a_raw),
                "public key, round {i}"
            );
            // The shared secret, computed by each library from each side.
            let z_arg = a.ecdh_z(b.public()).expect("arg ecdh");
            let z_aws = aws_ecdh(&b_raw, a.public()).expect("aws ecdh");
            assert_eq!(z_arg.to_vec(), z_aws, "shared secret, round {i}");
            // A point that is not on the curve: both refuse.
            let mut bad = b.public().to_vec();
            bad[64] ^= 1;
            let bad_arr: [u8; 65] = bad.clone().try_into().unwrap();
            assert!(
                a.ecdh_z(&bad_arr).is_err(),
                "arg accepted an off-curve point, round {i}"
            );
            assert!(
                aws_ecdh(&a_raw, &bad).is_none(),
                "aws accepted an off-curve point, round {i}"
            );
        }
    }

    /// `EncLabel(l) || m`, what both libraries hash and sign.
    fn labelled(label: &arg_crypto::label::SigLabel, m: &[u8]) -> Vec<u8> {
        let mut out = label.encoded();
        out.extend_from_slice(m);
        out
    }

    fn aws_verify(public: &[u8], message: &[u8], sig: &[u8]) -> bool {
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, public)
            .verify(message, sig)
            .is_ok()
    }

    #[test]
    fn ecdsa_agrees() {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let labels = [SIG_DEVICE_LIST_ENTRY, SIG_KEY_WRAP];
        let mut high_s_seen = 0;
        for i in 0..ROUNDS {
            let (raw, kp) = key_pair("ecdsa", i);
            let label = &labels[(i % 2) as usize];
            let m = bytes("ecdsa-m", i, (i % 97) as usize);
            let message = labelled(label, &m);

            // arg-crypto signs (RFC 6979, low-S); AWS-LC verifies.
            let sig = ecdsa::sign(&kp, *label, &m).expect("arg sign");
            assert!(
                aws_verify(kp.public(), &message, &sig),
                "aws rejects arg's signature, round {i}"
            );

            // AWS-LC signs (random nonce, either S); arg-crypto accepts it exactly when it is
            // low-S, and accepts its low-S form.
            let aws_kp = signature::EcdsaKeyPair::from_private_key_and_public_key(
                &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                &raw,
                kp.public(),
            )
            .expect("aws key pair");
            assert_eq!(
                aws_kp.public_key().as_ref(),
                kp.public(),
                "public key, round {i}"
            );
            let aws_sig: [u8; 64] = aws_kp
                .sign(&rng, &message)
                .expect("aws sign")
                .as_ref()
                .try_into()
                .expect("64 bytes");
            let low = if ecdsa::is_canonical(&aws_sig) {
                aws_sig
            } else {
                high_s_seen += 1;
                assert!(
                    ecdsa::verify(kp.public(), *label, &m, &aws_sig).is_err(),
                    "arg accepted a high-S signature, round {i}"
                );
                ecdsa::high_s_variant(&aws_sig)
            };
            ecdsa::verify(kp.public(), *label, &m, &low).expect("arg rejects aws's signature");
            assert!(
                aws_verify(kp.public(), &message, &low),
                "aws rejects the low-S form, round {i}"
            );

            // A changed message: both refuse.
            let mut other = m.clone();
            other.push(0);
            assert!(ecdsa::verify(kp.public(), *label, &other, &sig).is_err());
            assert!(!aws_verify(kp.public(), &labelled(label, &other), &sig));
        }
        // AWS-LC's nonces are random, so about half its signatures are high-S.
        assert!(high_s_seen > 0, "no high-S signature in {ROUNDS} rounds");
    }

    struct Len(usize);

    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }

    fn aws_hkdf(ikm: &[u8], salt: &[u8], info: &[&[u8]], len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
            .extract(ikm)
            .expand(info, Len(len))
            .expect("aws expand")
            .fill(&mut out)
            .expect("aws fill");
        out
    }

    #[test]
    fn hkdf_agrees() {
        let labels = [KDF_AK_WRAP, KDF_SESSION];
        for i in 0..ROUNDS {
            let label = labels[(i % 2) as usize];
            let ikm = bytes("hkdf-ikm", i, 1 + (i % 64) as usize);
            // Every third round has no salt: arg-crypto then uses 32 zero bytes, which HMAC
            // treats the same as an empty key.
            let salt = if i % 3 == 0 {
                Vec::new()
            } else {
                bytes("hkdf-salt", i, 32)
            };
            let ctx = bytes("hkdf-ctx", i, (i % 80) as usize);
            let len = 1 + (i as usize * 37) % 200;
            let ours = kdf::derive(label, &ikm, &salt, &ctx, len).expect("arg derive");
            let theirs = aws_hkdf(&ikm, &salt, &[&label.encoded(), &ctx], len);
            assert_eq!(ours.to_vec(), theirs, "round {i}");
        }
        // The largest output HKDF-SHA256 allows.
        let ours = kdf::derive(KDF_SESSION, b"ikm", b"salt", b"ctx", 8160).expect("8160 bytes");
        assert_eq!(
            ours.to_vec(),
            aws_hkdf(b"ikm", b"salt", &[&KDF_SESSION.encoded(), b"ctx"], 8160)
        );
    }
}
