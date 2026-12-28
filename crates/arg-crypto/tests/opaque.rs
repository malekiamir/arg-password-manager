//! OPAQUE checks required before the core's OPAQUE module is accepted (spec 02 section 2.2,
//! the rows marked "M1 test"), and the RFC 9807 P256-SHA256 vectors C.1.5, C.1.6 and C.2.3
//! (spec 02 section 6.2, item 1).

use arg_crypto::opaque::{ArgS1, context, opaque_ke};
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup, errors::ProtocolError,
    ksf::Identity,
};

const DEPLOYMENT: &[u8] = b"arg-test-deployment";

struct Run {
    export_key: Vec<u8>,
    upload: Vec<u8>,
    record: ServerRegistration<ArgS1>,
}

fn register(setup: &ServerSetup<ArgS1>, password: &[u8], user: &[u8], cred_id: &[u8]) -> Run {
    let mut rng = arg_crypto::random::os_rng();
    let start = ClientRegistration::<ArgS1>::start(&mut rng, password).unwrap();
    let resp = ServerRegistration::<ArgS1>::start(setup, start.message, cred_id).unwrap();
    let ids = Identifiers {
        client: Some(user),
        server: Some(DEPLOYMENT),
    };
    let fin = start
        .state
        .finish(
            &mut rng,
            password,
            resp.message,
            ClientRegistrationFinishParameters::new(ids, None),
        )
        .unwrap();
    let upload = fin.message.serialize().to_vec();
    Run {
        export_key: fin.export_key.to_vec(),
        record: ServerRegistration::finish(fin.message),
        upload,
    }
}

struct Login {
    ke1: usize,
    ke2: usize,
    ke3: usize,
    result: Result<(Vec<u8>, Vec<u8>), ()>,
}

fn login(
    setup: &ServerSetup<ArgS1>,
    record: Option<ServerRegistration<ArgS1>>,
    password: &[u8],
    user: &[u8],
    cred_id: &[u8],
) -> Login {
    let mut rng = arg_crypto::random::os_rng();
    let ctx = context();
    let start = ClientLogin::<ArgS1>::start(&mut rng, password).unwrap();
    let ke1 = start.message.serialize().len();
    let server_ids = Identifiers {
        client: Some(user),
        server: Some(DEPLOYMENT),
    };
    let s = ServerLogin::start(
        &mut rng,
        setup,
        record,
        start.message,
        cred_id,
        ServerLoginParameters {
            context: Some(&ctx),
            identifiers: server_ids,
        },
    )
    .unwrap();
    let ke2 = s.message.serialize().len();
    let client_ids = Identifiers {
        client: Some(user),
        server: Some(DEPLOYMENT),
    };
    let fin = start.state.finish(
        &mut rng,
        password,
        s.message,
        ClientLoginFinishParameters::new(Some(&ctx), client_ids, None),
    );
    match fin {
        Ok(f) => {
            let ke3 = f.message.serialize().len();
            let server_fin = s
                .state
                .finish(
                    f.message,
                    ServerLoginParameters {
                        context: Some(&ctx),
                        identifiers: server_ids,
                    },
                )
                .unwrap();
            assert_eq!(server_fin.session_key.to_vec(), f.session_key.to_vec());
            assert_eq!(
                f.server_s_pk.serialize().to_vec(),
                setup.keypair().public().serialize().to_vec()
            );
            Login {
                ke1,
                ke2,
                ke3,
                result: Ok((f.export_key.to_vec(), f.session_key.to_vec())),
            }
        }
        Err(ProtocolError::InvalidLoginError) => Login {
            ke1,
            ke2,
            ke3: 0,
            result: Err(()),
        },
        Err(e) => panic!("unexpected error {e:?}"),
    }
}

/// Spec 02 section 2.2: sizes, `export_key` equality, the four failures, and re-registration.
/// Each registration or login runs Argon2id with the ARG-S1 costs.
#[test]
fn spec02_m1_rows() {
    let setup = ServerSetup::<ArgS1>::new(&mut arg_crypto::random::os_rng());
    let (user, cred) = (b"user-0000000001", b"cred-1");
    let r1 = register(&setup, b"correct horse", user, cred);
    assert_eq!(r1.upload.len(), 129);
    assert_eq!(r1.export_key.len(), 32);

    let ok = login(
        &setup,
        Some(r1.record.clone()),
        b"correct horse",
        user,
        cred,
    );
    assert_eq!((ok.ke1, ok.ke2, ok.ke3), (98, 259, 32));
    let (export, session) = ok.result.unwrap();
    assert_eq!(export, r1.export_key);
    assert_eq!(session.len(), 32);

    assert!(
        login(&setup, Some(r1.record.clone()), b"wrong horse", user, cred)
            .result
            .is_err()
    );
    assert!(
        login(
            &setup,
            Some(r1.record.clone()),
            b"correct horse",
            b"user-0000000002",
            cred
        )
        .result
        .is_err()
    );
    assert!(
        login(&setup, None, b"correct horse", user, cred)
            .result
            .is_err()
    );

    // Same password, same credential identifier: new export_key, same masking_key.
    let r2 = register(&setup, b"correct horse", user, cred);
    assert_ne!(r2.export_key, r1.export_key);
    assert_eq!(r2.upload[33..65], r1.upload[33..65]);
    // Same password, new credential identifier: new export_key and masking_key; the old record
    // under the new identifier fails.
    let r3 = register(&setup, b"correct horse", user, b"cred-2");
    assert_ne!(r3.export_key, r1.export_key);
    assert_ne!(r3.upload[33..65], r1.upload[33..65]);
    assert!(
        login(&setup, Some(r1.record), b"correct horse", user, b"cred-2")
            .result
            .is_err()
    );
}

// RFC 9807 vectors with the identity KSF, through the public API. A scripted RNG feeds the
// vectors' random values in the order `opaque-ke` consumes them.

struct VectorSuite;
impl opaque_ke::CipherSuite for VectorSuite {
    type OprfCs = p256::NistP256;
    type KeyExchange = opaque_ke::TripleDh<p256::NistP256, sha2::Sha256>;
    type Ksf = Identity;
}

struct ScriptRng(Vec<u8>);
impl rand_core::TryRng for ScriptRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        assert!(dst.len() <= self.0.len(), "script exhausted");
        let rest = self.0.split_off(dst.len());
        dst.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}
impl rand_core::TryCryptoRng for ScriptRng {}
impl ScriptRng {
    fn of(parts: &[&[u8]]) -> Self {
        Self(parts.concat())
    }
    fn done(&self) {
        assert!(self.0.is_empty(), "{} scripted bytes unused", self.0.len());
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/rfc9807-p256.json")).unwrap()
}

fn get(v: &serde_json::Value, group: &str, name: &str) -> Vec<u8> {
    hex(v[group][name]
        .as_str()
        .unwrap_or_else(|| panic!("{group}/{name}")))
}

fn real_vector(name: &str) {
    let doc = vectors();
    let v = &doc["vectors"][name];
    let i = |n: &str| get(v, "Input Values", n);
    let o = |n: &str| get(v, "Output Values", n);
    let ctx = hex(v["Configuration"]["Context"].as_str().unwrap());
    let client_id = v["Input Values"]["client_identity"].as_str().map(hex);
    let server_id = v["Input Values"]["server_identity"].as_str().map(hex);
    let ids = || Identifiers {
        client: client_id.as_deref(),
        server: server_id.as_deref(),
    };

    // Server setup: oprf_seed || server_private_key || dummy_pk (any valid key for real vectors).
    let setup_bytes = [
        i("oprf_seed"),
        i("server_private_key"),
        i("server_public_key"),
    ]
    .concat();
    let setup = ServerSetup::<VectorSuite>::deserialize(&setup_bytes).unwrap();

    let mut rng = ScriptRng::of(&[&i("blind_registration")]);
    let reg = ClientRegistration::<VectorSuite>::start(&mut rng, &i("password")).unwrap();
    rng.done();
    assert_eq!(reg.message.serialize().to_vec(), o("registration_request"));
    let resp = ServerRegistration::<VectorSuite>::start(
        &setup,
        RegistrationRequest::deserialize(&o("registration_request")).unwrap(),
        &i("credential_identifier"),
    )
    .unwrap();
    assert_eq!(
        resp.message.serialize().to_vec(),
        o("registration_response")
    );
    let mut rng = ScriptRng::of(&[&i("envelope_nonce")]);
    let fin = reg
        .state
        .finish(
            &mut rng,
            &i("password"),
            RegistrationResponse::deserialize(&o("registration_response")).unwrap(),
            ClientRegistrationFinishParameters::new(ids(), None),
        )
        .unwrap();
    rng.done();
    assert_eq!(fin.message.serialize().to_vec(), o("registration_upload"));
    assert_eq!(fin.export_key.to_vec(), o("export_key"));
    let record = ServerRegistration::finish(
        RegistrationUpload::<VectorSuite>::deserialize(&o("registration_upload")).unwrap(),
    );

    let mut rng = ScriptRng::of(&[
        &i("blind_login"),
        &i("client_keyshare_seed"),
        &i("client_nonce"),
    ]);
    let cl = ClientLogin::<VectorSuite>::start(&mut rng, &i("password")).unwrap();
    rng.done();
    assert_eq!(cl.message.serialize().to_vec(), o("KE1"));
    // `ServerLogin::start` always builds the dummy record (constant time), which reads a
    // 32-byte masking key before the vector's values even when a real record is given.
    let mut rng = ScriptRng::of(&[
        &[0u8; 32],
        &i("masking_nonce"),
        &i("server_keyshare_seed"),
        &i("server_nonce"),
    ]);
    let sl = ServerLogin::start(
        &mut rng,
        &setup,
        Some(record),
        CredentialRequest::deserialize(&o("KE1")).unwrap(),
        &i("credential_identifier"),
        ServerLoginParameters {
            context: Some(&ctx),
            identifiers: ids(),
        },
    )
    .unwrap();
    rng.done();
    assert_eq!(sl.message.serialize().to_vec(), o("KE2"));
    let mut rng = ScriptRng::of(&[]);
    let cf = cl
        .state
        .finish(
            &mut rng,
            &i("password"),
            CredentialResponse::deserialize(&o("KE2")).unwrap(),
            ClientLoginFinishParameters::new(Some(&ctx), ids(), None),
        )
        .unwrap();
    assert_eq!(cf.message.serialize().to_vec(), o("KE3"));
    assert_eq!(cf.export_key.to_vec(), o("export_key"));
    assert_eq!(cf.session_key.to_vec(), o("session_key"));
    let sf = sl
        .state
        .finish(
            CredentialFinalization::deserialize(&o("KE3")).unwrap(),
            ServerLoginParameters {
                context: Some(&ctx),
                identifiers: ids(),
            },
        )
        .unwrap();
    assert_eq!(sf.session_key.to_vec(), o("session_key"));
}

#[test]
fn rfc9807_c_1_5() {
    real_vector("C.1.5");
}

#[test]
fn rfc9807_c_1_6() {
    real_vector("C.1.6");
}

/// C.2.3, the fake (unknown account) vector: the server answers from its dummy record.
#[test]
fn rfc9807_c_2_3() {
    let doc = vectors();
    let v = &doc["vectors"]["C.2.3"];
    let i = |n: &str| get(v, "Input Values", n);
    let ctx = hex(v["Configuration"]["Context"].as_str().unwrap());
    let (c, s) = (i("client_identity"), i("server_identity"));
    let ids = Identifiers {
        client: Some(&c),
        server: Some(&s),
    };
    // dummy_pk is the vector's client_public_key.
    let setup_bytes = [
        i("oprf_seed"),
        i("server_private_key"),
        i("client_public_key"),
    ]
    .concat();
    let setup = ServerSetup::<VectorSuite>::deserialize(&setup_bytes).unwrap();
    let mut rng = ScriptRng::of(&[
        &i("masking_key"),
        &i("masking_nonce"),
        &i("server_keyshare_seed"),
        &i("server_nonce"),
    ]);
    let sl = ServerLogin::start(
        &mut rng,
        &setup,
        None,
        CredentialRequest::deserialize(&i("KE1")).unwrap(),
        &i("credential_identifier"),
        ServerLoginParameters {
            context: Some(&ctx),
            identifiers: ids,
        },
    )
    .unwrap();
    rng.done();
    assert_eq!(
        sl.message.serialize().to_vec(),
        get(v, "Output Values", "KE2")
    );
}
