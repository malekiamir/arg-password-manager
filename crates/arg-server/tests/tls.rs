//! TLS 1.3 (docs/m2/DESIGN.md section 6): the server completes a TLS 1.3 handshake and serves
//! requests over it. Needs no database: `/healthz` touches none, and the pool is lazy.
#![cfg(feature = "tls")]

use std::sync::Arc;

use arg_server::{AppState, Config, DevMailer, ServerKeys};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = vec![tag];
    match n {
        0..=127 => out.push(n as u8),
        128..=255 => out.extend([0x81, n as u8]),
        _ => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn oid(body: &[u8]) -> Vec<u8> {
    der(0x06, body)
}

/// A throwaway self-signed P-256 certificate for `localhost`: `(certificate, PKCS #8 key)`.
fn self_signed() -> (Vec<u8>, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    // ecdsa-with-SHA256, id-ecPublicKey, prime256v1, commonName, subjectAltName,
    // extKeyUsage, serverAuth.
    let ecdsa_sha256 = seq(&[oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let name = seq(&[der(
        0x31,
        &seq(&[oid(&[0x55, 0x04, 0x03]), der(0x0c, b"arg test")]),
    )]);
    let validity = seq(&[der(0x17, b"250101000000Z"), der(0x18, b"20991231235959Z")]);
    let spki = seq(&[
        seq(&[
            oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        ]),
        der(0x03, &[&[0u8][..], kp.public_key().as_ref()].concat()),
    ]);
    let san = seq(&[
        oid(&[0x55, 0x1d, 0x11]),
        der(0x04, &seq(&[der(0x82, b"localhost")])),
    ]);
    let eku = seq(&[
        oid(&[0x55, 0x1d, 0x25]),
        der(
            0x04,
            &seq(&[oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]),
        ),
    ]);
    let tbs = seq(&[
        der(0xa0, &der(0x02, &[2])),
        der(0x02, &[0x01, 0x23]),
        ecdsa_sha256.clone(),
        name.clone(),
        validity,
        name,
        spki,
        der(0xa3, &seq(&[san, eku])),
    ]);
    let sig = kp.sign(&rng, &tbs).unwrap();
    let cert = seq(&[
        tbs,
        ecdsa_sha256,
        der(0x03, &[&[0u8][..], sig.as_ref()].concat()),
    ]);
    (cert, pkcs8.as_ref().to_vec())
}

#[tokio::test]
async fn serves_tls_1_3() {
    let (cert, key) = self_signed();
    let server_config = arg_server::tls_config_der(
        vec![CertificateDer::from(cert.clone())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    )
    .unwrap();
    let db = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://arg@localhost/never-connected")
        .unwrap();
    let state = AppState::new(
        db,
        ServerKeys::generate().unwrap(),
        Config::new("arg-test-deployment"),
        Arc::new(DevMailer::stderr()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(arg_server::serve_tls(
        listener,
        server_config,
        arg_server::router(state),
        async {
            let _ = stopped.await;
        },
    ));

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert)).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("handshake");
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    tls.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.starts_with("HTTP/1.1 204"), "{reply}");

    // A client that does not trust the certificate fails the handshake.
    let stranger = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(RootCertStore::empty())
    .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    assert!(
        tokio_rustls::TlsConnector::from(Arc::new(stranger))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .is_err()
    );

    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}
