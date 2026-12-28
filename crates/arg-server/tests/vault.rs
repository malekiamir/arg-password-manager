//! Sign-up commit (spec 06 section 3.1), reads (03 section 4.3, 01 S-2, 05 section 4.3) and the
//! vault-log compare-and-swap append (05 section 4.2) against PostgreSQL.

mod common;

use arg_proto::Decode;
use arg_proto::auth::{LoginHandle, SessionClass};
use arg_proto::registry::StatementType;
use arg_proto::transport::{ErrorCode, LogEntries, VaultAppend, VaultLog};
use arg_proto::types::{Bytes, Id, List, Text};
use axum::http::{Method, StatusCode};
use common::*;

const PW: &str = "correct horse battery staple";

fn email() -> String {
    format!("u{}@example.test", Id::random().unwrap())
}

fn append_body(entries: Vec<Vec<u8>>, blobs: Vec<Vec<u8>>) -> Vec<u8> {
    use arg_proto::Encode;
    VaultAppend {
        entries: List::new(
            entries
                .into_iter()
                .map(|e| Bytes::new(e).unwrap())
                .collect(),
        )
        .unwrap(),
        blobs: List::new(blobs.into_iter().map(|b| Bytes::new(b).unwrap()).collect()).unwrap(),
    }
    .to_bytes()
}

#[tokio::test]
async fn signup_commit_then_full_session_reads_and_appends() {
    let Some(h) = harness().await else { return };
    let e = email();
    let (mut acct, mut s, statements) = signed_up(&h, &e, PW).await;
    assert_eq!(s.info.session_class, SessionClass::Full);

    let user = hex(acct.user.as_bytes());
    let device = hex(acct.device.device_id.as_bytes());
    let vault = hex(acct.vault.as_bytes());
    let r = h
        .send(s.request(Method::GET, &format!("/v1/devices/{user}"), vec![]))
        .await;
    let list: LogEntries = r.ok();
    assert_eq!(
        list.entries.iter().map(|b| b.to_vec()).collect::<Vec<_>>(),
        vec![statements[0].clone()]
    );
    let wraps: LogEntries = h
        .send(s.request(Method::GET, &format!("/v1/wraps/{device}"), vec![]))
        .await
        .ok();
    assert_eq!(
        wraps.entries.iter().map(|b| b.to_vec()).collect::<Vec<_>>(),
        vec![statements[1].clone()]
    );
    let log: VaultLog = h
        .send(s.request(Method::GET, &format!("/v1/vaults/{vault}/log"), vec![]))
        .await
        .ok();
    assert_eq!(
        log.entries.iter().map(|b| b.to_vec()).collect::<Vec<_>>(),
        vec![statements[2].clone()]
    );
    assert!(log.blobs.is_empty());

    // Two writes in one atomic batch.
    let (w1, b1) = acct.item_write(512);
    let (w2, b2) = acct.item_write(1024);
    let path = format!("/v1/vaults/{vault}/log");
    let r = h
        .send(s.request(
            Method::POST,
            &path,
            append_body(vec![w1.clone(), w2.clone()], vec![b1.clone(), b2.clone()]),
        ))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.code());
    let log: VaultLog = h
        .send(s.request(Method::GET, &format!("{path}?after=0"), vec![]))
        .await
        .ok();
    assert_eq!(
        log.entries.iter().map(|b| b.to_vec()).collect::<Vec<_>>(),
        vec![w1, w2.clone()]
    );
    assert_eq!(
        log.blobs.iter().map(|b| b.to_vec()).collect::<Vec<_>>(),
        vec![b1, b2.clone()]
    );
    let log: VaultLog = h
        .send(s.request(Method::GET, &format!("{path}?after=1"), vec![]))
        .await
        .ok();
    assert_eq!(
        log.entries.iter().map(|b| b.to_vec()).collect::<Vec<_>>(),
        vec![w2]
    );
    assert_eq!(
        log.blobs.iter().map(|b| b.to_vec()).collect::<Vec<_>>(),
        vec![b2]
    );

    // The email handle now resolves to the real account.
    let r = login(
        &h,
        LoginOpts {
            handle: LoginHandle::Email(Text::new(e.clone()).unwrap()),
            class: SessionClass::Full,
            candidate: false,
            device: &acct.device,
            ip: [127, 0, 0, 1],
        },
        PW,
    )
    .await;
    assert!(r.is_ok());
    // A registered address gets the same answer and no code (02 section 4.4, item 3).
    let mailed = h.mail.0.lock().unwrap().len();
    h.signup_code(&e).await;
    assert_eq!(h.mail.0.lock().unwrap().len(), mailed);
}

#[tokio::test]
async fn compare_and_swap_conflict_returns_the_newer_entries() {
    let Some(h) = harness().await else { return };
    let (mut acct, mut s, _) = signed_up(&h, &email(), PW).await;
    let path = format!("/v1/vaults/{}/log", hex(acct.vault.as_bytes()));
    let head = acct.vault_head;
    let (w1, b1) = acct.item_write(512);
    assert_eq!(
        h.send(s.request(Method::POST, &path, append_body(vec![w1.clone()], vec![b1])))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    // A second writer that had not seen w1 extends the old head.
    acct.vault_head = head;
    let (w1b, b1b) = acct.item_write(512);
    let r = h
        .send(s.request(Method::POST, &path, append_body(vec![w1b], vec![b1b])))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let newer = LogEntries::from_bytes(&r.body).unwrap();
    assert_eq!(
        newer.entries.iter().map(|b| b.to_vec()).collect::<Vec<_>>(),
        vec![w1]
    );
}

#[tokio::test]
async fn append_checks_blobs_signer_and_counters() {
    let Some(h) = harness().await else { return };
    let (mut acct, mut s, _) = signed_up(&h, &email(), PW).await;
    let path = format!("/v1/vaults/{}/log", hex(acct.vault.as_bytes()));
    let head = acct.vault_head;
    let counter = acct.counter;
    let retry = |acct: &mut Account| {
        acct.vault_head = head;
        acct.counter = counter;
    };

    // Missing blob, and a blob no entry names.
    let (w, _) = acct.item_write(512);
    h.send(s.request(Method::POST, &path, append_body(vec![w], vec![])))
        .await
        .err(StatusCode::BAD_REQUEST, ErrorCode::HashMismatch);
    retry(&mut acct);
    let (w, b) = acct.item_write(512);
    let extra = aead::<{ arg_proto::vault::ITEM_BOX_MAX }>(528);
    use arg_proto::Encode;
    h.send(s.request(
        Method::POST,
        &path,
        append_body(vec![w], vec![b, extra.to_bytes()]),
    ))
    .await
    .err(StatusCode::BAD_REQUEST, ErrorCode::Malformed);
    // A blob whose size is not a bucket plus the tag: 3.4 refuses the entry (4.2, step 5)
    // before the blob checks of step 6.
    retry(&mut acct);
    let (w, b) = acct.item_write(500);
    h.send(s.request(Method::POST, &path, append_body(vec![w], vec![b])))
        .await
        .err(StatusCode::BAD_REQUEST, ErrorCode::Malformed);
    // A reused signer counter: equivocation (00 section 7.4, step 6).
    retry(&mut acct);
    acct.counter -= 1;
    let (w, b) = acct.item_write(512);
    h.send(s.request(Method::POST, &path, append_body(vec![w], vec![b])))
        .await
        .err(StatusCode::BAD_REQUEST, ErrorCode::Equivocation);
    // Nothing was stored.
    let log: VaultLog = h
        .send(s.request(Method::GET, &format!("{path}?after=0"), vec![]))
        .await
        .ok();
    assert!(log.entries.is_empty());
}

#[tokio::test]
async fn commit_rejects_a_genesis_for_another_key_and_bad_possession() {
    let Some(h) = harness().await else { return };
    let (user, _device, mut staged) = staged_signup(&h, &email(), PW).await;
    // Statements signed by a device other than the one that logged in.
    let (_, statements) = signup_statements(user, Device::new());
    h.send(staged.request(Method::POST, "/v1/signup/commit", commit_body(&statements)))
        .await
        .err(StatusCode::BAD_REQUEST, ErrorCode::UnknownSigner);
    // Only two statements.
    h.send(staged.request(
        Method::POST,
        "/v1/signup/commit",
        commit_body(&statements[..2]),
    ))
    .await
    .err(StatusCode::BAD_REQUEST, ErrorCode::Malformed);
}

#[tokio::test]
async fn sessions_reach_only_their_own_class_and_account() {
    let Some(h) = harness().await else { return };
    let (a, mut sa, _) = signed_up(&h, &email(), PW).await;
    let (b, mut sb, _) = signed_up(&h, &email(), PW).await;
    // Another account's vault, device list and wraps.
    let vault_a = format!("/v1/vaults/{}/log", hex(a.vault.as_bytes()));
    h.send(sb.request(Method::GET, &vault_a, vec![]))
        .await
        .err(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    h.send(sb.request(
        Method::GET,
        &format!("/v1/devices/{}", hex(a.user.as_bytes())),
        vec![],
    ))
    .await
    .err(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    h.send(sb.request(
        Method::GET,
        &format!("/v1/wraps/{}", hex(a.device.device_id.as_bytes())),
        vec![],
    ))
    .await
    .err(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    // A full session cannot commit a sign-up.
    h.send(sa.request(Method::POST, "/v1/signup/commit", vec![]))
        .await
        .err(StatusCode::FORBIDDEN, ErrorCode::Unauthorized);
    // A staged_confirmation session cannot read vaults.
    let (_u, _d, mut staged) = staged_signup(&h, &email(), PW).await;
    h.send(staged.request(Method::GET, &vault_a, vec![]))
        .await
        .err(StatusCode::FORBIDDEN, ErrorCode::Unauthorized);
    let _ = (b, StatementType::VaultWrite);
}
