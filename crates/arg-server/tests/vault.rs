//! Sign-up commit (spec 06 section 3.1), reads (03 section 4.3, 01 S-2, 05 section 4.3) and the
//! vault-log compare-and-swap append (05 section 4.2) against PostgreSQL.

mod common;

use arg_proto::auth::{LoginHandle, SessionClass};
use arg_proto::registry::StatementType;
use arg_proto::transport::{
    AccountInfo, AccountKeyWrapsList, ErrorCode, LogEntries, VaultAppend, VaultLog,
};
use arg_proto::types::{Bytes, Id, List, Text};
use arg_proto::vault::OwnerKind;
use arg_proto::{Decode, Encode};
use axum::http::{Method, StatusCode};
use common::*;

const PW: &str = "correct horse battery staple";

fn email() -> String {
    format!("u{}@example.test", Id::random().unwrap())
}

fn append_body(entries: Vec<Vec<u8>>, blobs: Vec<Vec<u8>>) -> Vec<u8> {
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

/// 05 section 4.2, step 3: a further vault comes as its genesis alone, signed by the session's
/// device for its own user.
#[tokio::test]
async fn a_user_creates_further_vaults() {
    let Some(h) = harness().await else { return };
    let (mut a, mut sa, _) = signed_up(&h, &email(), PW).await;
    let (mut b, mut sb, _) = signed_up(&h, &email(), PW).await;
    let path = |v: &Id| format!("/v1/vaults/{}/log", hex(v.as_bytes()));
    let personal = OwnerKind::Personal;
    let (work, other) = (Id::random().unwrap(), Id::random().unwrap());

    // What is refused, each signed anew. Nothing of it stays.
    let (bad, malformed) = (StatusCode::BAD_REQUEST, ErrorCode::Malformed);
    let denied = (StatusCode::FORBIDDEN, ErrorCode::Unauthorized);
    let own = a.vault_genesis(work, personal, a.user).to_bytes();
    let (next, blob) = a.item_write(512);
    let for_family = a
        .vault_genesis(work, OwnerKind::Organization, a.user)
        .to_bytes();
    let for_b = a.vault_genesis(work, personal, b.user).to_bytes();
    let by_b = b.vault_genesis(work, personal, b.user).to_bytes();
    for (i, (entries, blobs, (status, error))) in [
        (vec![own.clone(), next], vec![], (bad, malformed)),
        (vec![own.clone()], vec![blob], (bad, malformed)),
        (vec![for_family], vec![], denied),
        (vec![for_b], vec![], (bad, malformed)),
        (vec![by_b.clone()], vec![], denied),
    ]
    .into_iter()
    .enumerate()
    {
        let body = append_body(entries, blobs);
        let r = h.send(sa.request(Method::POST, &path(&work), body)).await;
        assert_eq!((r.status, r.code()), (status, Some(error)), "{i}");
    }
    // For another vault than the path names.
    let body = append_body(vec![own.clone()], vec![]);
    h.send(sa.request(Method::POST, &path(&other), body.clone()))
        .await
        .err(bad, ErrorCode::ChainMismatch);
    h.send(sa.request(Method::GET, &path(&work), vec![]))
        .await
        .err(StatusCode::NOT_FOUND, ErrorCode::NotFound);

    let r = h
        .send(sa.request(Method::POST, &path(&work), body.clone()))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.code());
    let log: VaultLog = h
        .send(sa.request(Method::GET, &path(&work), vec![]))
        .await
        .ok();
    assert_eq!((log.entries.len(), log.blobs.len()), (1, 0));
    assert_eq!(log.entries[0][..], own[..]);
    let info: AccountInfo = h
        .send(sa.request(Method::GET, "/v1/account", vec![]))
        .await
        .ok();
    let mut both = [a.vault, work];
    both.sort();
    assert_eq!(info.vaults[..], both[..]);
    let info: AccountInfo = h
        .send(sb.request(Method::GET, "/v1/account", vec![]))
        .await
        .ok();
    assert_eq!(info.vaults[..], [b.vault]);

    // The same id again: a conflict for its owner, and for another user it is not there.
    let again = a.vault_genesis(work, personal, a.user).to_bytes();
    for bytes in [own, again] {
        let body = append_body(vec![bytes], vec![]);
        let r = h.send(sa.request(Method::POST, &path(&work), body)).await;
        assert_eq!(r.status, StatusCode::CONFLICT);
    }
    for r in [
        sb.request(Method::POST, &path(&work), append_body(vec![by_b], vec![])),
        sb.request(Method::GET, &path(&work), vec![]),
    ] {
        h.send(r)
            .await
            .err(StatusCode::NOT_FOUND, ErrorCode::NotFound);
    }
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
    let (acct, statements) = signup_statements(user, Device::new());
    h.send(staged.request(
        Method::POST,
        "/v1/signup/commit",
        commit_body(&acct.detached, &statements),
    ))
    .await
    .err(StatusCode::BAD_REQUEST, ErrorCode::UnknownSigner);
    // Only two statements.
    h.send(staged.request(
        Method::POST,
        "/v1/signup/commit",
        commit_body(&acct.detached, &statements[..2]),
    ))
    .await
    .err(StatusCode::BAD_REQUEST, ErrorCode::Malformed);
}

/// The server stores a list entry only with exactly what it names by hash (03 section 2.2): a
/// wrap missing here would be missing at the next recovery.
#[tokio::test]
async fn commit_wants_what_the_genesis_names() {
    let Some(h) = harness().await else { return };
    let (user, device, mut staged) = staged_signup(&h, &email(), PW).await;
    let (acct, statements) = signup_statements(user, device);
    let right = acct.detached.clone();
    let mut other_wrap = right.clone();
    let w = other_wrap.wraps.as_mut().unwrap();
    w.recovery_wrap.ciphertext = Bytes::new(vec![7; 48]).unwrap();
    let mut other_evidence = right.clone();
    other_evidence.evidence = Some(Bytes::new(vec![7; 300]).unwrap());
    let mut no_wraps = right.clone();
    no_wraps.wraps = None;
    let mut no_evidence = right.clone();
    no_evidence.evidence = None;
    for (detached, code) in [
        (other_wrap, ErrorCode::HashMismatch),
        (other_evidence, ErrorCode::HashMismatch),
        (no_wraps, ErrorCode::Malformed),
        (no_evidence, ErrorCode::Malformed),
    ] {
        h.send(staged.request(
            Method::POST,
            "/v1/signup/commit",
            commit_body(&detached, &statements),
        ))
        .await
        .err(StatusCode::BAD_REQUEST, code);
    }
    // Nothing was stored, so the right one still goes through.
    let r = h
        .send(staged.request(
            Method::POST,
            "/v1/signup/commit",
            commit_body(&right, &statements),
        ))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "commit: {:?}", r.code());
}

/// What the list names goes to the account's own devices only: not to another account, and not
/// to somebody who has the password but no accepted device (03 section 4.3). The evidence goes
/// to nobody yet.
#[tokio::test]
async fn wrapped_account_keys_go_to_own_devices_only() {
    let Some(h) = harness().await else { return };
    let e = email();
    let (a, mut sa, _) = signed_up(&h, &e, PW).await;
    let (_, mut sb, _) = signed_up(&h, &email(), PW).await;
    let path = "/v1/account/wraps";
    let own: AccountKeyWrapsList = h.send(sa.request(Method::GET, path, vec![])).await.ok();
    assert_eq!(&own.wraps[..], &[a.detached.wraps.clone().unwrap()]);
    let none: AccountKeyWrapsList = h
        .send(sa.request(Method::GET, &format!("{path}?after=1"), vec![]))
        .await
        .ok();
    assert!(none.wraps.is_empty());
    let others: AccountKeyWrapsList = h.send(sb.request(Method::GET, path, vec![])).await.ok();
    assert_ne!(&others.wraps[..], &own.wraps[..]);

    let mut pending = login(
        &h,
        LoginOpts {
            handle: LoginHandle::Email(Text::new(e).unwrap()),
            class: SessionClass::PendingDevice,
            candidate: true,
            device: &Device::new(),
            ip: [198, 51, 100, 7],
        },
        PW,
    )
    .await
    .map_err(|e| e.map(|r| r.code()))
    .expect("pending login");
    h.send(pending.request(Method::GET, path, vec![]))
        .await
        .err(StatusCode::FORBIDDEN, ErrorCode::Unauthorized);
    // It reads the list itself, which holds none of it.
    let list = h
        .send(pending.request(
            Method::GET,
            &format!("/v1/devices/{}", hex(a.user.as_bytes())),
            vec![],
        ))
        .await;
    assert_eq!(list.status, StatusCode::OK);
    let wrap = &a.detached.wraps.as_ref().unwrap().recovery_wrap.ciphertext;
    let evidence = a.detached.evidence.as_ref().unwrap();
    for secret in [&wrap[..], &evidence[..]] {
        assert!(!list.body.windows(secret.len()).any(|w| w == secret));
    }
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
