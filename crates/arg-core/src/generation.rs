//! Account-key generations on the client: creating generation `n+1` (01 section 3.4), password
//! change and same-password re-registration (02 sections 3.6, 3.7; 06 section 3.6), and
//! answering wrap requests (06 section 3.4.7).

use std::path::Path;

use arg_crypto::Secret;
use arg_proto::auth::{SessionClass, StepUpOperation};
use arg_proto::envelope::{
    ChainLink, Checked, Expectation, MemoryState, Verdict, VerifiedState, verify,
};
use arg_proto::keys::{
    AccountKeyGeneration, AccountKeyRef, AccountKeyWraps, DeviceKeyRef, KeyWrapPayload,
    RotationReason, WrapKind,
};
use arg_proto::logs::{Detached, DeviceList, DeviceListPayload, RecoveryKitRecord};
use arg_proto::registry::{KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::transport::{RegisterCommit, WrapUpload};
use arg_proto::types::{Bytes, Id, List};
use arg_proto::{Decode, Encode};
use zeroize::Zeroizing;

use crate::account::{self, Stored};
use crate::keys::{
    AccountKey, Device, kek_mp, open_device_wrap, own_inner, same_account_key, seal_inner,
    seal_recovery_wrap, seal_to_device,
};
use crate::session::Session;
use crate::transport::Api;
use crate::{Config, Error, Unlocked, devlist, password, session};

/// A statement's exact bytes and its verification.
type Signed = (Vec<u8>, Checked);

/// Generation `n+1`, built and verified locally, not yet committed.
pub(crate) struct NewGeneration {
    /// `AK_(n+1)`.
    pub ak: AccountKey,
    /// The device-list entry carrying the record.
    pub entry: Signed,
    /// What the record names by hash, for the server and this device's chain.
    pub detached: AccountKeyWraps,
    /// One kind `0x0001` wrap per active device.
    pub wraps: Vec<Signed>,
    /// The list after the entry.
    pub list: DeviceList,
}

fn proto(e: arg_proto::Error) -> Error {
    Error::Protocol(e)
}

pub(crate) fn verify_new(
    bytes: &[u8],
    expect: &Expectation<'_>,
    state: &MemoryState,
) -> Result<Checked, Error> {
    match verify(bytes, expect, state)? {
        Verdict::New(c) => Ok(*c),
        Verdict::Redelivery(_) => Err(proto(arg_proto::Error::Duplicate)),
    }
}

/// 01 section 3.4, steps 2 to 4: the record of `next`, which follows `ak`, for the kit that is
/// active once its entry is applied, and the two wraps it names.
pub(crate) fn next_record(
    next: &AccountKey,
    ak: &AccountKey,
    reason: RotationReason,
    kit: &RecoveryKitRecord,
) -> Result<(AccountKeyGeneration, AccountKeyWraps), Error> {
    let wraps = AccountKeyWraps {
        generation: next.generation,
        previous_wrap: Some(next.chain_wrap(ak)?),
        recovery_wrap: seal_recovery_wrap(next, &kit.slot_id, &kit.enc_pk)?,
    };
    let (previous_wrap_hash, recovery_wrap_hash) = wraps.hashes();
    let record = AccountKeyGeneration {
        generation: next.generation,
        uek_public_key: next.uek_public()?,
        reason,
        previous_wrap_hash,
        recovery_key_hash: kit.enc_pk.key_hash(KeyUsage::KitEncryption),
        recovery_wrap_hash,
    };
    Ok((record, wraps))
}

/// 01 section 3.4, steps 1 to 9, with nothing removed: `ak` is the confirmed current `AK_n` of
/// `list` (P-1) and `kek` the `KEK_mp` of this operation's registration (P-2). Every device
/// active in `list` gets a wrap, with keys from the verified list only (02 section 3.6, step 4).
/// With `new_kit`, the entry is `replace_recovery_kit` and the record is sealed to the new kit
/// (06 section 3.7), else `account_key_generation` sealed to the active kit.
#[allow(
    clippy::too_many_arguments,
    reason = "the generation draws on the cache, device, keys, list, state and the new kit"
)]
pub(crate) fn build(
    cache: &mut crate::cache::Cache,
    device: &Device,
    ak: &AccountKey,
    list: &DeviceList,
    state: &MemoryState,
    kek: &Secret<32>,
    reason: RotationReason,
    new_kit: Option<&crate::kit::NewKit>,
) -> Result<NewGeneration, Error> {
    let user = list.user_id;
    if ak.generation != list.current().generation {
        return Err(Error::AwaitingWrap);
    }
    // Steps 1 to 4.
    let next = ak.generate_next()?;
    let kit_record = match new_kit {
        Some(k) => Some(k.record(device.sig_hash(), list.head.entry_hash)?),
        None => None,
    };
    let kit = kit_record.as_ref().unwrap_or(&list.active_kit().record);
    let (record, detached) = next_record(&next, ak, reason, kit)?;
    if let Some(k) = new_kit {
        // 01 section 3.4, step 9, for the kit: the new kit opens the new generation.
        let (_, enc) = k.keys()?;
        let via_kit = crate::keys::open_recovery_wrap(
            &next.reference(),
            &k.slot_id,
            &enc,
            &detached.recovery_wrap,
        )?;
        if !same_account_key(&next, &via_kit) {
            return Err(Error::Internal);
        }
    }
    let payload = match kit_record {
        Some(recovery_kit) => DeviceListPayload::ReplaceRecoveryKit {
            recovery_kit,
            record,
        },
        None => DeviceListPayload::AccountKeyGeneration { record },
    };
    let entry = account::sign(
        cache,
        device,
        &user,
        StatementType::DeviceListEntry,
        Some(ChainLink {
            log_kind: LogKind::DeviceList,
            log_id: user,
            seq: list.head.seq + 1,
            prev: list.head.entry_hash,
        }),
        Vec::new(),
        payload.to_bytes(),
    )?;
    // 00 section 7.3, step 5: verify locally, with the checks every verifier runs.
    let mut st = state.clone();
    let entry_bytes = entry.to_bytes();
    let entry_c = verify_new(
        &entry_bytes,
        &Expectation {
            suite: SUITE_S1,
            types: &[StatementType::DeviceListEntry],
            log: Some((LogKind::DeviceList, user)),
            genesis_key: None,
        },
        &st,
    )?;
    let mut next_list = list.clone();
    next_list.apply(&entry_c)?;
    st.accept(&entry_c);

    // Steps 5 and 6: one inner box, sealed to each active device.
    let inner = seal_inner(&next, kek)?;
    let r = next.reference();
    let expect_wrap = Expectation {
        suite: SUITE_S1,
        types: &[StatementType::KeyWrap],
        log: None,
        genesis_key: None,
    };
    let mut wraps = Vec::new();
    let mut own = None;
    let recipients: Vec<_> = next_list
        .active_devices()
        .map(|d| d.record.clone())
        .collect();
    for d in recipients {
        let dref = DeviceKeyRef {
            user_id: user,
            device_id: d.device_id,
            key_hash: d.enc_pk.key_hash(KeyUsage::DeviceEncryption),
        };
        let body = seal_to_device(&r, &inner, dref, &d.enc_pk)?;
        let s = account::sign(
            cache,
            device,
            &user,
            StatementType::KeyWrap,
            None,
            vec![next_list.head.clone()],
            KeyWrapPayload {
                body: body.clone(),
                grant_id: None,
            }
            .to_bytes(),
        )?;
        let bytes = s.to_bytes();
        let c = verify_new(&bytes, &expect_wrap, &st)?;
        next_list.check_ak_wrap(&c.statement.tbs, &body)?;
        st.accept(&c);
        if d.device_id == device.device_id {
            own = Some(body);
        }
        wraps.push((bytes, c));
    }

    // Step 9: this device's new wrap opens to AK_(n+1) through the chip and KEK_mp, and the
    // record's previous_wrap to AK_n, each confirmed against the published UEK.
    let own = own.ok_or(Error::Internal)?;
    let via_device = open_device_wrap(device, &user, next_list.current(), &own, kek)?;
    let via_chain = next.open_link(next_list.current(), &detached, list.current())?;
    if !same_account_key(&next, &via_device) || !same_account_key(ak, &via_chain) {
        return Err(Error::Internal);
    }
    Ok(NewGeneration {
        ak: next,
        entry: (entry_bytes, entry_c),
        detached,
        wraps,
        list: next_list,
    })
}

/// Password change (02 section 3.6) when `new` is given, else re-registration with the same
/// password (3.7), each followed by generation `n+1` (01 section 3.6, rule 2). On success the
/// unlocked state moves to the new generation with a new `full` session.
pub(crate) fn reregister(
    cfg: &Config,
    api: &Api<'_>,
    dir: &Path,
    u: &mut Unlocked,
    current: &str,
    new: Option<&str>,
) -> Result<(), Error> {
    let (full, input) = fresh_login(cfg, api, u, current)?;
    reregister_with(
        cfg,
        api,
        dir,
        u,
        full,
        &input,
        new,
        RotationReason::RegistrationChanged,
    )
}

/// Step 1 of 02 sections 3.6 and 3.7: the current password, through a login (C1 to C9).
/// Returns the `full` session and the password input.
pub(crate) fn fresh_login(
    cfg: &Config,
    api: &Api<'_>,
    u: &Unlocked,
    current: &str,
) -> Result<(Session, Zeroizing<Vec<u8>>), Error> {
    let user = u.profile.user_id;
    let input = password::input(&user, cfg, current)?;
    let (full, export) = session::login(
        api,
        cfg,
        &user,
        &u.device,
        SessionClass::Full,
        false,
        &input,
    )?;
    drop(export);
    Ok((full, input))
}

/// [`reregister`] after step 1, with `full` and `input` from [`fresh_login`], committing a
/// generation with `reason`: `registration_changed`, or `device_removed` to cover a removal
/// (06 section 3.5, step 3), which rotates the personal vault key instead of re-wrapping it
/// (05 section 3.11). A generation that would leave a removal uncovered is not committed
/// (`KitReplacementRequired`, 01 section 3.5, rule 5).
#[allow(
    clippy::too_many_arguments,
    reason = "the operation's session, password input and reason come from its caller"
)]
pub(crate) fn reregister_with(
    cfg: &Config,
    api: &Api<'_>,
    dir: &Path,
    u: &mut Unlocked,
    mut full: Session,
    input: &Zeroizing<Vec<u8>>,
    new: Option<&str>,
    reason: RotationReason,
) -> Result<(), Error> {
    let user = u.profile.user_id;
    let result = (|| {
        // Step 2's policy check is the caller's; here the new password's input.
        let new_input = match new {
            Some(pw) => password::input(&user, cfg, pw)?,
            None => input.clone(),
        };
        // 01 section 3.4, P-1: the list refreshed during this operation.
        let entries = devlist::fetch(&mut full, api, &user)?;
        let mut fresh = MemoryState::default();
        let (list, list_checked) = devlist::replay(&u.profile, &entries, &mut fresh)?;
        devlist::check_pin(u.state.pinned_head(LogKind::DeviceList, &user), &fresh)?;
        if list.current().generation != u.ak.generation {
            // Another device created a generation since this unlock.
            return Err(Error::Conflict);
        }
        // Step 3: stage and confirm (3.1, client steps 2 to 8).
        let export_reg = session::register(
            api,
            cfg,
            session::Start::Session(&mut full),
            &user,
            &new_input,
        )?;
        let (mut staged, export) = session::login(
            api,
            cfg,
            &user,
            &u.device,
            SessionClass::StagedConfirmation,
            false,
            &new_input,
        )?;
        session::same_export_key(&export_reg, &export)?;
        drop(export_reg);
        let kek = kek_mp(&export, &user)?;
        drop(export);
        // Step 4.
        let g = build(
            &mut u.cache,
            &u.device,
            &u.ak,
            &list,
            &fresh,
            &kek,
            reason,
            None,
        )?;
        drop(kek);
        if reason == RotationReason::DeviceRemoved && !g.list.uncovered().is_empty() {
            return Err(Error::KitReplacementRequired);
        }
        // Step 5.
        let op = match new {
            Some(_) => StepUpOperation::ReRegisterNewPassword,
            None => StepUpOperation::ReRegisterSamePassword,
        };
        let body = RegisterCommit {
            entry: Bytes::new(g.entry.0.clone())?,
            detached: Detached::wraps(g.detached.clone()),
            wraps: List::new(
                g.wraps
                    .iter()
                    .map(|(b, _)| Bytes::new(b.clone()))
                    .collect::<Result<_, _>>()?,
            )?,
        };
        staged.step_up(
            api,
            cfg,
            &u.device,
            &user,
            op,
            "/v1/register/commit",
            body.to_bytes(),
        )?;
        Ok((g, list_checked, new_input))
    })();
    let (g, list_checked, new_input) = match result {
        Ok(v) => v,
        Err(e) => {
            full.end(api);
            return Err(e);
        }
    };
    // Committed. The server ended every other session of the user, this unlock's included.
    // Store and pin what it now holds (00 section 7.4, step 11).
    let mut new: Vec<&Checked> = list_checked
        .iter()
        .filter(|c| !u.state.is_accepted(&c.statement_hash))
        .collect();
    new.push(&g.entry.1);
    new.extend(g.wraps.iter().map(|(_, c)| c));
    u.clone_alert |= account::store(&mut u.cache, &u.device.sig_hash(), &new)?;
    g.list.register_signers(&mut u.state);
    for c in &new {
        u.state.accept(c);
    }
    // 01 section 3.4, step 13: AK_n goes (reachable through the chain); the cache key file
    // follows the generation (05 section 2.10).
    u.list = g.list;
    u.chain.take(&u.list, g.detached);
    u.chain.store(&mut u.cache)?;
    u.ak = g.ak;
    u.cache.rekey(dir, &u.device, &u.ak)?;
    // A full session for this unlock, under the new registration.
    let (session, _export) = session::login(
        api,
        cfg,
        &user,
        &u.device,
        SessionClass::Full,
        false,
        &new_input,
    )?;
    u.session = session;
    // 05 section 3.11, after the commit: item 2, or item 1 for an exposure reason. The new
    // generation stands, whatever is wrong with one vault: that one takes no write until a later
    // sync has caught up (`Vault::catch_up`).
    u.review(api);
    let vaults = u.own_vaults();
    u.each(api, &vaults, |env, v| match reason {
        RotationReason::RegistrationChanged => v.rewrap(env),
        _ => v.rotate(env),
    })?;
    Ok(())
}

/// 06 section 3.4.7: seals this device's inner box of the current generation to `requester` if
/// it is active in the pinned list and asks for the current generation. The answer is stored
/// with `POST /v1/wraps`. Returns whether a wrap was sent.
pub(crate) fn answer_wrap_request(
    api: &Api<'_>,
    u: &mut Unlocked,
    requester: &Id,
    generation: u32,
) -> Result<bool, Error> {
    let user = u.profile.user_id;
    let current = u.list.current().generation;
    if generation != current.get() || u.ak.generation != current || *requester == u.device.device_id
    {
        return Ok(false);
    }
    let Some(d) = u.list.active_device(requester).map(|d| d.record.clone()) else {
        return Ok(false);
    };
    let (r, inner) = own_inner_box(u)?;
    let body = seal_to_device(
        &r,
        &inner,
        DeviceKeyRef {
            user_id: user,
            device_id: d.device_id,
            key_hash: d.enc_pk.key_hash(KeyUsage::DeviceEncryption),
        },
        &d.enc_pk,
    )?;
    let s = account::sign(
        &mut u.cache,
        &u.device,
        &user,
        StatementType::KeyWrap,
        None,
        vec![u.list.head.clone()],
        KeyWrapPayload {
            body: body.clone(),
            grant_id: None,
        }
        .to_bytes(),
    )?;
    let bytes = s.to_bytes();
    let c = verify_new(
        &bytes,
        &Expectation {
            suite: SUITE_S1,
            types: &[StatementType::KeyWrap],
            log: None,
            genesis_key: None,
        },
        &u.state,
    )?;
    u.list.check_ak_wrap(&c.statement.tbs, &body)?;
    u.session.call(
        api,
        "POST",
        "/v1/wraps",
        WrapUpload {
            wraps: List::new(vec![Bytes::new(bytes)?])?,
        }
        .to_bytes(),
    )?;
    u.clone_alert |= account::store(&mut u.cache, &u.device.sig_hash(), &[&c])?;
    u.state.accept(&c);
    Ok(true)
}

/// This device's own wrap of the current `AK_n`, as accepted at unlock or rotation, opened to
/// its inner box in the chip (01 section 2.4, note): what it seals to another device.
pub(crate) fn own_inner_box(
    u: &Unlocked,
) -> Result<(AccountKeyRef, arg_proto::types::AeadBox<48>), Error> {
    let user = u.profile.user_id;
    let r = AccountKeyRef {
        user_id: user,
        generation: u.list.current().generation,
    };
    let own_ref = u.device.enc_ref(&user);
    let stored = Stored::load(&u.cache)?;
    let own = stored
        .statements
        .iter()
        .filter(|(_, s)| s.tbs.statement_type == StatementType::KeyWrap.code())
        .filter_map(|(_, s)| KeyWrapPayload::from_bytes(&s.tbs.payload).ok())
        .find(|p| {
            p.grant_id.is_none()
                && p.body.context.wrap_kind == WrapKind::AkToDevice
                && p.body.context == crate::keys::ctx_ak_to_device(&r, own_ref.clone())
        })
        .ok_or(Error::NoKeyPath)?;
    let inner = own_inner(&u.device, &r, &own.body)?;
    Ok((r, inner))
}
