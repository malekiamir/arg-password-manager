//! Sign-up on the first device: spec 06 section 3.1, with 01 section 3.1 for the keys and 02
//! section 3.1 for the registration.

use std::path::Path;
use std::sync::Arc;

use arg_crypto::{Secret, reg};
use arg_platform::{KeyRole, Platform};
use arg_proto::auth::SessionClass;
use arg_proto::envelope::{ChainLink, Expectation, HeadRef, MemoryState, Verdict, verify};
use arg_proto::keys::{
    AccountKeyGeneration, AccountKeyWraps, DeviceKeyRef, KeyWrapBody, KeyWrapPayload,
    RotationReason,
};
use arg_proto::logs::{
    Detached, DeviceListPayload, DeviceRecord, KeyPossessionTBS, PossessionPurpose,
    RecoveryKitRecord, check_genesis,
};
use arg_proto::registry::{KeyStorage, KeyUsage, LogKind, SUITE_S1, StatementType};
use arg_proto::transport::SignupCommit;
use arg_proto::types::{AeadBox, Bytes, Hash, Id, List, PublicKey, Signature, Text};
use arg_proto::vault::{
    METADATA_BUCKETS, OwnerKind, VaultMetadataContext, VaultMetadataV1, VaultOwner, VaultPayload,
    pad,
};
use arg_proto::{Encode, envelope::SignedStatement};
use zeroize::Zeroizing;

use crate::account::{self, sign};
use crate::cache::{self, Cache, META_NEXT_COUNTER, table};
use crate::keys::{
    AccountKey, Device, GENERATION_1, VaultKey, kek_mp, kit_keys, open_device_wrap,
    open_recovery_wrap, same_account_key, seal_device_wrap, seal_recovery_wrap,
};
use crate::kit::NewKit;
use crate::profile::Profile;
use crate::session::{self, Session, same_export_key};
use crate::transport::Api;
use crate::{Config, Error, Unlocked, password};

/// A sign-up in progress: the identifiers of step 3 and the kit of step 4. Dropping it
/// zeroizes `RKS`, which voids the kit shown.
pub(crate) struct Draft {
    email: Text<320>,
    user_id: Id,
    device_id: Id,
    kit: NewKit,
}

impl Draft {
    pub fn new(email: Text<320>) -> Result<Self, Error> {
        let user_id = crate::rng::id()?;
        let mut device_id = crate::rng::id()?;
        while device_id == user_id {
            device_id = crate::rng::id()?;
        }
        let kit = NewKit::new(user_id, &[device_id])?;
        Ok(Self {
            email,
            user_id,
            device_id,
            kit,
        })
    }

    /// The kit's text, once, and again only after failed confirmations (step 5).
    pub fn kit_text(&mut self) -> Result<Zeroizing<String>, Error> {
        self.kit.text()
    }

    /// The positions (from 1) of the groups the user must type.
    pub fn challenge(&self) -> Result<[usize; 3], Error> {
        self.kit.challenge()
    }

    /// Compares the typed groups with the kit in constant time. After three failures the kit
    /// may be shown again, with new positions.
    pub fn confirm(&mut self, typed: &[&str]) -> Result<bool, Error> {
        self.kit.confirm(typed)
    }

    pub fn email(&self) -> &str {
        self.email.as_str()
    }
}

/// Steps 6 to 11. On failure up to and including the commit, everything created locally is
/// deleted (chip keys, cache, profile) and the kit is void.
pub(crate) fn finish(
    cfg: &Config,
    api: &Api<'_>,
    dir: &Path,
    platform: Arc<Platform>,
    draft: Draft,
    code: [u8; 16],
    pw: &str,
) -> Result<Unlocked, Error> {
    if !draft.kit.is_confirmed() {
        return Err(Error::KitNotConfirmed);
    }
    password::check_policy(pw)?;
    let input = password::input(&draft.user_id, cfg, pw)?;
    // Step 3's chip keys, created only now so that an abandoned sign-up leaves none behind.
    let sig = platform.create(&draft.device_id, KeyRole::Signing)?;
    let enc = match platform.create(&draft.device_id, KeyRole::Encryption) {
        Ok(k) => k,
        Err(e) => {
            let _ = platform.delete(&sig);
            return Err(e.into());
        }
    };
    let device = Device {
        platform,
        device_id: draft.device_id,
        sig,
        enc,
    };
    let built = match prepare(cfg, api, dir, &device, &draft, code, &input) {
        Ok(b) => b,
        Err(e) => {
            discard(dir, &device);
            return Err(e);
        }
    };
    let Built {
        ak,
        cache,
        staged,
        statements,
        state,
        genesis,
        wraps,
        profile,
    } = built;
    let mut cache = cache;
    let mut staged = staged;
    // Step 10.
    let body = SignupCommit {
        statements: List::new(
            statements
                .iter()
                .map(|(b, _)| Bytes::new(b.clone()))
                .collect::<Result<_, _>>()?,
        )?,
        detached: Detached::wraps(wraps),
    };
    if let Err(e) = staged.call(api, "POST", "/v1/signup/commit", body.to_bytes()) {
        drop(cache);
        discard(dir, &device);
        return Err(e);
    }
    // Committed: store what the server now holds (00 section 7.4, step 11).
    let checked: Vec<_> = statements.iter().map(|(_, c)| c).collect();
    let clone_alert = account::store(&mut cache, &device.sig_hash(), &checked)?;
    // The staged session ended with the commit; open a full one for this unlock.
    let (session, _export) = session::login(
        api,
        cfg,
        &draft.user_id,
        &device,
        SessionClass::Full,
        false,
        &input,
    )?;
    let head = arg_proto::envelope::HeadRef {
        log_kind: arg_proto::registry::LogKind::DeviceList,
        log_id: draft.user_id,
        seq: 0,
        entry_hash: profile.anchor,
    };
    let list = arg_proto::logs::DeviceList::from_genesis(draft.user_id, head, &genesis);
    Ok(Unlocked {
        profile,
        device,
        ak,
        session,
        cache,
        state,
        list,
        chain: Default::default(),
        held: Default::default(),
        rebuilt: false,
        clone_alert,
        vault: None,
        approvals: Vec::new(),
    })
}

fn discard(dir: &Path, device: &Device) {
    cache::delete(dir);
    let _ = std::fs::remove_file(Profile::path(dir));
    device.delete();
}

struct Built {
    ak: AccountKey,
    cache: Cache,
    staged: Session,
    statements: Vec<(Vec<u8>, arg_proto::envelope::Checked)>,
    state: MemoryState,
    genesis: arg_proto::logs::Genesis,
    wraps: AccountKeyWraps,
    profile: Profile,
}

fn prepare(
    cfg: &Config,
    api: &Api<'_>,
    dir: &Path,
    device: &Device,
    d: &Draft,
    code: [u8; 16],
    input: &[u8],
) -> Result<Built, Error> {
    let user = d.user_id;
    // Step 6: 02 section 3.1, client steps 2 to 8.
    let export_reg = session::register(
        api,
        cfg,
        session::Start::SignUp {
            email: &d.email,
            code,
        },
        &user,
        input,
    )?;
    let (staged, export) = session::login(
        api,
        cfg,
        &user,
        device,
        SessionClass::StagedConfirmation,
        true,
        input,
    )?;
    same_export_key(&export_reg, &export)?;
    drop(export_reg);
    let kek = kek_mp(&export, &user)?;
    drop(export);

    // Step 7: 01 section 3.1, step 3. The cache key is wrapped under AK_1 (M-08).
    let ak = AccountKey::generate(user)?;
    let mut cache = Cache::create(dir, device, &ak)?;
    cache.put_all(&[(
        table::META,
        META_NEXT_COUNTER.to_vec(),
        1u64.to_be_bytes().to_vec(),
    )])?;
    let sig_pk = *device.sig.public_key();
    let inputs = Inputs {
        user,
        device_id: device.device_id,
        slot_id: d.kit.slot_id,
        rks: d.kit.rks(),
        kek: &kek,
        ak: &ak,
        sig_pk,
        enc_pk: *device.enc.public_key(),
        key_storage: device.sig.storage(),
    };
    let built = assemble(
        &inputs,
        &mut |m| device.sign(reg::SIG_KEY_POSSESSION, m),
        &mut |ty, chain, observed, payload| {
            sign(&mut cache, device, &user, ty, chain, observed, payload)
        },
    )?;
    // Step 9's self-check, device half: the wrap opens in the chip to AK_1.
    let via_device = open_device_wrap(device, &user, &built.record, &built.wrap_body, &kek)?;
    if !same_account_key(&ak, &via_device) {
        return Err(Error::Internal);
    }
    drop(kek);
    let vault_id = built.vault_id;
    let anchor = built.statements[0].tbs.statement_hash();
    // 05 section 3.1, step 4: this device's own genesis is its pin of the vault.
    let vault_pin = arg_proto::envelope::HeadRef {
        log_kind: LogKind::VaultLog,
        log_id: vault_id,
        seq: 0,
        entry_hash: built.statements[2].tbs.statement_hash(),
    };

    // 00 section 7.3, step 5: verify locally before sending, with the server's checks.
    let (statements, state, genesis) = self_verify(&user, &sig_pk, built.statements)?;

    // Step 11's pins, written before the commit so that a crash after it leaves a usable
    // device; `finish` deletes them if the commit fails.
    let profile = Profile {
        deployment_id: Text::new(cfg.deployment_id.clone())?,
        email: d.email.clone(),
        user_id: user,
        device_id: device.device_id,
        key_storage: device.sig.storage(),
        sig_ref: Bytes::new(device.sig.reference().to_vec())?,
        sig_pk,
        enc_ref: Bytes::new(device.enc.reference().to_vec())?,
        enc_pk: *device.enc.public_key(),
        anchor,
        personal_vault: vault_id,
        vault_pin: Some(vault_pin),
    };
    profile.save(dir)?;
    Ok(Built {
        ak,
        cache,
        staged,
        statements,
        state,
        genesis,
        wraps: built.wraps,
        profile,
    })
}

/// What sign-up's wraps and statements are built from.
pub(crate) struct Inputs<'a> {
    pub user: Id,
    pub device_id: Id,
    pub slot_id: Id,
    pub rks: &'a Secret<32>,
    pub kek: &'a Secret<32>,
    pub ak: &'a AccountKey,
    pub sig_pk: PublicKey,
    pub enc_pk: PublicKey,
    pub key_storage: KeyStorage,
}

/// The three statements of 06 section 3.1, step 9, in upload order, and what the device half
/// of the self-check needs.
pub(crate) struct Assembled {
    pub record: AccountKeyGeneration,
    /// What the record names by hash.
    pub wraps: AccountKeyWraps,
    pub wrap_body: KeyWrapBody,
    pub vault_id: Id,
    pub statements: [SignedStatement; 3],
}

/// Signs `Encode(KeyPossessionTBS)` with `DK_sig`.
pub(crate) type PossessionSigner<'a> = dyn FnMut(&[u8]) -> Result<[u8; 64], Error> + 'a;
/// Signs a statement (00 section 7.3): type, chain link, observed heads, payload.
pub(crate) type StatementSigner<'a> = dyn FnMut(StatementType, Option<ChainLink>, Vec<HeadRef>, Vec<u8>) -> Result<SignedStatement, Error>
    + 'a;

/// 01 section 3.1, steps 5 to 10 (the kit half of step 9's self-check included), 05 section
/// 3.1, and 06 section 3.1, steps 8 and 9. No network and no chip: the signers are passed in,
/// so the spec vectors run this same code with software keys.
pub(crate) fn assemble(
    i: &Inputs<'_>,
    sign_possession: &mut PossessionSigner<'_>,
    sign: &mut StatementSigner<'_>,
) -> Result<Assembled, Error> {
    let user = i.user;
    let ak = i.ak;
    let (kit_sig, kit_enc) = kit_keys(i.rks, &user)?;
    let kit_sig_pk = PublicKey::new(kit_sig.public())?;
    let kit_enc_pk = PublicKey::new(kit_enc.public())?;
    let device_ref = DeviceKeyRef {
        user_id: user,
        device_id: i.device_id,
        key_hash: i.enc_pk.key_hash(KeyUsage::DeviceEncryption),
    };
    let wrap_body = seal_device_wrap(ak, i.kek, device_ref, &i.enc_pk)?;
    let wraps = AccountKeyWraps {
        generation: GENERATION_1,
        previous_wrap: None,
        recovery_wrap: seal_recovery_wrap(ak, &i.slot_id, &kit_enc_pk)?,
    };
    let (previous_wrap_hash, recovery_wrap_hash) = wraps.hashes();
    let record = AccountKeyGeneration {
        generation: GENERATION_1,
        uek_public_key: ak.uek_public()?,
        reason: RotationReason::SignUp,
        previous_wrap_hash,
        recovery_key_hash: kit_enc_pk.key_hash(KeyUsage::KitEncryption),
        recovery_wrap_hash,
    };
    let via_kit = open_recovery_wrap(&ak.reference(), &i.slot_id, &kit_enc, &wraps.recovery_wrap)?;
    if !same_account_key(ak, &via_kit) {
        return Err(Error::Internal);
    }

    // 01 section 3.1, step 10, and 05 section 3.1: the personal vault.
    let vault_id = crate::rng::id()?;
    let vk = VaultKey::generate(vault_id)?;
    let owner = VaultOwner {
        owner_kind: OwnerKind::Personal,
        owner_id: user,
    };
    let metadata = seal_metadata(&vk, &owner)?;

    // Step 8: possession signatures.
    let device_hash = i.sig_pk.key_hash(KeyUsage::DeviceSigning);
    let first_device = DeviceRecord {
        device_id: i.device_id,
        sig_pk: i.sig_pk,
        enc_pk: i.enc_pk,
        key_storage: i.key_storage,
        attestation_hash: None,
        possession: Signature(sign_possession(
            &KeyPossessionTBS::genesis(
                PossessionPurpose::Device,
                user,
                i.device_id,
                i.sig_pk,
                i.enc_pk,
                device_hash,
            )
            .to_bytes(),
        )?),
    };
    let recovery_kit = RecoveryKitRecord {
        slot_id: i.slot_id,
        sig_pk: kit_sig_pk,
        enc_pk: kit_enc_pk,
        possession: Signature(arg_crypto::ecdsa::sign(
            &kit_sig,
            reg::SIG_KEY_POSSESSION,
            &KeyPossessionTBS::genesis(
                PossessionPurpose::RecoveryKit,
                user,
                i.slot_id,
                kit_sig_pk,
                kit_enc_pk,
                device_hash,
            )
            .to_bytes(),
        )?),
    };
    drop((kit_sig, kit_enc));

    // Step 9: the three statements, counters 1 to 3.
    let genesis = sign(
        StatementType::DeviceListEntry,
        Some(ChainLink {
            log_kind: LogKind::DeviceList,
            log_id: user,
            seq: 0,
            prev: Hash::ZERO,
        }),
        Vec::new(),
        DeviceListPayload::Genesis {
            first_device,
            recovery_kit,
            record: record.clone(),
        }
        .to_bytes(),
    )?;
    let head = HeadRef {
        log_kind: LogKind::DeviceList,
        log_id: user,
        seq: 0,
        entry_hash: genesis.tbs.statement_hash(),
    };
    let wrap = sign(
        StatementType::KeyWrap,
        None,
        vec![head.clone()],
        KeyWrapPayload {
            body: wrap_body.clone(),
            grant_id: None,
        }
        .to_bytes(),
    )?;
    let vault = sign(
        StatementType::VaultWrite,
        Some(ChainLink {
            log_kind: LogKind::VaultLog,
            log_id: vault_id,
            seq: 0,
            prev: Hash::ZERO,
        }),
        vec![head],
        VaultPayload::Genesis {
            owner,
            vk_commit: vk.commit(),
            owner_wrap: Some(vk.owner_wrap(ak)?),
            root_grant_id: None,
            metadata,
        }
        .to_bytes(),
    )?;
    Ok(Assembled {
        record,
        wraps,
        wrap_body,
        vault_id,
        statements: [genesis, wrap, vault],
    })
}

/// The metadata box of a new personal vault (05 section 2.6), version 1 under `VK_1`.
pub(crate) fn seal_metadata(vk: &VaultKey, owner: &VaultOwner) -> Result<AeadBox<4112>, Error> {
    let meta = VaultMetadataV1 {
        name: Text::new("Personal".into())?,
        description: Text::new(String::new())?,
    };
    let padded = Zeroizing::new(pad(&meta.to_bytes(), &METADATA_BUCKETS)?);
    let ctx = VaultMetadataContext {
        owner: owner.clone(),
        vault_id: vk.reference.vault_id,
        metadata_version: 1,
        vk_version: vk.reference.version.get(),
    };
    Ok(AeadBox::from_crypto(arg_crypto::aead::seal_with_nonce(
        reg::AEAD_VAULT_METADATA,
        &vk.key,
        &ctx.to_bytes(),
        &padded,
        crate::rng::array()?,
    )?)?)
}

pub(crate) type Verified = (
    Vec<(Vec<u8>, arg_proto::envelope::Checked)>,
    MemoryState,
    arg_proto::logs::Genesis,
);

/// Runs 00 section 7.4, steps 1 to 8, and the genesis row on the three statements, in upload
/// order, as the server will.
pub(crate) fn self_verify(
    user: &Id,
    sig_pk: &PublicKey,
    s: [SignedStatement; 3],
) -> Result<Verified, Error> {
    let mut state = MemoryState::default();
    let mut out = Vec::new();
    let mut genesis = None;
    for (i, st) in s.into_iter().enumerate() {
        let bytes = st.to_bytes();
        let (types, log, key) = match i {
            0 => (
                StatementType::DeviceListEntry,
                Some((LogKind::DeviceList, *user)),
                Some(*sig_pk),
            ),
            1 => (StatementType::KeyWrap, None, None),
            _ => (
                StatementType::VaultWrite,
                st.tbs.chain.as_ref().map(|c| (LogKind::VaultLog, c.log_id)),
                None,
            ),
        };
        let expect = Expectation {
            suite: SUITE_S1,
            types: &[types],
            log,
            genesis_key: key,
        };
        let Verdict::New(c) = verify(&bytes, &expect, &state)? else {
            return Err(Error::Internal);
        };
        if i == 0 {
            let g = check_genesis(&c.statement.tbs, user)?;
            state.add_device(user, &g.first_device.device_id, &g.first_device.sig_pk);
            // The kit signs recovery statements and resets (06 section 2.9).
            state.add_kit(user, &g.recovery_kit.slot_id, &g.recovery_kit.sig_pk);
            genesis = Some(g);
        }
        state.accept(&c);
        out.push((bytes, *c));
    }
    Ok((out, state, genesis.ok_or(Error::Internal)?))
}
