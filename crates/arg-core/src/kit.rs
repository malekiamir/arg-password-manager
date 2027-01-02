//! A new Recovery Kit shown and confirmed as at sign-up (06 section 3.1, steps 4 and 5), and
//! Recovery Kit replacement (06 section 3.7).

use std::path::Path;

use arg_crypto::keys::SoftwareKeyPair;
use arg_crypto::reg;
use arg_proto::Encode;
use arg_proto::auth::{SessionClass, StepUpOperation};
use arg_proto::envelope::{Checked, MemoryState, VerifiedState};
use arg_proto::keys::RotationReason;
use arg_proto::lifecycle::{KIT_GROUPS, RecoveryKit};
use arg_proto::logs::{Detached, KeyPossessionTBS, PossessionPurpose, RecoveryKitRecord};
use arg_proto::registry::{LogKind, SUITE_S1};
use arg_proto::transport::ListAppend;
use arg_proto::types::{Bytes, Hash, Id, List, PublicKey, Signature};
use zeroize::Zeroizing;

use crate::keys::{kek_mp, kit_keys};
use crate::transport::Api;
use crate::{Config, Error, Unlocked, account, devlist, generation, password, session};

/// Attempts before the kit is shown again with new positions (06 section 3.1, step 5).
const CONFIRM_ATTEMPTS: u32 = 3;

/// Three distinct group positions out of 22, drawn with `Random`.
fn positions() -> Result<[usize; 3], Error> {
    let mut out = [usize::MAX; 3];
    let mut n = 0;
    while n < 3 {
        let [b] = crate::rng::array::<1>()?;
        // 242 = 11 × 22: reject the top values so each position is equally likely.
        if b >= 242 {
            continue;
        }
        let p = usize::from(b) % KIT_GROUPS;
        if !out[..n].contains(&p) {
            out[n] = p;
            n += 1;
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// A new kit (06 section 2.1) for `user`, shown once and confirmed by three groups. Dropping it
/// zeroizes `RKS`, which voids the kit shown.
pub(crate) struct NewKit {
    /// The kit's slot.
    pub slot_id: Id,
    kit: RecoveryKit,
    shown: bool,
    may_show: bool,
    positions: [usize; 3],
    failures: u32,
    confirmed: bool,
}

impl NewKit {
    /// A fresh kit whose slot differs from every id in `avoid`.
    pub fn new(user_id: Id, avoid: &[Id]) -> Result<Self, Error> {
        let mut slot_id = crate::rng::id()?;
        while slot_id == user_id || avoid.contains(&slot_id) {
            slot_id = crate::rng::id()?;
        }
        Ok(Self {
            slot_id,
            kit: RecoveryKit {
                user_id,
                rks: crate::rng::secret()?,
            },
            shown: false,
            may_show: true,
            positions: positions()?,
            failures: 0,
            confirmed: false,
        })
    }

    /// The kit's text, once, and again only after failed confirmations.
    pub fn text(&mut self) -> Result<Zeroizing<String>, Error> {
        if !self.may_show {
            return Err(Error::WrongState);
        }
        self.may_show = false;
        self.shown = true;
        self.positions = positions()?;
        self.failures = 0;
        Ok(self.kit.text())
    }

    /// The positions (from 1) of the groups the user must type.
    pub fn challenge(&self) -> Result<[usize; 3], Error> {
        if !self.shown {
            return Err(Error::WrongState);
        }
        Ok(self.positions.map(|p| p + 1))
    }

    /// Compares the typed groups with the kit in constant time. After three failures the kit
    /// may be shown again, with new positions.
    pub fn confirm(&mut self, typed: &[&str]) -> Result<bool, Error> {
        if !self.shown || self.may_show {
            return Err(Error::WrongState);
        }
        if typed.len() != 3 {
            return Err(Error::InvalidInput);
        }
        let ok = self
            .positions
            .iter()
            .zip(typed)
            .fold(true, |acc, (&p, t)| self.kit.group_matches(p, t) & acc);
        if ok {
            self.confirmed = true;
        } else {
            self.failures += 1;
            if self.failures >= CONFIRM_ATTEMPTS {
                self.may_show = true;
            }
        }
        Ok(ok)
    }

    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    pub fn rks(&self) -> &arg_crypto::Secret<32> {
        &self.kit.rks
    }

    /// `RK_sig` and `RK_enc` (01 section 3.7).
    pub fn keys(&self) -> Result<(SoftwareKeyPair, SoftwareKeyPair), Error> {
        kit_keys(&self.kit.rks, &self.kit.user_id)
    }

    /// The kit's record, its possession signed with the new `RK_sig` (03 section 2.1) for
    /// `introducer` and `prev`.
    pub fn record(&self, introducer: Hash, prev: Hash) -> Result<RecoveryKitRecord, Error> {
        let (sig, enc) = self.keys()?;
        let sig_pk = PublicKey::new(sig.public())?;
        let enc_pk = PublicKey::new(enc.public())?;
        let tbs = KeyPossessionTBS {
            suite: SUITE_S1,
            purpose: PossessionPurpose::RecoveryKit,
            user_id: self.kit.user_id,
            slot_id: self.slot_id,
            sig_pk,
            enc_pk,
            introducer,
            prev,
        };
        let possession = Signature(arg_crypto::ecdsa::sign(
            &sig,
            reg::SIG_KEY_POSSESSION,
            &tbs.to_bytes(),
        )?);
        Ok(RecoveryKitRecord {
            slot_id: self.slot_id,
            sig_pk,
            enc_pk,
            possession,
        })
    }
}

/// 06 section 3.7 on the active device of `u`, after a fresh password: one
/// `replace_recovery_kit` carrying generation `n+1`, as step-up `0x000A`. The reason is
/// `device_removed` while a removal is uncovered (06 section 3.5, step 3), else
/// `recovery_kit_replaced`. The personal vault key then rotates (05 section 3.11, item 1).
pub(crate) fn replace(
    cfg: &Config,
    api: &Api<'_>,
    dir: &Path,
    u: &mut Unlocked,
    pw: &str,
    kit: &NewKit,
) -> Result<(), Error> {
    if !kit.is_confirmed() {
        return Err(Error::WrongState);
    }
    let user = u.profile.user_id;
    let input = password::input(&user, cfg, pw)?;
    let (mut full, export) = session::login(
        api,
        cfg,
        &user,
        &u.device,
        SessionClass::Full,
        false,
        &input,
    )?;
    let kek = kek_mp(&export, &user)?;
    drop(export);
    let result = (|| {
        let entries = devlist::fetch(&mut full, api, &user)?;
        let mut fresh = MemoryState::default();
        let (list, list_checked) = devlist::replay(&u.profile, &entries, &mut fresh)?;
        devlist::check_pin(u.state.pinned_head(LogKind::DeviceList, &user), &fresh)?;
        if list.current().generation != u.ak.generation {
            return Err(Error::Conflict);
        }
        let reason = if crate::revoke::removal_uncovered(&list) {
            RotationReason::DeviceRemoved
        } else {
            RotationReason::RecoveryKitReplaced
        };
        let g = generation::build(
            &mut u.cache,
            &u.device,
            &u.ak,
            &list,
            &fresh,
            &kek,
            reason,
            Some(kit),
        )?;
        let body = ListAppend {
            entry: Bytes::new(g.entry.0.clone())?,
            detached: Detached::wraps(g.detached.clone()),
            wraps: List::new(
                g.wraps
                    .iter()
                    .map(|(b, _)| Bytes::new(b.clone()))
                    .collect::<Result<_, _>>()?,
            )?,
            handover: None,
        };
        full.step_up(
            api,
            cfg,
            &u.device,
            &user,
            StepUpOperation::ReplaceRecoveryKit,
            &format!("/v1/devices/{user}/append"),
            body.to_bytes(),
        )?;
        Ok((g, list_checked))
    })();
    drop(kek);
    full.end(api);
    let (g, list_checked) = result?;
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
    u.list = g.list;
    u.chain.take(&u.list, g.detached);
    u.chain.store(&mut u.cache)?;
    u.ak = g.ak;
    u.cache.rekey(dir, &u.device, &u.ak)?;
    u.review(api);
    let vaults = u.own_vaults();
    // As after any new generation (`reregister_with`).
    u.each(api, &vaults, |env, v| v.rotate(env))?;
    Ok(())
}
