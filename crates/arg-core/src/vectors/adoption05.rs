//! 05 section 6.3, item 9 (`vault-adoption`), deferred from M2 (M2-21 (g)), and the vault log
//! that it and the 06 traces share: a personal vault signed by the devices of a [`ListFx`] and
//! judged against that list.

use arg_proto::Encode;
use arg_proto::envelope::{ChainLink, Expectation, HeadRef, MemoryState, Verdict, verify};
use arg_proto::keys::RotationReason;
use arg_proto::logs::{DeviceList, RemoveDeviceReason};
use arg_proto::registry::{LogKind, SUITE_S1, StatementType};
use arg_proto::types::{Hash, Id, Set};
use arg_proto::vault::{NoticeReason, VaultPayload};
use arg_proto::vaultlog::{Adoption, VaultSource, VaultState};
use serde_json::Value;

use super::generations01::ListFx;
use super::vault05::{Log, owner, vault_id, vk};
use super::{File, V, det, det32, file, hex, ok, scripted, tampered};
use crate::vault::wrap_chain;

/// A personal vault's log beside a [`ListFx`], entry by entry. Nothing is checked while it is
/// built: [`replay`] checks the bytes.
pub(super) struct VaultFx {
    pub entries: Vec<Vec<u8>>,
    head: Option<HeadRef>,
    /// The current vault key's version: `VK_v = det("vk-v")`.
    version: u32,
}

impl VaultFx {
    /// The genesis by device `by`, naming list head `named`: `VK_1` under the current `AK`.
    pub fn new(lf: &mut ListFx, by: usize, named: u64) -> Self {
        let mut log = Self {
            entries: Vec::new(),
            head: None,
            version: 1,
        };
        let k = vk(1);
        let ak = lf.aks.last().expect("AK");
        let (wrap, _) = scripted(&[&det("owner-wrap-1", 24)], || k.owner_wrap(ak));
        let owner = owner();
        let (metadata, _) = scripted(&[&det("metadata-nonce", 24)], || {
            crate::vault::first_metadata(&k, &owner, crate::signup::FIRST_VAULT)
        });
        log.push(
            lf,
            by,
            named,
            &VaultPayload::Genesis {
                owner,
                vk_commit: k.commit(),
                owner_wrap: Some(wrap.expect("wrap")),
                root_grant_id: None,
                metadata: metadata.expect("metadata"),
            },
        );
        log
    }

    pub fn head(&self) -> HeadRef {
        self.head.clone().expect("a genesis")
    }

    /// The next entry, by device `by`, naming list head `named`.
    pub fn push(&mut self, lf: &mut ListFx, by: usize, named: u64, payload: &VaultPayload) {
        let (seq, prev) = self
            .head
            .as_ref()
            .map_or((0, Hash::ZERO), |h| (h.seq + 1, h.entry_hash));
        let link = ChainLink {
            log_kind: LogKind::VaultLog,
            log_id: vault_id(),
            seq,
            prev,
        };
        let named = vec![lf.head_at(named)];
        let tbs = lf.tbs(
            by,
            StatementType::VaultWrite,
            Some(link),
            named,
            payload.to_bytes(),
        );
        self.head = Some(HeadRef {
            log_kind: LogKind::VaultLog,
            log_id: vault_id(),
            seq,
            entry_hash: tbs.statement_hash(),
        });
        self.entries.push(lf.sign(by, tbs));
    }

    /// `create_item` of `item`.
    pub fn item(&mut self, lf: &mut ListFx, by: usize, named: u64, item: &str) {
        let (v, _) = Log::version(item, 1, 0, 1, Some(self.version));
        self.push(lf, by, named, &VaultPayload::CreateItem(v));
    }

    /// The fence notice of 05 section 3.15, item 1.
    pub fn fence(&mut self, lf: &mut ListFx, by: usize, named: u64) {
        let user = lf.user();
        self.push(
            lf,
            by,
            named,
            &VaultPayload::Notice {
                reason: NoticeReason::Fence,
                subjects: Set::new(vec![user]).expect("one subject"),
                ended_grants: Set::default(),
            },
        );
    }

    /// `rotate_vault_key` to the next version under the current `AK`.
    pub fn rotate(&mut self, lf: &mut ListFx, by: usize, named: u64) {
        let (old, new) = (vk(self.version), vk(self.version + 1));
        self.version += 1;
        let tag = format!("rotate-{}", self.version);
        let (chain, _) = scripted(&[&det(&format!("{tag}-chain"), 24)], || {
            wrap_chain(&old.key, &old.reference, &new.key, &new.reference)
        });
        let ak = lf.aks.last().expect("AK");
        let (wrap, _) = scripted(&[&det(&format!("{tag}-owner"), 24)], || new.owner_wrap(ak));
        let payload = VaultPayload::RotateVaultKey {
            vk_version: self.version,
            vk_commit: new.commit(),
            chain_wrap: chain.expect("chain"),
            owner_wrap: Some(wrap.expect("wrap")),
        };
        self.push(lf, by, named, &payload);
    }
}

/// The list and the log as a server serves them, replayed from their bytes: 03 section 3.1 from
/// `anchor`, then 05 section 3.4.
pub(super) fn replay(
    anchor: &Hash,
    user: &Id,
    list: &[Vec<u8>],
    log: &[Vec<u8>],
) -> Result<(DeviceList, MemoryState, VaultState), crate::Error> {
    let mut state = MemoryState::default();
    let (list, _) = crate::devlist::replay_from(anchor, user, list, &mut state)?;
    let expect = Expectation {
        suite: SUITE_S1,
        types: &[StatementType::VaultWrite],
        log: Some((LogKind::VaultLog, vault_id())),
        genesis_key: None,
    };
    let mut vault: Option<VaultState> = None;
    for bytes in log {
        let Verdict::New(c) = verify(bytes, &expect, &state)? else {
            return Err(crate::Error::Protocol(arg_proto::Error::Duplicate));
        };
        match &mut vault {
            None => vault = Some(VaultState::genesis(&c, &list)?),
            Some(v) => {
                v.apply(&c, &list)?;
            }
        }
        state.accept(&c);
    }
    Ok((list, state, vault.expect("a genesis")))
}

/// What the device `me` makes of a served vault (05 section 3.16).
struct Judge<'a> {
    lf: &'a ListFx,
    /// The entries of the list that `me` holds.
    list: usize,
    log: &'a [Vec<u8>],
    me: Id,
    /// Case 1: the head a handover listed.
    pin: Option<HeadRef>,
    /// Case 2: `me` adopted the vault before, while its creator was active.
    before: bool,
}

impl Judge<'_> {
    fn run(&self) -> Result<Adoption, crate::Error> {
        let (list, state, vault) = replay(
            &self.lf.anchor(),
            &self.lf.user(),
            &self.lf.entries[..self.list],
            self.log,
        )?;
        // As the product does (`crate::vaults`).
        let source = match &self.pin {
            Some(h) => VaultSource::Pinned(h.clone()),
            None if list.added_by_reset(&self.me) => VaultSource::Reset,
            None => VaultSource::Server {
                adopted: self.before,
            },
        };
        Ok(vault.adoption(&source, &list, &state)?)
    }

    fn vector(&self, name: &str, d: &str) -> V {
        let hexes = |l: &[Vec<u8>]| Value::Array(l.iter().map(|b| hex(b)).collect());
        V::new(format!("vault-adoption-{name}"), d)
            .ih("user_id", self.lf.user().as_bytes())
            .ih("anchor", &self.lf.anchor().0)
            .ih("device_id", self.me.as_bytes())
            .i("device_list", hexes(&self.lf.entries[..self.list]))
            .i("vault_log", hexes(self.log))
            .i(
                "handover_head",
                self.pin
                    .as_ref()
                    .map_or(Value::Null, |h| hex(&h.to_bytes())),
            )
            .i("adopted_before", self.before)
    }

    fn gives(&self, name: &str, d: &str, want: Adoption) -> V {
        let got = ok(name, self.run());
        assert_eq!(got, want, "{name}");
        self.vector(name, d).o(
            "adoption",
            match got {
                Adoption::Adopted => "adopted",
                Adoption::Unconfirmed => "unconfirmed",
                Adoption::Ignored => "ignored",
            },
        )
    }

    fn fails(&self, name: &str, d: &str, code: &str) -> V {
        self.vector(name, d).reject(code, self.run())
    }
}

/// Item 9. List: A (genesis), B and C added by A, B removed by A (lost) at seq 3, generation 2 at
/// seq 4, then a reset by the kit that adds D at seq 5. B created the vault, naming seq 2. The
/// judging device is C, for case 4 D.
pub(super) fn vault_adoption() -> File {
    const A: usize = 0;
    let mut lf = ListFx::new();
    let b = lf.add("device-b", A);
    let c = lf.add("device-c", A);
    let mut log = VaultFx::new(&mut lf, b, 2);
    log.item(&mut lf, b, 2, "item-a");
    // B's vault as it stands before the removal: genesis and one item.
    let made = log.entries.clone();
    let at_handover = log.head();
    lf.remove(b, A, RemoveDeviceReason::Lost);
    let mut fenced = VaultFx { ..log };
    fenced.fence(&mut lf, A, 3);
    lf.generation(A, "adoption-ak-2", RotationReason::DeviceRemoved);
    // The same vault without the fence: C's rotation names the generation, after the removal.
    let resume = |head: &HeadRef| VaultFx {
        entries: made.clone(),
        head: Some(head.clone()),
        version: 1,
    };
    let mut rotated = resume(&at_handover);
    rotated.rotate(&mut lf, c, 4);
    // Entries of a device that knows the vault but does not name the removal.
    let mut unnamed = resume(&at_handover);
    unnamed.item(&mut lf, c, 2, "item-b");
    // A vault B creates after its removal, honest about the list head.
    let late = VaultFx::new(&mut lf, b, 3);
    // Another history at the head the handover listed.
    let mut other = VaultFx {
        entries: made[..1].to_vec(),
        head: None,
        version: 1,
    };
    let genesis: arg_proto::envelope::SignedStatement = super::decode(&made[0]).expect("genesis");
    other.head = Some(HeadRef {
        log_kind: LogKind::VaultLog,
        log_id: vault_id(),
        seq: 0,
        entry_hash: genesis.tbs.statement_hash(),
    });
    other.item(&mut lf, b, 2, "item-c");
    let (reset, keys) = lf.reset("device-d", Hash(det32("recovery-open")));
    let entry = lf.sign_entry_by_kit(&lf.kit_signer(), &reset);
    ok("vault-adoption", lf.apply(&entry));
    let d = lf.adopt(keys).expect("device D");

    let (me, recovered) = (lf.devs[c].id, lf.devs[d].id);
    let judge = |list: usize, log: &'static str| Judge {
        lf: &lf,
        list,
        log: match log {
            "made" => &made,
            "fenced" => &fenced.entries,
            "rotated" => &rotated.entries,
            "unnamed" => &unnamed.entries,
            "late" => &late.entries,
            "other" => &other.entries,
            _ => &made[..1],
        },
        me,
        pin: None,
        before: false,
    };
    let pinned = |list, log| Judge {
        pin: Some(at_handover.clone()),
        ..judge(list, log)
    };
    let before = |list, log| Judge {
        before: true,
        ..judge(list, log)
    };
    let mut elsewhere = at_handover.clone();
    elsewhere.log_id = super::id("vault-2");
    let mut v = vec![
        pinned(4, "made").gives(
            "handover",
            "Case 1: a verified handover listed this vault's head; its creator B is removed since, which changes nothing",
            Adoption::Adopted,
        ),
        judge(3, "made").gives(
            "creator-active",
            "Case 2: the server lists the vault; its creator B is active at C's pinned list head",
            Adoption::Adopted,
        ),
        before(4, "made").gives(
            "unconfirmed",
            "Case 2, later: C adopted the vault while B was active; the list now shows B removed, and nothing vouches for the vault yet",
            Adoption::Unconfirmed,
        ),
        before(4, "fenced").gives(
            "unconfirmed-fenced",
            "The same, after the remover's fence notice (3.15, item 1): confirmed",
            Adoption::Adopted,
        ),
        judge(4, "made").gives(
            "backdated",
            "Not adopted: the genesis names a list head at which B was active, but B, removed since, can still make it, and nothing vouches for the vault",
            Adoption::Ignored,
        ),
        judge(4, "fenced").gives(
            "vouched-by-fence",
            "Case 3: a later entry by A, active, names a list head that contains B's removal",
            Adoption::Adopted,
        ),
        judge(5, "rotated").gives(
            "vouched-by-rotation",
            "Case 3: the entry is C's rotation, naming the generation after the removal",
            Adoption::Adopted,
        ),
        judge(5, "unnamed").gives(
            "older-head",
            "Not adopted: a later entry by C, active, names only a list head from before the removal",
            Adoption::Ignored,
        ),
        Judge {
            me: recovered,
            ..judge(6, "made")
        }
        .gives(
            "recovered",
            "Case 4: device D, which the recovery_reset added, takes what the server lists; every signer of the vault is removed",
            Adoption::Adopted,
        ),
        judge(6, "fenced").gives(
            "voucher-removed",
            "Not adopted by a device that no reset added: the reset has removed A too, whose fence vouched for the vault",
            Adoption::Ignored,
        ),
        judge(4, "late").fails(
            "created-after-removal",
            "The genesis names the list head that removed its signer (2.9)",
            "Unauthorized",
        ),
        pinned(4, "genesis").fails(
            "handover-older",
            "The served log ends before the head the handover listed",
            "RolledBack",
        ),
        pinned(4, "other").fails(
            "handover-fork",
            "The served log holds another entry at the head the handover listed",
            "Fork",
        ),
        Judge {
            pin: Some(elsewhere),
            ..judge(4, "made")
        }
        .fails(
            "handover-other-vault",
            "The handover's head is of another vault",
            "ChainMismatch",
        ),
    ];
    // Rule 6 on the entry that vouches: the fence.
    let fence = fenced.entries.last().expect("fence");
    let codes = [
        ("statement_type", "Malformed"),
        ("chain.log_kind", "Malformed"),
    ];
    for t in tampered(fence, &lf.devs[A].sig, &codes) {
        let mut changed = made.clone();
        changed.push(t.bytes);
        let j = Judge {
            log: &changed,
            ..judge(4, "fenced")
        };
        v.push(
            V::new(
                format!("vault-adoption-fence-{}", t.name),
                format!(
                    "The fence of vault-adoption-vouched-by-fence, changed: {}",
                    t.what
                ),
            )
            .ih("fence", changed.last().expect("fence"))
            .reject(t.code, j.run()),
        );
    }
    file("vault-adoption", "05-vault.md", "3.16", v)
}
