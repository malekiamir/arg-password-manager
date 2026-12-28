//! `notices()` (06 section 3.15; docs/m2/DESIGN.md sections 4.7 and 5).
//!
//! Every notice but two comes from a verified statement: the entries of this account's own
//! device list, replayed and verified against this device's pins, and the recovery requests
//! whose open verifies against that list. A push never makes a notice; it only prompts the
//! refresh. The two exceptions are the server's own observations (02 section 4.5): a login from
//! a new device and failed logins. They are labelled server-reported.

use arg_proto::logs::{DesignationAction, DeviceListEntryType, RemoveDeviceReason};
use arg_proto::registry::KeyStorage;
use arg_proto::transport::{Alerts, PushKind};

use crate::enroll::{Tier, tier_of};
use crate::items::parse_id;
use crate::recover::{self, RecoverState, RecoveryRequestInfo};
use crate::revoke::{self, RemoveReason};
use crate::transport::{Api, decode};
use crate::{Error, Unlocked};

/// What a notice reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    /// An `add_device` entry: tier, approver, and the Remove action.
    DeviceAdded,
    /// A `remove_device` entry.
    DeviceRemoved,
    /// A `replace_recovery_kit` entry.
    KitReplaced,
    /// A `recovery_designation` entry that names someone who can recover the account. No
    /// version of Arg makes one yet (M4).
    RecoveryContactAdded,
    /// A `recovery_designation` entry that ends one.
    RecoveryContactRemoved,
    /// A `recovery_reset` entry: the account was recovered with the kit.
    AccountRecovered,
    /// An account-key generation: a password change, a removal's rotation, a recovery.
    NewGeneration,
    /// A recovery request whose open verifies: end time and Cancel while open.
    RecoveryRequest,
    /// Server-reported: a login from a device not on the list (02 section 4.5).
    NewDeviceLogin,
    /// Server-reported: failed logins (02 section 4.3).
    LoginFailures,
}

/// One notice, newest first after the prominent ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// What it reports.
    pub kind: NoticeKind,
    /// ms: the entry's signing time, or the server's time for a request or an alert.
    pub at: u64,
    /// The device the notice is about: added, removed, or the one that asked.
    pub device: Option<String>,
    /// The name that the user gave that device ([`crate::DeviceInfo::name`]).
    pub device_name: Option<String>,
    /// That device's key storage, from its record or request.
    pub key_storage: Option<KeyStorage>,
    /// That device's tier.
    pub tier: Option<Tier>,
    /// The device that signed the entry.
    pub by: Option<String>,
    /// The name that the user gave the signing device.
    pub by_name: Option<String>,
    /// This device signed it.
    pub by_this_device: bool,
    /// The device is still active (for the Remove action).
    pub active: bool,
    /// The advisory reason of a removal.
    pub removal_reason: Option<RemoveReason>,
    /// A recovery request.
    pub request: Option<RecoveryRequestInfo>,
    /// Server-reported: the network as a prefix, such as `203.0.113.0/24`.
    pub network: Option<String>,
    /// Server-reported: failed logins counted in the last 24 hours.
    pub failures: u32,
    /// From the server's word only, not from a verified statement.
    pub server_reported: bool,
    /// Shown first and highlighted: an open recovery request, and what another device did after
    /// this one joined that lets someone recover the account: a kit replacement, or a recovery
    /// contact still active (06 section 3.15).
    pub prominent: bool,
}

impl Notice {
    fn new(kind: NoticeKind, at: u64) -> Self {
        Self {
            kind,
            at,
            device: None,
            device_name: None,
            key_storage: None,
            tier: None,
            by: None,
            by_name: None,
            by_this_device: false,
            active: false,
            removal_reason: None,
            request: None,
            network: None,
            failures: 0,
            server_reported: false,
            prominent: false,
        }
    }
}

fn reason(r: RemoveDeviceReason) -> RemoveReason {
    match r {
        RemoveDeviceReason::Lost => RemoveReason::Lost,
        RemoveDeviceReason::Compromised => RemoveReason::Compromised,
        RemoveDeviceReason::Retired => RemoveReason::Retired,
        _ => RemoveReason::Other,
    }
}

/// The notices of the verified list alone: what a device without the server can show.
pub(crate) fn from_list(u: &Unlocked) -> Vec<Notice> {
    let me = u.profile.device_id;
    let my_seq = u
        .list
        .devices
        .iter()
        .find(|d| d.record.device_id == me)
        .map_or(0, |d| d.added_seq);
    // The entry's signer and time, from the stored statement.
    let signed = |seq: u64, n: &mut Notice| {
        if let Some(s) = revoke::stored_entry(u, seq) {
            n.at = s.tbs.created_at;
            n.by_this_device = s.tbs.signer_device_id == me;
            n.by = Some(s.tbs.signer_device_id.to_string());
        }
    };
    let mut out = Vec::new();
    for d in u.list.devices.iter().filter(|d| d.added_seq > 0) {
        let mut n = Notice::new(NoticeKind::DeviceAdded, 0);
        signed(d.added_seq, &mut n);
        n.device = Some(d.record.device_id.to_string());
        n.key_storage = Some(d.record.key_storage);
        n.tier = Some(tier_of(d.record.key_storage));
        n.active = d.removed_seq.is_none();
        out.push(n);
    }
    for e in &u.list.events {
        let kind = match e.entry_type {
            DeviceListEntryType::RemoveDevice => NoticeKind::DeviceRemoved,
            DeviceListEntryType::ReplaceRecoveryKit => NoticeKind::KitReplaced,
            DeviceListEntryType::RecoveryDesignation => match e.designation {
                Some(DesignationAction::Remove) => NoticeKind::RecoveryContactRemoved,
                _ => NoticeKind::RecoveryContactAdded,
            },
            DeviceListEntryType::RecoveryReset => NoticeKind::AccountRecovered,
            DeviceListEntryType::AccountKeyGeneration => NoticeKind::NewGeneration,
            _ => continue,
        };
        let mut n = Notice::new(kind, 0);
        signed(e.seq, &mut n);
        if let Some((id, r)) = e.removed {
            n.device = Some(id.to_string());
            n.removal_reason = Some(reason(r));
            if let Some(d) = u.list.devices.iter().find(|d| d.record.device_id == id) {
                n.key_storage = Some(d.record.key_storage);
                n.tier = Some(tier_of(d.record.key_storage));
            }
        }
        let stands = match kind {
            NoticeKind::KitReplaced => Some(true),
            NoticeKind::RecoveryContactAdded => {
                let mut added = u.list.designations.iter();
                Some(added.any(|d| d.added_seq == e.seq && d.removed_seq.is_none()))
            }
            _ => None,
        };
        if let Some(stands) = stands {
            n.prominent = stands && !n.by_this_device && e.seq > my_seq;
            n.active = n.by.as_ref().is_some_and(|by| {
                u.list
                    .active_devices()
                    .any(|d| &d.record.device_id.to_string() == by)
            });
        }
        out.push(n);
    }
    out
}

/// `notices()` after the caller refreshed the list: adds the recovery requests and the server's alerts.
/// Offline, the list as last verified.
pub(crate) fn list(api: &Api<'_>, u: &mut Unlocked) -> Result<Vec<Notice>, Error> {
    let online = !u.session.is_offline();
    let mut out = from_list(u);
    if online {
        for r in recover::requests(api, u)? {
            let mut n = Notice::new(NoticeKind::RecoveryRequest, r.end_time);
            n.device = Some(r.device_id.clone());
            n.key_storage = Some(r.key_storage);
            n.tier = Some(tier_of(r.key_storage));
            n.prominent = r.state != RecoverState::Closed;
            n.request = Some(r);
            out.push(n);
        }
        let alerts: Alerts = decode(&u.session.call(api, "GET", "/v1/alerts", Vec::new())?)?;
        for m in alerts.alerts.iter() {
            let (kind, Some(a)) = (m.kind, m.alert.as_ref()) else {
                continue;
            };
            let kind = match kind {
                PushKind::NewDeviceLogin => NoticeKind::NewDeviceLogin,
                PushKind::LoginFailures => NoticeKind::LoginFailures,
                _ => continue,
            };
            let mut n = Notice::new(kind, a.at);
            n.device = Some(a.device_id.to_string());
            n.network = Some(a.network.as_str().to_string());
            n.failures = a.failures;
            n.server_reported = true;
            out.push(n);
        }
    }
    let names = revoke::device_names(u);
    let name = |id: &Option<String>| names.get(&parse_id(id.as_deref()?).ok()?).cloned();
    // What only the server says of a device gets no name of ours.
    for n in out.iter_mut().filter(|n| !n.server_reported) {
        n.device_name = name(&n.device);
        n.by_name = name(&n.by);
    }
    out.sort_by(|a, b| b.prominent.cmp(&a.prominent).then(b.at.cmp(&a.at)));
    Ok(out)
}
