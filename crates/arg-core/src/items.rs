//! Items as the UI sees them (DESIGN section 5): summaries, views in which every secret field
//! (05 section 2.2, rule 6) is replaced by a "present" flag, drafts, and the conversions to
//! and from `ItemRecordV1`.

use arg_proto::Encode;
use arg_proto::types::{Id, List, Set, Text};
use arg_proto::vault::{
    CustomField, CustomFieldKind, ItemBody, ItemRecordV1, MatchMode, TotpAlgorithm, TotpParams,
    UrlRule,
};
use zeroize::Zeroizing;

use crate::{Error, names, totp};

/// An item's type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemKind {
    /// A login.
    Login,
    /// A TOTP seed alone.
    Totp,
    /// A note.
    Note,
}

/// How a URL may be filled (05 section 2.2, `match_mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrlMatch {
    /// Exact origin, the default.
    Origin,
    /// Registrable domain.
    Domain,
    /// Never fill.
    Never,
}

/// A URL of a login.
#[derive(Clone, PartialEq, Eq)]
pub struct UrlView {
    /// The URL.
    pub url: String,
    /// Its match mode.
    pub matching: UrlMatch,
}

/// A custom field's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    /// Text.
    Text,
    /// Hidden: a secret field.
    Hidden,
    /// A URL.
    Url,
}

/// A custom field in a view. A hidden field's value is never in a view.
#[derive(Clone, PartialEq, Eq)]
pub struct FieldView {
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: FieldKind,
    /// The value, except for hidden fields.
    pub value: Option<String>,
    /// Whether the value is non-empty.
    pub present: bool,
}

/// TOTP settings without the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpView {
    /// Issuer.
    pub issuer: String,
    /// Account.
    pub account: String,
    /// 6 to 8.
    pub digits: u8,
    /// Seconds.
    pub period: u32,
    /// "SHA1", "SHA256" or "SHA512".
    pub algorithm: &'static str,
    /// Below the 128 bits RFC 4226 asks for (05 section 2.2, rule 2).
    pub short_secret: bool,
}

/// One line of `list_items`.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemSummary {
    /// Identifier, for the commands that take one. Only the core reads it.
    pub id: String,
    /// The vault it is in ([`crate::VaultInfo::id`]).
    pub vault: String,
    /// Type.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// User name (logins).
    pub username: String,
    /// Host of the first URL.
    pub host: Option<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// Whether a TOTP seed exists.
    pub has_totp: bool,
    /// In the trash.
    pub deleted: bool,
    /// A conflicting write happened and the user has not dismissed the mark, or a write waits
    /// for the user (05 section 3.7).
    pub conflicted: bool,
}

/// What `get_item` returns.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemView {
    /// Identifier, as in [`ItemSummary::id`].
    pub id: String,
    /// The version an edit builds on.
    pub version: u64,
    /// Type.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// User name.
    pub username: String,
    /// Whether a password is stored.
    pub password_present: bool,
    /// URLs.
    pub urls: Vec<UrlView>,
    /// TOTP settings, if any.
    pub totp: Option<TotpView>,
    /// Notes.
    pub notes: String,
    /// Tags.
    pub tags: Vec<String>,
    /// Custom fields.
    pub fields: Vec<FieldView>,
    /// In the trash.
    pub deleted: bool,
    /// See [`ItemSummary::conflicted`].
    pub conflicted: bool,
    /// A write of this item waits for the user's decision (05 section 3.7), and no other can be
    /// made before it. Without one, `conflicted` is a mark only.
    pub waiting: bool,
}

/// A secret field in a draft: the UI never held the old value, so it says whether to keep it.
#[derive(Clone)]
pub enum SecretEdit {
    /// Keep the stored value.
    Keep,
    /// Replace it (empty clears it).
    Set(Zeroizing<String>),
}

/// TOTP in a draft.
#[derive(Clone)]
pub enum TotpEdit {
    /// Keep the stored seed.
    Keep,
    /// Remove it.
    Remove,
    /// An `otpauth://` URI or a base32 secret.
    Set(Zeroizing<String>),
}

/// A custom field's value in a draft.
#[derive(Clone)]
pub enum FieldValue {
    /// A new value.
    Value(Zeroizing<String>),
    /// The value of the stored field at this position (for hidden fields the UI never saw).
    KeepFrom(usize),
}

/// A custom field in a draft.
#[derive(Clone)]
pub struct FieldDraft {
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: FieldKind,
    /// Value.
    pub value: FieldValue,
}

/// What `save_item` takes.
#[derive(Clone)]
pub struct ItemDraft {
    /// `None` creates an item.
    pub id: Option<String>,
    /// The vault for a new item ([`crate::VaultInfo::id`]); `None` is the first one. Ignored on
    /// an update: [`crate::Core::move_item`] moves items.
    pub vault: Option<String>,
    /// The version the user edited, from [`ItemView::version`]; ignored on create.
    pub base_version: u64,
    /// Type.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// User name (logins).
    pub username: String,
    /// Password (logins).
    pub password: SecretEdit,
    /// URLs (logins).
    pub urls: Vec<UrlView>,
    /// TOTP (logins and TOTP items).
    pub totp: TotpEdit,
    /// Notes.
    pub notes: String,
    /// Tags.
    pub tags: Vec<String>,
    /// Custom fields.
    pub fields: Vec<FieldDraft>,
}

impl ItemDraft {
    /// An empty draft for a new item.
    pub fn new(kind: ItemKind, title: &str) -> Self {
        Self {
            id: None,
            vault: None,
            base_version: 0,
            kind,
            title: title.into(),
            username: String::new(),
            password: SecretEdit::Set(Zeroizing::new(String::new())),
            urls: Vec::new(),
            totp: TotpEdit::Remove,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
        }
    }
}

/// A field `reveal_field` and `copy_field` name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    /// User name.
    Username,
    /// Password.
    Password,
    /// The TOTP secret, as base32.
    TotpSecret,
    /// The current TOTP code.
    TotpCode,
    /// Custom field at this position.
    Custom(usize),
}

/// A version in `item_history`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    /// The item version.
    pub version: u64,
    /// When it was written (ms since the Unix epoch, the writer's clock).
    pub created_at: u64,
    /// The current version.
    pub current: bool,
    /// Whether its content is still held (05 section 3.9).
    pub available: bool,
}

// Decrypted content: `Debug` prints only the type name (M2 WP2).
arg_proto::redacted_debug!(
    UrlView,
    FieldView,
    TotpView,
    ItemSummary,
    ItemView,
    SecretEdit,
    TotpEdit,
    FieldValue,
    FieldDraft,
    ItemDraft,
);

/// An item id as 32 hex digits.
pub fn id_hex(id: &Id) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Parses [`id_hex`].
pub fn parse_id(s: &str) -> Result<Id, Error> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return Err(Error::NotFound);
    }
    let mut out = [0u8; 16];
    for (i, pair) in b.chunks(2).enumerate() {
        let h = |c: u8| (c as char).to_digit(16).ok_or(Error::NotFound);
        out[i] = (h(pair[0])? * 16 + h(pair[1])?) as u8;
    }
    Id::new(out).map_err(|_| Error::NotFound)
}

fn kind_of(r: &ItemRecordV1) -> ItemKind {
    match r.body {
        ItemBody::Totp { .. } => ItemKind::Totp,
        ItemBody::Note | ItemBody::DirectoryEntry { .. } => ItemKind::Note,
        ItemBody::Login { .. } => ItemKind::Login,
    }
}

fn totp_of(r: &ItemRecordV1) -> Option<&TotpParams> {
    match &r.body {
        ItemBody::Login { totp, .. } => totp.as_ref(),
        ItemBody::Totp { totp } => Some(totp),
        _ => None,
    }
}

/// The host of a URL: what follows the scheme, up to the path, without user info.
pub(crate) fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next()?;
    let host = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn matching(m: MatchMode) -> UrlMatch {
    match m {
        MatchMode::RegistrableDomain => UrlMatch::Domain,
        MatchMode::NeverFill => UrlMatch::Never,
        _ => UrlMatch::Origin,
    }
}

pub(crate) fn summary(
    id: String,
    vault: &Id,
    r: &ItemRecordV1,
    deleted: bool,
    conflicted: bool,
) -> ItemSummary {
    let (username, host) = match &r.body {
        ItemBody::Login { username, urls, .. } => (
            username.as_str().to_string(),
            urls.first().and_then(|u| host(u.url.as_str())),
        ),
        _ => (String::new(), None),
    };
    ItemSummary {
        id,
        vault: vault.to_string(),
        kind: kind_of(r),
        title: r.title.as_str().to_string(),
        username,
        host,
        tags: r.tags.iter().map(|t| t.as_str().to_string()).collect(),
        has_totp: totp_of(r).is_some(),
        deleted,
        conflicted,
    }
}

/// Whether `query` (case-insensitive) occurs in the title, user name, a URL or a tag.
pub(crate) fn matches(r: &ItemRecordV1, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let q = query.to_lowercase();
    let has = |s: &str| s.to_lowercase().contains(&q);
    has(r.title.as_str())
        || r.tags.iter().any(|t| has(t.as_str()))
        || match &r.body {
            ItemBody::Login { username, urls, .. } => {
                has(username.as_str()) || urls.iter().any(|u| has(u.url.as_str()))
            }
            _ => false,
        }
}

pub(crate) fn view(
    id: String,
    version: u64,
    r: &ItemRecordV1,
    deleted: bool,
    conflicted: bool,
    waiting: bool,
) -> ItemView {
    let (username, password_present, urls) = match &r.body {
        ItemBody::Login {
            username,
            password,
            urls,
            ..
        } => (
            username.as_str().to_string(),
            !password.as_str().is_empty(),
            urls.iter()
                .map(|u| UrlView {
                    url: u.url.as_str().to_string(),
                    matching: matching(u.match_mode),
                })
                .collect(),
        ),
        _ => (String::new(), false, Vec::new()),
    };
    ItemView {
        id,
        version,
        kind: kind_of(r),
        title: r.title.as_str().to_string(),
        username,
        password_present,
        urls,
        totp: totp_of(r).map(|t| TotpView {
            issuer: t.issuer.as_str().to_string(),
            account: t.account.as_str().to_string(),
            digits: t.digits,
            period: t.period,
            algorithm: match t.algorithm {
                TotpAlgorithm::HmacSha1 => "SHA1",
                TotpAlgorithm::HmacSha256 => "SHA256",
                TotpAlgorithm::HmacSha512 => "SHA512",
            },
            short_secret: t.secret.len() < 16,
        }),
        notes: r.notes.as_str().to_string(),
        tags: r.tags.iter().map(|t| t.as_str().to_string()).collect(),
        fields: r
            .fields
            .iter()
            .map(|f| {
                let kind = match f.kind {
                    CustomFieldKind::Hidden => FieldKind::Hidden,
                    CustomFieldKind::Url => FieldKind::Url,
                    _ => FieldKind::Text,
                };
                FieldView {
                    name: f.name.as_str().to_string(),
                    kind,
                    value: (kind != FieldKind::Hidden).then(|| f.value.as_str().to_string()),
                    present: !f.value.as_str().is_empty(),
                }
            })
            .collect(),
        deleted,
        conflicted,
        waiting,
    }
}

/// One field's value, for `reveal_field` and `copy_field`.
pub(crate) fn field(r: &ItemRecordV1, f: Field, now_secs: u64) -> Result<Zeroizing<String>, Error> {
    let nf = || Error::NotFound;
    Ok(match f {
        Field::Username => match &r.body {
            ItemBody::Login { username, .. } => Zeroizing::new(username.as_str().to_string()),
            _ => return Err(nf()),
        },
        Field::Password => match &r.body {
            ItemBody::Login { password, .. } => Zeroizing::new(password.as_str().to_string()),
            _ => return Err(nf()),
        },
        Field::TotpSecret => totp::secret_base32(totp_of(r).ok_or_else(nf)?),
        Field::TotpCode => totp::code(totp_of(r).ok_or_else(nf)?, now_secs)?.0,
        Field::Custom(i) => {
            Zeroizing::new(r.fields.get(i).ok_or_else(nf)?.value.as_str().to_string())
        }
    })
}

pub(crate) fn totp_params(r: &ItemRecordV1) -> Option<&TotpParams> {
    totp_of(r)
}

fn text<const N: u32>(s: &str) -> Result<Text<N>, Error> {
    Text::new(s.to_string()).map_err(|_| Error::InvalidInput)
}

/// A record's encoding. The buffer has room for all of it from the start, so that it does not
/// grow and leave a copy of a password behind.
pub(crate) fn encode(r: &ItemRecordV1) -> Zeroizing<Vec<u8>> {
    let body = match &r.body {
        ItemBody::Login {
            username,
            password,
            urls,
            ..
        } => {
            let urls: usize = urls.iter().map(|u| u.url.as_str().len() + 6).sum();
            username.as_str().len() + password.as_str().len() + urls
        }
        _ => 0,
    };
    let fields = r.fields.iter();
    let fields: usize = fields
        .map(|f| f.name.as_str().len() + f.value.as_str().len() + 10)
        .sum();
    let tags: usize = r.tags.iter().map(|t| t.as_str().len() + 4).sum();
    let texts = r.title.as_str().len() + r.notes.as_str().len();
    // The rest is codes, lengths, a TOTP seed with its names and the item's origin.
    let mut out = Zeroizing::new(Vec::with_capacity(body + fields + tags + texts + 1024));
    let room = out.capacity();
    r.encode(&mut out);
    debug_assert!(out.len() <= room, "the buffer grew");
    out
}

/// Builds the record a draft describes; `old` supplies kept secrets.
pub(crate) fn build(d: &ItemDraft, old: Option<&ItemRecordV1>) -> Result<ItemRecordV1, Error> {
    let old_password = old.and_then(|r| match &r.body {
        ItemBody::Login { password, .. } => Some(password.clone()),
        _ => None,
    });
    let old_totp = old.and_then(totp_of).cloned();
    let totp = match &d.totp {
        TotpEdit::Keep => old_totp,
        TotpEdit::Remove => None,
        TotpEdit::Set(s) if s.trim().is_empty() => None,
        TotpEdit::Set(s) => Some(totp::parse_any(s)?),
    };
    let body = match d.kind {
        ItemKind::Login => ItemBody::Login {
            username: text(&d.username)?,
            password: match &d.password {
                SecretEdit::Keep => old_password.unwrap_or(text("")?),
                SecretEdit::Set(p) => text(p)?,
            },
            urls: List::new(
                d.urls
                    .iter()
                    .map(|u| {
                        Ok(UrlRule {
                            url: text(u.url.trim())?,
                            match_mode: match u.matching {
                                UrlMatch::Origin => MatchMode::ExactOrigin,
                                UrlMatch::Domain => MatchMode::RegistrableDomain,
                                UrlMatch::Never => MatchMode::NeverFill,
                            },
                        })
                    })
                    .collect::<Result<_, Error>>()?,
            )
            .map_err(|_| Error::InvalidInput)?,
            totp,
        },
        ItemKind::Totp => ItemBody::Totp {
            totp: totp.ok_or(Error::InvalidInput)?,
        },
        ItemKind::Note => ItemBody::Note,
    };
    let mut tags: Vec<Text<64>> = Vec::new();
    for t in &d.tags {
        let t = text::<64>(t.trim())?;
        if t.as_str() == names::TAG {
            return Err(Error::InvalidInput);
        }
        if !t.as_str().is_empty() && !tags.contains(&t) {
            tags.push(t);
        }
    }
    let fields = d
        .fields
        .iter()
        .map(|f| {
            let value = match &f.value {
                FieldValue::Value(v) => text(v)?,
                FieldValue::KeepFrom(i) => old
                    .and_then(|r| r.fields.get(*i))
                    .map(|x| x.value.clone())
                    .ok_or(Error::InvalidInput)?,
            };
            Ok(CustomField {
                name: text(&f.name)?,
                kind: match f.kind {
                    FieldKind::Text => CustomFieldKind::Text,
                    FieldKind::Hidden => CustomFieldKind::Hidden,
                    FieldKind::Url => CustomFieldKind::Url,
                },
                value,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let r = ItemRecordV1 {
        title: text(d.title.trim())?,
        body,
        notes: text(&d.notes)?,
        tags: Set::new(tags).map_err(|_| Error::InvalidInput)?,
        fields: List::new(fields).map_err(|_| Error::InvalidInput)?,
        moved_from: old.and_then(|r| r.moved_from.clone()),
    };
    if encode(&r).len() > arg_proto::vault::RECORD_MAX as usize {
        return Err(Error::Protocol(arg_proto::Error::ItemTooLarge));
    }
    Ok(r)
}

/// 05 section 3.7: secret fields that `current` changed from `base` while `local` kept
/// `base`'s value take `current`'s value.
pub(crate) fn carry_secrets(base: &ItemRecordV1, current: &ItemRecordV1, local: &mut ItemRecordV1) {
    if let (
        ItemBody::Login { password: bp, .. },
        ItemBody::Login { password: cp, .. },
        ItemBody::Login { password: lp, .. },
    ) = (&base.body, &current.body, &mut local.body)
        && bp != cp
        && lp == bp
    {
        *lp = cp.clone();
    }
    let (bt, ct) = (totp_of(base).cloned(), totp_of(current).cloned());
    if bt != ct && totp_of(local).cloned() == bt {
        match &mut local.body {
            ItemBody::Login { totp, .. } => *totp = ct,
            ItemBody::Totp { totp } => {
                if let Some(c) = ct {
                    *totp = c;
                }
            }
            _ => {}
        }
    }
    let hidden = |r: &ItemRecordV1, name: &Text<256>| {
        r.fields
            .iter()
            .find(|f| f.kind == CustomFieldKind::Hidden && &f.name == name)
            .map(|f| f.value.clone())
    };
    let mut fields = local.fields.clone().into_vec();
    for f in fields
        .iter_mut()
        .filter(|f| f.kind == CustomFieldKind::Hidden)
    {
        let (b, c) = (hidden(base, &f.name), hidden(current, &f.name));
        if let (Some(b), Some(c)) = (b, c)
            && b != c
            && f.value == b
        {
            f.value = c;
        }
    }
    if let Ok(l) = List::new(fields) {
        local.fields = l;
    }
}
