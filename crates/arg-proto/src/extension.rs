//! Structures of spec 08 (the browser extension channel): frames, requests and answers. This
//! module needs no cryptography, so the extension's WebAssembly module and the desktop app share
//! one decoder.

use zeroize::Zeroizing;

use crate::Error;
use crate::codec::{Decode, Encode, Reader};
use crate::types::{Bytes, Id, List, SecretText, Set, Text};

/// The channel's version: 08 section 2.3.
pub const VERSION: u16 = 0x0001;
/// The longest Noise message (Noise section 3).
pub const NOISE_MAX: usize = 65_535;
/// The longest `Encode(Request)` or `Encode(Answer)`: a transport message adds a 16-byte tag.
pub const PLAINTEXT_MAX: usize = NOISE_MAX - 16;
/// The longest `Encode(Frame)`: version, type, a length and a Noise message.
pub const FRAME_MAX: usize = 8 + NOISE_MAX;
/// The longest JSON text of a native message: `{"frame":"…"}` around `FRAME_MAX` bytes in Base64.
pub const NATIVE_MESSAGE_MAX: usize = 12 + FRAME_MAX.div_ceil(3) * 4;
/// Length of the first message of both handshakes.
pub const FIRST_MESSAGE_LEN: usize = 48;

/// An extension's id as the browser names it.
pub type ExtensionId = Text<128>;
/// A serialized origin.
pub type Origin = Text<300>;

/// Reads the version that starts every frame and `HostHello`, before anything else.
fn version(r: &mut Reader<'_>) -> Result<(), Error> {
    if u16::decode(r)? == VERSION {
        Ok(())
    } else {
        Err(Error::UnsupportedVersion)
    }
}

/// The version a frame names, whatever follows. The extension compares it with [`VERSION`] to
/// tell the user which side to update (08 section 2.3).
pub fn frame_version(frame: &[u8]) -> Option<u16> {
    u16::decode(&mut Reader::new(frame)).ok()
}

arg_struct! {
    /// `ChannelContext` (08 section 2.2). It is only encoded, never sent.
    pub struct ChannelContext {
        /// [`VERSION`].
        pub version: u16,
        /// The extension's id.
        pub extension_id: ExtensionId,
        /// Drawn by the extension for each try to pair.
        pub pairing_id: Id,
    }
}

impl ChannelContext {
    /// The context of this version.
    pub fn new(extension_id: ExtensionId, pairing_id: Id) -> Self {
        Self {
            version: VERSION,
            extension_id,
            pairing_id,
        }
    }
}

/// `HostHello` (08 section 2.3): the helper names the extension that the browser passed to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostHello {
    /// As the browser passed it.
    pub extension_id: ExtensionId,
}

impl Encode for HostHello {
    fn encode(&self, out: &mut Vec<u8>) {
        VERSION.encode(out);
        self.extension_id.encode(out);
    }
}

impl Decode for HostHello {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        version(r)?;
        Ok(Self {
            extension_id: Text::decode(r)?,
        })
    }
}

code_enum! {
    /// `Frame.frame_type` (08 section 2.3).
    pub enum FrameType, unlisted = Malformed {
        /// Extension to app: pairing message 1.
        Pair = 0x0001,
        /// Extension to app: session message 1.
        Connect = 0x0002,
        /// Every later Noise message.
        Noise = 0x0003,
        /// Extension to app: bring Arg's window forward.
        Show = 0x0004,
        /// App or helper to extension.
        Refused = 0x0005,
        /// App to extension: answers `show`.
        Shown = 0x0006,
    }
}

code_enum! {
    /// Why the app or the helper refuses (08 section 2.4). Not authenticated.
    pub enum Reason, unlisted = Malformed {
        /// The app does not speak this version.
        Version = 0x0001,
        /// No Arg app answers the helper.
        NotRunning = 0x0002,
        /// Arg is locked.
        Locked = 0x0003,
        /// The app knows no such pairing.
        NotPaired = 0x0004,
        /// No pairing code is valid now.
        NoCode = 0x0005,
        /// Not one of Arg's extensions, or a program that the pairing does not belong to.
        NotAllowed = 0x0006,
        /// Too many open connections.
        Busy = 0x0007,
        /// A frame that does not decode, does not belong here, does not verify or comes too late.
        Failed = 0x0008,
    }
}

/// `Frame` (08 section 2.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// Starts a pairing.
    Pair {
        /// The new pairing's id.
        pairing_id: Id,
        /// Pairing message 1.
        message: [u8; FIRST_MESSAGE_LEN],
    },
    /// Starts a session.
    Connect {
        /// The pairing.
        pairing_id: Id,
        /// Session message 1.
        message: [u8; FIRST_MESSAGE_LEN],
    },
    /// A later handshake message or a transport message.
    Noise(Bytes<65_535>),
    /// Brings Arg's window forward.
    Show,
    /// A refusal.
    Refused(Reason),
    /// Answers `show`.
    Shown,
}

impl Frame {
    /// A `noise` frame. Fails with `Malformed` if `message` is longer than [`NOISE_MAX`].
    pub fn noise(message: Vec<u8>) -> Result<Self, Error> {
        Bytes::new(message).map(Self::Noise)
    }
}

impl Encode for Frame {
    fn encode(&self, out: &mut Vec<u8>) {
        VERSION.encode(out);
        match self {
            Self::Pair {
                pairing_id,
                message,
            } => {
                FrameType::Pair.encode(out);
                pairing_id.encode(out);
                message.encode(out);
            }
            Self::Connect {
                pairing_id,
                message,
            } => {
                FrameType::Connect.encode(out);
                pairing_id.encode(out);
                message.encode(out);
            }
            Self::Noise(message) => {
                FrameType::Noise.encode(out);
                message.encode(out);
            }
            Self::Show => FrameType::Show.encode(out),
            Self::Refused(reason) => {
                FrameType::Refused.encode(out);
                reason.encode(out);
            }
            Self::Shown => FrameType::Shown.encode(out),
        }
    }
}

impl Decode for Frame {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        version(r)?;
        Ok(match FrameType::decode(r)? {
            FrameType::Pair => Self::Pair {
                pairing_id: Id::decode(r)?,
                message: r.array()?,
            },
            FrameType::Connect => Self::Connect {
                pairing_id: Id::decode(r)?,
                message: r.array()?,
            },
            FrameType::Noise => Self::Noise(Bytes::decode(r)?),
            FrameType::Show => Self::Show,
            FrameType::Refused => Self::Refused(Reason::decode(r)?),
            FrameType::Shown => Self::Shown,
        })
    }
}

/// No request or answer that holds a secret is longer.
const SECRET_MAX: usize = 4096;

/// The encoding of a request or an answer. The buffer is large enough from the start for each
/// one that holds a secret, so that it does not grow and leave a copy behind.
pub fn to_secret_bytes(message: &impl Encode) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(SECRET_MAX));
    message.encode(&mut out);
    out
}

// 2.5: shared parts of requests and answers.

arg_struct! {
    /// `LoginRef` (08 section 2.5).
    #[derive(Copy, Hash)]
    pub struct LoginRef {
        /// The vault.
        pub vault_id: Id,
        /// The item in it.
        pub item_id: Id,
    }
}

/// `PageAddress` (08 section 2.5): what the browser reports about the page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageAddress {
    page: Origin,
    frame: Option<Origin>,
}

impl PageAddress {
    /// Fails with `Malformed` if `frame` equals `page` (section 2.5, rule 1).
    pub fn new(page: Origin, frame: Option<Origin>) -> Result<Self, Error> {
        if frame.as_ref() == Some(&page) {
            return Err(Error::Malformed);
        }
        Ok(Self { page, frame })
    }

    /// The origin of the tab's page.
    pub fn page(&self) -> &str {
        self.page.as_str()
    }

    /// The origin of the frame that holds the form, if it is another one.
    pub fn frame(&self) -> Option<&str> {
        self.frame.as_ref().map(Text::as_str)
    }

    /// The address that counts: the frame's if there is one, otherwise the page's.
    pub fn counts(&self) -> &str {
        self.frame().unwrap_or(self.page())
    }
}

impl Encode for PageAddress {
    fn encode(&self, out: &mut Vec<u8>) {
        self.page.encode(out);
        self.frame.encode(out);
    }
}

impl Decode for PageAddress {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let page = Text::decode(r)?;
        Self::new(page, Option::decode(r)?)
    }
}

/// `text` as `LoginEntry` shows it: cut at a character boundary, with `…` at its end, if it is
/// longer than 256 bytes (08 section 2.5, rule 2). U+0000 cannot occur in a stored text.
pub fn display_text(text: &str) -> Text<256> {
    const MAX: usize = 256;
    const MARK: &str = "…";
    let cut = if text.len() <= MAX {
        text.to_owned()
    } else {
        let mut end = MAX - MARK.len();
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        [&text[..end], MARK].concat()
    };
    Text::new(cut).unwrap_or_default()
}

arg_struct! {
    redacted;
    /// `LoginEntry` (08 section 2.5): what the popup shows of a login.
    pub struct LoginEntry {
        /// Which login.
        pub login: LoginRef,
        /// For display; see [`display_text`].
        pub title: Text<256>,
        /// For display; see [`display_text`].
        pub username: Text<256>,
        /// The login has a password.
        pub has_password: bool,
        /// The login has a TOTP secret.
        pub has_code: bool,
        /// False for a fill-only login.
        pub may_copy: bool,
        /// False for a login that the user may not edit.
        pub may_change: bool,
    }
}

code_enum! {
    /// A field of a login (08 section 2.5, rule 4). The TOTP secret has no code.
    pub enum Field, unlisted = Malformed {
        /// The user name.
        Username = 0x0001,
        /// The password.
        Password = 0x0002,
        /// The current one-time code.
        Code = 0x0003,
    }
}

/// The fields a `fill` asks for: at least one, in ascending order of their codes.
pub type Fields = Set<Field, 3>;
/// A password, or another secret value, in a message.
pub type Password = SecretText<1024>;

code_enum! {
    /// `Request.request_type` and `Answer.request_type` (08 section 2.6).
    pub enum RequestType, unlisted = Malformed {
        /// Only in the answer to pairing message 3.
        Pair = 0x0001,
        /// The logins for an address.
        Match = 0x0002,
        /// The values of one login.
        Fill = 0x0003,
        /// One value to the clipboard.
        Copy = 0x0004,
        /// Whether a typed login is new.
        Check = 0x0005,
        /// A new login.
        Save = 0x0006,
        /// A new password for a login.
        Update = 0x0007,
        /// One more address for a login.
        AddAddress = 0x0008,
        /// A new login with a created password.
        Create = 0x0009,
        /// A created password for a login.
        Renew = 0x000A,
        /// Ends the pairing.
        Disconnect = 0x000B,
        /// A typed login that the user may want to save later.
        Offer = 0x000C,
        /// The typed logins that wait for the user.
        Offers = 0x000D,
        /// The user's answer about one of them.
        Settle = 0x000E,
    }
}

code_enum! {
    /// `Request.decision` of `settle` (08 section 2.6).
    pub enum Decision, unlisted = Malformed {
        /// Save it as a new login.
        Save = 0x0001,
        /// Update the login that the offer names.
        Update = 0x0002,
        /// Forget it.
        Drop = 0x0003,
    }
}

/// `Request` (08 section 2.6).
#[derive(Clone, PartialEq, Eq)]
pub enum Request {
    /// The logins for an address.
    Match {
        /// Where the form is.
        address: PageAddress,
    },
    /// The values of one login.
    Fill {
        /// Where the form is.
        address: PageAddress,
        /// Which login.
        login: LoginRef,
        /// At least one.
        fields: Fields,
    },
    /// One value to the clipboard.
    Copy {
        /// Where the form is.
        address: PageAddress,
        /// Which login.
        login: LoginRef,
        /// Which value.
        field: Field,
    },
    /// Whether a typed login is new.
    Check {
        /// Where the form is.
        address: PageAddress,
        /// As typed; empty if the page shows none.
        username: Text<1024>,
        /// As typed; not empty.
        password: Password,
    },
    /// A new login.
    Save {
        /// Where the form is.
        address: PageAddress,
        /// Empty for the host's name.
        title: Text<1024>,
        /// May be empty.
        username: Text<1024>,
        /// Not empty.
        password: Password,
    },
    /// A new password for a login.
    Update {
        /// Where the form is.
        address: PageAddress,
        /// Which login.
        login: LoginRef,
        /// Not empty.
        password: Password,
    },
    /// One more address for a login.
    AddAddress {
        /// The address to add.
        address: PageAddress,
        /// Which login.
        login: LoginRef,
    },
    /// A new login with a created password.
    Create {
        /// Where the form is.
        address: PageAddress,
        /// Empty for the host's name.
        title: Text<1024>,
        /// May be empty.
        username: Text<1024>,
        /// The page's limit in characters, or 0.
        max_length: u16,
    },
    /// A created password for a login.
    Renew {
        /// Where the form is.
        address: PageAddress,
        /// Which login.
        login: LoginRef,
        /// The page's limit in characters, or 0.
        max_length: u16,
    },
    /// Ends the pairing.
    Disconnect,
    /// A typed login that the user may want to save later.
    Offer {
        /// Where the form was.
        address: PageAddress,
        /// As typed; empty if the page showed none.
        username: Text<1024>,
        /// On a form that changes the password, the one before; otherwise empty.
        old_password: Password,
        /// As typed; not empty.
        password: Password,
    },
    /// The typed logins that wait for the user.
    Offers,
    /// The user's answer about one of them.
    Settle {
        /// Which one.
        offer_id: Id,
        /// What to do with it.
        decision: Decision,
        /// The user name to save it with; empty for the other decisions.
        username: Text<1024>,
    },
}

redacted_debug!(Request);

fn not_empty(p: Password) -> Result<Password, Error> {
    if p.as_str().is_empty() {
        Err(Error::Malformed)
    } else {
        Ok(p)
    }
}

impl Request {
    /// The request's type.
    pub fn request_type(&self) -> RequestType {
        match self {
            Self::Match { .. } => RequestType::Match,
            Self::Fill { .. } => RequestType::Fill,
            Self::Copy { .. } => RequestType::Copy,
            Self::Check { .. } => RequestType::Check,
            Self::Save { .. } => RequestType::Save,
            Self::Update { .. } => RequestType::Update,
            Self::AddAddress { .. } => RequestType::AddAddress,
            Self::Create { .. } => RequestType::Create,
            Self::Renew { .. } => RequestType::Renew,
            Self::Disconnect => RequestType::Disconnect,
            Self::Offer { .. } => RequestType::Offer,
            Self::Offers => RequestType::Offers,
            Self::Settle { .. } => RequestType::Settle,
        }
    }

    /// The address the request names, if it carries one.
    pub fn address(&self) -> Option<&PageAddress> {
        match self {
            Self::Match { address }
            | Self::Fill { address, .. }
            | Self::Copy { address, .. }
            | Self::Check { address, .. }
            | Self::Save { address, .. }
            | Self::Update { address, .. }
            | Self::AddAddress { address, .. }
            | Self::Create { address, .. }
            | Self::Renew { address, .. }
            | Self::Offer { address, .. } => Some(address),
            Self::Disconnect | Self::Offers | Self::Settle { .. } => None,
        }
    }
}

impl Encode for Request {
    fn encode(&self, out: &mut Vec<u8>) {
        self.request_type().encode(out);
        if let Some(address) = self.address() {
            address.encode(out);
        }
        match self {
            Self::Match { .. } | Self::Disconnect | Self::Offers => {}
            Self::Fill { login, fields, .. } => {
                login.encode(out);
                fields.encode(out);
            }
            Self::Copy { login, field, .. } => {
                login.encode(out);
                field.encode(out);
            }
            Self::Check {
                username, password, ..
            } => {
                username.encode(out);
                password.encode(out);
            }
            Self::Save {
                title,
                username,
                password,
                ..
            } => {
                title.encode(out);
                username.encode(out);
                password.encode(out);
            }
            Self::Update {
                login, password, ..
            } => {
                login.encode(out);
                password.encode(out);
            }
            Self::AddAddress { login, .. } => login.encode(out),
            Self::Create {
                title,
                username,
                max_length,
                ..
            } => {
                title.encode(out);
                username.encode(out);
                max_length.encode(out);
            }
            Self::Renew {
                login, max_length, ..
            } => {
                login.encode(out);
                max_length.encode(out);
            }
            Self::Offer {
                username,
                old_password,
                password,
                ..
            } => {
                username.encode(out);
                old_password.encode(out);
                password.encode(out);
            }
            Self::Settle {
                offer_id,
                decision,
                username,
            } => {
                offer_id.encode(out);
                decision.encode(out);
                username.encode(out);
            }
        }
    }
}

impl Decode for Request {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let request_type = RequestType::decode(r)?;
        // Section 2.6, rule 1: `pair` is never a request.
        match request_type {
            RequestType::Pair => return Err(Error::Malformed),
            RequestType::Disconnect => return Ok(Self::Disconnect),
            RequestType::Offers => return Ok(Self::Offers),
            RequestType::Settle => {
                let offer_id = Id::decode(r)?;
                let decision = Decision::decode(r)?;
                let username = Text::<1024>::decode(r)?;
                // Rule 4.
                if decision != Decision::Save && !username.as_str().is_empty() {
                    return Err(Error::Malformed);
                }
                return Ok(Self::Settle {
                    offer_id,
                    decision,
                    username,
                });
            }
            _ => {}
        }
        let address = PageAddress::decode(r)?;
        Ok(match request_type {
            RequestType::Match => Self::Match { address },
            RequestType::Fill => {
                let login = LoginRef::decode(r)?;
                let fields = Fields::decode(r)?;
                if fields.is_empty() {
                    return Err(Error::Malformed);
                }
                Self::Fill {
                    address,
                    login,
                    fields,
                }
            }
            RequestType::Copy => Self::Copy {
                address,
                login: LoginRef::decode(r)?,
                field: Field::decode(r)?,
            },
            RequestType::Check => Self::Check {
                address,
                username: Text::decode(r)?,
                password: not_empty(Password::decode(r)?)?,
            },
            RequestType::Save => Self::Save {
                address,
                title: Text::decode(r)?,
                username: Text::decode(r)?,
                password: not_empty(Password::decode(r)?)?,
            },
            RequestType::Update => Self::Update {
                address,
                login: LoginRef::decode(r)?,
                password: not_empty(Password::decode(r)?)?,
            },
            RequestType::AddAddress => Self::AddAddress {
                address,
                login: LoginRef::decode(r)?,
            },
            RequestType::Create => Self::Create {
                address,
                title: Text::decode(r)?,
                username: Text::decode(r)?,
                max_length: u16::decode(r)?,
            },
            RequestType::Renew => Self::Renew {
                address,
                login: LoginRef::decode(r)?,
                max_length: u16::decode(r)?,
            },
            RequestType::Offer => Self::Offer {
                address,
                username: Text::decode(r)?,
                old_password: Password::decode(r)?,
                password: not_empty(Password::decode(r)?)?,
            },
            RequestType::Pair
            | RequestType::Disconnect
            | RequestType::Offers
            | RequestType::Settle => return Err(Error::Malformed),
        })
    }
}

// 2.7: answers.

arg_struct! {
    redacted;
    /// `FieldValue` (08 section 2.7).
    pub struct FieldValue {
        /// Which field.
        pub field: Field,
        /// Its value.
        pub value: Password,
    }
}

arg_struct! {
    redacted;
    /// `DomainEntry` (08 section 2.7): a login saved for another host of the same domain.
    pub struct DomainEntry {
        /// The login.
        pub entry: LoginEntry,
        /// Where it is saved.
        pub host: Origin,
    }
}

/// `MatchAnswer` (08 section 2.7).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MatchAnswer {
    logins: List<LoginEntry, 100>,
    more: bool,
    same_domain: List<DomainEntry, 10>,
    look_alike: Option<Origin>,
}

redacted_debug!(MatchAnswer);

impl MatchAnswer {
    /// Logins that match. `more` says that others were left out.
    pub fn logins(logins: List<LoginEntry, 100>, more: bool) -> Self {
        Self {
            logins,
            more,
            ..Self::default()
        }
    }

    /// No login matches, but these are saved for the same domain.
    pub fn same_domain(same_domain: List<DomainEntry, 10>) -> Self {
        Self {
            same_domain,
            ..Self::default()
        }
    }

    /// No login matches and none is saved for the same domain, but the page resembles this host.
    pub fn look_alike(host: Origin) -> Self {
        Self {
            look_alike: Some(host),
            ..Self::default()
        }
    }

    /// The logins that match.
    pub fn matching(&self) -> &[LoginEntry] {
        &self.logins
    }

    /// Whether others matched and were left out.
    pub fn more(&self) -> bool {
        self.more
    }

    /// Logins of the same domain, only if none matches.
    pub fn domain_logins(&self) -> &[DomainEntry] {
        &self.same_domain
    }

    /// The host the page resembles, only if there is nothing else.
    pub fn resembles(&self) -> Option<&str> {
        self.look_alike.as_ref().map(Text::as_str)
    }
}

impl Encode for MatchAnswer {
    fn encode(&self, out: &mut Vec<u8>) {
        self.logins.encode(out);
        self.more.encode(out);
        self.same_domain.encode(out);
        self.look_alike.encode(out);
    }
}

impl Decode for MatchAnswer {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let a = Self {
            logins: List::decode(r)?,
            more: bool::decode(r)?,
            same_domain: List::decode(r)?,
            look_alike: Option::decode(r)?,
        };
        let none = a.logins.is_empty();
        let hints_fit = (none || a.same_domain.is_empty())
            && (a.look_alike.is_none() || (none && a.same_domain.is_empty()));
        if hints_fit && !(none && a.more) {
            Ok(a)
        } else {
            Err(Error::Malformed)
        }
    }
}

/// `CheckAnswer` (08 section 2.7).
#[derive(Clone, PartialEq, Eq)]
pub enum CheckAnswer {
    /// Arg does not have this login.
    New,
    /// The user name is known, the password differs.
    Changed(LoginEntry),
    /// Arg has it.
    Known(LoginEntry),
}

redacted_debug!(CheckAnswer);

code_enum! {
    /// `CheckAnswer.state`.
    pub enum CheckState, unlisted = Malformed {
        /// See [`CheckAnswer::New`].
        New = 0x0001,
        /// See [`CheckAnswer::Changed`].
        Changed = 0x0002,
        /// See [`CheckAnswer::Known`].
        Known = 0x0003,
    }
}

impl Encode for CheckAnswer {
    fn encode(&self, out: &mut Vec<u8>) {
        let (state, login) = match self {
            Self::New => (CheckState::New, None),
            Self::Changed(l) => (CheckState::Changed, Some(l)),
            Self::Known(l) => (CheckState::Known, Some(l)),
        };
        state.encode(out);
        match login {
            None => out.push(0),
            Some(l) => {
                out.push(1);
                l.encode(out);
            }
        }
    }
}

impl Decode for CheckAnswer {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let state = CheckState::decode(r)?;
        match (state, Option::<LoginEntry>::decode(r)?) {
            (CheckState::New, None) => Ok(Self::New),
            (CheckState::Changed, Some(l)) => Ok(Self::Changed(l)),
            (CheckState::Known, Some(l)) => Ok(Self::Known(l)),
            _ => Err(Error::Malformed),
        }
    }
}

arg_struct! {
    redacted;
    /// `OfferEntry` (08 section 2.7): a typed login that waits for the user, without its
    /// password.
    pub struct OfferEntry {
        /// Names it in `settle`.
        pub offer_id: Id,
        /// Where it was typed.
        pub host: Origin,
        /// As typed; may be empty.
        pub username: Text<1024>,
        /// The login that `update` would change. `None` if it is new.
        pub changes: Option<LoginEntry>,
    }
}

/// `Answer.outcome` of a request that was carried out.
pub const OUTCOME_DONE: u16 = 0x0001;

code_enum! {
    /// Every other `Answer.outcome` (08 section 2.7).
    pub enum Problem, unlisted = Malformed {
        /// The address is not one Arg fills on.
        BadAddress = 0x0002,
        /// The login does not exist, or does not match the address.
        NoMatch = 0x0003,
        /// The user's permission for this login does not allow it.
        NotPermitted = 0x0004,
        /// A limit of 08 section 3.8.
        Limit = 0x0005,
        /// The user refused in Arg's window (`pair` only).
        Declined = 0x0006,
        /// The login has no such field, or its content is missing, or no password fits.
        NotAvailable = 0x0007,
        /// The change could not be stored. Nothing changed.
        NotSaved = 0x0008,
    }
}

/// What a request that was carried out returns (08 section 2.7).
#[derive(Clone, PartialEq, Eq)]
pub enum Done {
    /// The pairing is stored.
    Pair,
    /// The logins, or the hints.
    Match(MatchAnswer),
    /// The fields asked for, in that order.
    Fill(List<FieldValue, 3>),
    /// The value is on the clipboard.
    Copy,
    /// How the typed login compares.
    Check(CheckAnswer),
    /// The new login.
    Save(LoginRef),
    /// The new password is stored.
    Update,
    /// The address is stored.
    AddAddress,
    /// The new login and its password, already stored.
    Create {
        /// The new login.
        login: LoginRef,
        /// The created password.
        password: Password,
    },
    /// The new password, already stored.
    Renew {
        /// The created password.
        password: Password,
    },
    /// The pairing is deleted.
    Disconnect,
    /// How the typed login compares. Unless it is known, the app keeps it for a while.
    Offer(CheckAnswer),
    /// The typed logins that wait, the newest first.
    Offers(List<OfferEntry, 5>),
    /// The user's answer is carried out.
    Settle,
}

redacted_debug!(Done);

impl Done {
    /// The request it answers.
    pub fn request_type(&self) -> RequestType {
        match self {
            Self::Pair => RequestType::Pair,
            Self::Match(_) => RequestType::Match,
            Self::Fill(_) => RequestType::Fill,
            Self::Copy => RequestType::Copy,
            Self::Check(_) => RequestType::Check,
            Self::Save(_) => RequestType::Save,
            Self::Update => RequestType::Update,
            Self::AddAddress => RequestType::AddAddress,
            Self::Create { .. } => RequestType::Create,
            Self::Renew { .. } => RequestType::Renew,
            Self::Disconnect => RequestType::Disconnect,
            Self::Offer(_) => RequestType::Offer,
            Self::Offers(_) => RequestType::Offers,
            Self::Settle => RequestType::Settle,
        }
    }
}

/// `Answer` (08 section 2.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Carried out.
    Done(Done),
    /// Not carried out.
    Not(RequestType, Problem),
}

impl Answer {
    /// The request it answers.
    pub fn request_type(&self) -> RequestType {
        match self {
            Self::Done(d) => d.request_type(),
            Self::Not(t, _) => *t,
        }
    }
}

impl Encode for Answer {
    fn encode(&self, out: &mut Vec<u8>) {
        self.request_type().encode(out);
        let done = match self {
            Self::Not(_, problem) => return problem.encode(out),
            Self::Done(d) => d,
        };
        OUTCOME_DONE.encode(out);
        match done {
            Done::Pair
            | Done::Copy
            | Done::Update
            | Done::AddAddress
            | Done::Disconnect
            | Done::Settle => {}
            Done::Match(m) => m.encode(out),
            Done::Fill(values) => values.encode(out),
            Done::Check(c) | Done::Offer(c) => c.encode(out),
            Done::Offers(all) => all.encode(out),
            Done::Save(login) => login.encode(out),
            Done::Create { login, password } => {
                login.encode(out);
                password.encode(out);
            }
            Done::Renew { password } => password.encode(out),
        }
    }
}

impl Decode for Answer {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let request_type = RequestType::decode(r)?;
        let outcome = u16::decode(r)?;
        if outcome != OUTCOME_DONE {
            return Ok(Self::Not(request_type, Problem::from_code(outcome)?));
        }
        Ok(Self::Done(match request_type {
            RequestType::Pair => Done::Pair,
            RequestType::Match => Done::Match(MatchAnswer::decode(r)?),
            RequestType::Fill => Done::Fill(List::decode(r)?),
            RequestType::Copy => Done::Copy,
            RequestType::Check => Done::Check(CheckAnswer::decode(r)?),
            RequestType::Save => Done::Save(LoginRef::decode(r)?),
            RequestType::Update => Done::Update,
            RequestType::AddAddress => Done::AddAddress,
            RequestType::Create => Done::Create {
                login: LoginRef::decode(r)?,
                password: Password::decode(r)?,
            },
            RequestType::Renew => Done::Renew {
                password: Password::decode(r)?,
            },
            RequestType::Disconnect => Done::Disconnect,
            RequestType::Offer => Done::Offer(CheckAnswer::decode(r)?),
            RequestType::Offers => Done::Offers(List::decode(r)?),
            RequestType::Settle => Done::Settle,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t<const M: u32>(s: &str) -> Text<M> {
        Text::new(s.into()).unwrap()
    }

    fn login() -> LoginRef {
        LoginRef {
            vault_id: Id::new([1; 16]).unwrap(),
            item_id: Id::new([2; 16]).unwrap(),
        }
    }

    fn entry(n: usize) -> LoginEntry {
        LoginEntry {
            login: login(),
            title: display_text(&"t".repeat(n)),
            username: display_text(&"u".repeat(n)),
            has_password: true,
            has_code: false,
            may_copy: true,
            may_change: true,
        }
    }

    #[test]
    fn sizes_named_in_the_spec() {
        let id = Id::new([7; 16]).unwrap();
        let pair = Frame::Pair {
            pairing_id: id,
            message: [9; 48],
        };
        assert_eq!(pair.to_bytes().len(), 68);
        assert_eq!(Frame::Refused(Reason::Failed).to_bytes().len(), 6);
        assert_eq!(Frame::Show.to_bytes().len(), 4);
        let full = Frame::noise(vec![0; NOISE_MAX]).unwrap();
        assert_eq!(full.to_bytes().len(), FRAME_MAX);
        assert_eq!(FRAME_MAX, 65_543);
        assert_eq!(NATIVE_MESSAGE_MAX, 87_404);
        assert_eq!(
            Frame::noise(vec![0; NOISE_MAX + 1]).unwrap_err(),
            Error::Malformed
        );
        // The longest answer fits into one transport message.
        let all = MatchAnswer::logins(List::new(vec![entry(256); 100]).unwrap(), true);
        let long = Answer::Done(Done::Match(all)).to_bytes();
        assert!(long.len() < PLAINTEXT_MAX, "{}", long.len());
    }

    #[test]
    fn version_comes_first() {
        let mut f = Frame::Show.to_bytes();
        f[1] = 2;
        assert_eq!(Frame::from_bytes(&f), Err(Error::UnsupportedVersion));
        assert_eq!(frame_version(&f), Some(2));
        // Whatever follows.
        assert_eq!(
            Frame::from_bytes(&[0, 2, 0xAA, 0xBB, 0xCC]),
            Err(Error::UnsupportedVersion)
        );
        assert_eq!(Frame::from_bytes(&[0]), Err(Error::Malformed));
        assert_eq!(
            HostHello::from_bytes(&[0, 0]),
            Err(Error::UnsupportedVersion)
        );
    }

    #[test]
    fn display_text_cuts_at_a_character() {
        assert_eq!(display_text(&"a".repeat(256)).as_str().len(), 256);
        let long = display_text(&"é".repeat(200));
        assert!(long.as_str().ends_with('…'));
        assert!(long.as_str().len() <= 256);
        assert_eq!(long.as_str().chars().count(), 127);
    }

    #[test]
    fn rules_of_requests() {
        let address = PageAddress::new(t("https://a.example"), None).unwrap();
        assert!(PageAddress::new(t("https://a.example"), Some(t("https://a.example"))).is_err());
        let empty = Request::Fill {
            address: address.clone(),
            login: login(),
            fields: Set::new(vec![]).unwrap(),
        };
        assert_eq!(
            Request::from_bytes(&empty.to_bytes()),
            Err(Error::Malformed)
        );
        let no_password = Request::Update {
            address,
            login: login(),
            password: Password::default(),
        };
        assert_eq!(
            Request::from_bytes(&no_password.to_bytes()),
            Err(Error::Malformed)
        );
        // `pair` is never a request.
        assert_eq!(Request::from_bytes(&[0, 1]), Err(Error::Malformed));
        assert_eq!(Request::from_bytes(&[0, 0x0B]), Ok(Request::Disconnect));
    }

    #[test]
    fn rules_of_answers() {
        let host = DomainEntry {
            entry: entry(3),
            host: t("www.a.example"),
        };
        let bad = [
            MatchAnswer {
                logins: List::new(vec![entry(1)]).unwrap(),
                same_domain: List::new(vec![host.clone()]).unwrap(),
                ..MatchAnswer::default()
            },
            MatchAnswer {
                same_domain: List::new(vec![host]).unwrap(),
                look_alike: Some(t("b.example")),
                ..MatchAnswer::default()
            },
            MatchAnswer {
                more: true,
                ..MatchAnswer::default()
            },
        ];
        for m in bad {
            let a = Answer::Done(Done::Match(m)).to_bytes();
            assert_eq!(Answer::from_bytes(&a), Err(Error::Malformed));
        }
        // `new` with a login, `known` without one.
        assert!(CheckAnswer::from_bytes(&[0, 3, 0]).is_err());
        let mut known = CheckAnswer::Known(entry(1)).to_bytes();
        known[1] = 1;
        assert!(CheckAnswer::from_bytes(&known).is_err());
        // Outcome 0 and 9 are not registered.
        assert!(Answer::from_bytes(&[0, 2, 0, 0]).is_err());
        assert!(Answer::from_bytes(&[0, 2, 0, 9]).is_err());
        assert_eq!(
            Answer::from_bytes(&[0, 1, 0, 6]),
            Ok(Answer::Not(RequestType::Pair, Problem::Declined))
        );
    }

    #[test]
    fn messages_with_secrets_fit_the_buffer() {
        let long = || Password::new(Zeroizing::new("p".repeat(1024))).unwrap();
        let address = PageAddress::new(t(&"a".repeat(300)), Some(t(&"b".repeat(300)))).unwrap();
        let save = Request::Save {
            address,
            title: t(&"t".repeat(1024)),
            username: t(&"u".repeat(1024)),
            password: long(),
        };
        let fill = [Field::Username, Field::Password, Field::Code].map(|field| FieldValue {
            field,
            value: long(),
        });
        let fill = Answer::Done(Done::Fill(List::new(fill.into()).unwrap()));
        for len in [save.to_bytes().len(), fill.to_bytes().len()] {
            assert!(len <= SECRET_MAX, "{len}");
        }
        assert_eq!(to_secret_bytes(&save)[..], save.to_bytes());
        assert_eq!(to_secret_bytes(&save).capacity(), SECRET_MAX);
    }

    #[test]
    fn nothing_secret_is_printed() {
        let f = Done::Renew {
            password: Password::new(Zeroizing::new("hunter2".into())).unwrap(),
        };
        let shown = format!("{:?} {:?}", Answer::Done(f.clone()), f);
        assert!(!shown.contains("hunter2"), "{shown}");
        let check = Request::Check {
            address: PageAddress::new(t("https://a.example"), None).unwrap(),
            username: t("someone"),
            password: Password::new(Zeroizing::new("hunter2".into())).unwrap(),
        };
        assert_eq!(format!("{check:?}"), "Request { .. }");
    }
}
