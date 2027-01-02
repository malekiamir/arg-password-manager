//! What a connected browser may ask of Arg (docs/spec/08-extension.md sections 3.6 to 3.8),
//! answered from a read-only view of the logins. A value leaves the core here only for a login
//! that the user's own addresses tie to the page, one login at a time.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use arg_proto::Decode;
use arg_proto::extension::{
    Answer, CheckAnswer, Decision, DomainEntry, Done, Field, FieldValue, LoginEntry, LoginRef,
    MatchAnswer, OfferEntry, Origin, PageAddress, Password, Problem, Request, RequestType,
    display_text,
};
use arg_proto::types::{Id, List, Set, Text};
use arg_proto::vault::{ItemBody, ItemRecordV1, MatchMode, UrlRule, VaultEntryType};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::address::{Fit, Page, Rule, Site, fit, look_alike, rules, same_domain};
use crate::browsers::{Browsers, Fill, FillInfo};
use crate::cache::Row;
use crate::gate::Ticket;
use crate::generator::{self, GeneratorOptions};
use crate::guard::Guard;
use crate::vault::{Env, Vault};
use crate::{Error, items};

/// Logins in an answer to `match`, and hints (08 section 2.7).
const LOGINS: usize = 100;
const HINTS: usize = 10;
/// The length of a created password, and the shortest that a page may ask for.
const LENGTH: usize = 20;
const SHORTEST: usize = 8;
/// Typed logins that wait for the user, for each browser, and how long (08 section 3.7).
const OFFERS: usize = 5;
const OFFERED: u64 = 5 * 60 * 1000;

/// What the user may do with an item (04 section 3.1). Their own items are always `Edit`;
/// shared ones come with M4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Permission {
    /// Its secrets leave the core only through the fill channel (04 section 3.7).
    FillOnly,
    /// See and copy.
    View,
    /// Change too.
    Edit,
}

/// What a request comes to.
#[derive(Debug)]
pub enum Reply {
    /// The answer to send.
    Answer(Answer),
    /// Not done yet: pass it to [`crate::Core::change`], send what that returns, and call
    /// [`crate::Core::sync`] afterwards.
    Change(Change),
}

/// A change that a browser asked for and may make (08 section 3.7, step 7).
pub struct Change {
    /// Whose it is.
    pub(crate) ticket: Ticket,
    page: Site,
    origin: Text<2048>,
    login: LoginRef,
    what: What,
    at: u64,
    /// The offer that it answers.
    pub(crate) settles: Option<Id>,
}

arg_proto::redacted_debug!(Change);

/// A typed login that waits for the user (08 section 3.7, `offer`). It is in this memory only.
struct Offer {
    offer_id: Id,
    pairing_id: Id,
    address: PageAddress,
    page: Site,
    username: Text<1024>,
    old_password: Password,
    password: Password,
    at: u64,
}

struct NewLogin {
    title: Text<1024>,
    username: Text<1024>,
    password: Password,
}

enum What {
    Save(NewLogin),
    Create(NewLogin),
    Update(Password),
    Renew(Password),
    AddAddress,
}

/// A request that has passed steps 2 to 6.
enum Ready {
    Done(Done),
    /// Hands out values of this login.
    Values(LoginRef, Done),
    Copy(LoginRef, Zeroizing<String>),
    Change(Change),
    /// Keeps a typed login. The answer says how it compares.
    Keep(Box<Offer>, CheckAnswer),
}

/// An item as the fill channel sees it.
struct Shown {
    /// Its encoding, shared with the vault and decoded when a request needs it.
    record: Arc<Zeroizing<Vec<u8>>>,
    permission: Permission,
    /// Where it may be filled. `None` if it is no login.
    rules: Option<Vec<Rule>>,
}

impl Shown {
    fn new(record: &Arc<Zeroizing<Vec<u8>>>, permission: Permission) -> Self {
        let rules = match ItemRecordV1::from_bytes(record).as_ref().map(|r| &r.body) {
            Ok(ItemBody::Login { urls, .. }) => Some(rules(urls)),
            _ => None,
        };
        Self {
            record: record.clone(),
            permission,
            rules,
        }
    }

    fn login(&self, login: LoginRef, exact: bool) -> Option<Login> {
        Some(Login {
            login,
            record: ItemRecordV1::from_bytes(&self.record).ok()?,
            permission: self.permission,
            exact,
        })
    }
}

/// A decoded login.
struct Login {
    login: LoginRef,
    record: ItemRecordV1,
    permission: Permission,
    exact: bool,
}

impl Login {
    /// User name and password.
    fn names(&self) -> (&str, &str) {
        match &self.record.body {
            ItemBody::Login {
                username, password, ..
            } => (username.as_str(), password.as_str()),
            _ => ("", ""),
        }
    }

    fn has(&self, password: &str) -> bool {
        self.names().1.as_bytes().ct_eq(password.as_bytes()).into()
    }

    /// 08 section 2.5.
    fn entry(&self) -> LoginEntry {
        let (username, password) = self.names();
        LoginEntry {
            login: self.login,
            title: display_text(self.record.title.as_str()),
            username: display_text(username),
            has_password: !password.is_empty(),
            has_code: items::totp_params(&self.record).is_some(),
            may_copy: self.permission >= Permission::View,
            may_change: self.permission >= Permission::Edit,
        }
    }

    fn require(&self, least: Permission) -> Result<(), Problem> {
        if self.permission >= least {
            Ok(())
        } else {
            Err(Problem::NotPermitted)
        }
    }

    fn value(&self, field: Field, now: u64) -> Result<Zeroizing<String>, Problem> {
        let field = match field {
            Field::Username => items::Field::Username,
            Field::Password => items::Field::Password,
            Field::Code => items::Field::TotpCode,
        };
        items::field(&self.record, field, now / 1000)
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or(Problem::NotAvailable)
    }
}

/// 08 section 3.6.1: the address that counts, if the page's own is in order too.
fn place(address: &PageAddress) -> Result<Site, Problem> {
    let site = |origin| Site::page(origin).map_err(|_| Problem::BadAddress);
    site(address.page())?;
    site(address.counts())
}

/// How long a created password is on a page with this limit, 0 for none.
fn length(max_length: u16) -> Result<usize, Problem> {
    match usize::from(max_length) {
        0 => Ok(LENGTH),
        n if n < SHORTEST => Err(Problem::NotAvailable),
        n => Ok(n.min(LENGTH)),
    }
}

fn create_password(length: usize) -> Result<Password, Problem> {
    let options = GeneratorOptions::Password {
        length,
        lower: true,
        upper: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: false,
    };
    let made = generator::generate(&options).ok();
    made.and_then(|(p, _)| Password::new(p).ok())
        .ok_or(Problem::NotAvailable)
}

/// The logins of an unlocked account, as its vaults last showed them ([`Vault::shown`]), and its
/// browsers.
pub(crate) struct View {
    /// By vault, then by item: two vaults can hold items of the same id.
    items: BTreeMap<Id, BTreeMap<Id, Shown>>,
    /// The vault for new logins (05 section 3.16, "first vault"), if it takes any.
    new_logins: Option<Id>,
    pub browsers: Browsers,
    /// The newest last.
    offers: Vec<Offer>,
}

impl View {
    pub fn new<'a>(
        vaults: impl Iterator<Item = &'a Vault>,
        new_logins: Option<Id>,
        browsers: Browsers,
    ) -> Self {
        let mut view = Self {
            items: BTreeMap::new(),
            new_logins,
            browsers,
            offers: Vec::new(),
        };
        vaults.for_each(|v| view.follow(v));
        view
    }

    /// Takes over what changed in a vault. Nothing is filled from an unconfirmed one (05 section
    /// 3.16).
    pub fn follow(&mut self, vault: &Vault) {
        let vault_id = vault.state.vault_id;
        let mut old = self.items.remove(&vault_id).unwrap_or_default();
        if !vault.confirmed {
            return;
        }
        let items = vault.shown().map(|(id, record)| {
            let permission = vault.permission(id);
            let same = old
                .remove(id)
                .filter(|s| Arc::ptr_eq(&s.record, record) && s.permission == permission);
            (*id, same.unwrap_or_else(|| Shown::new(record, permission)))
        });
        self.items.insert(vault_id, items.collect());
    }

    /// See [`View::new_logins`].
    pub fn save_to(&mut self, vault: Option<Id>) {
        self.new_logins = vault;
    }

    /// Whether it shows every live item of the vault with its content, and nothing else; of an
    /// unconfirmed vault, nothing at all.
    #[cfg(debug_assertions)]
    pub fn shows(&self, vault: &Vault) -> bool {
        let Some(items) = self.items.get(&vault.state.vault_id) else {
            return !vault.confirmed;
        };
        let live: Vec<_> = vault.ids().filter(|id| vault.is_live(id)).collect();
        vault.confirmed
            && live.len() == items.len()
            && live.iter().all(|id| {
                let (shown, content) = (items.get(id), vault.content(id));
                shown.zip(content).is_some_and(|(s, c)| {
                    Arc::ptr_eq(&s.record, c) && s.permission == vault.permission(id)
                })
            })
    }

    fn logins(&self) -> impl Iterator<Item = (LoginRef, &Shown, &[Rule])> {
        self.items.iter().flat_map(|(vault, items)| {
            items.iter().filter_map(|(item, s)| {
                let login = LoginRef {
                    vault_id: *vault,
                    item_id: *item,
                };
                Some((login, s, s.rules.as_deref()?))
            })
        })
    }

    fn shown(&self, login: &LoginRef) -> Option<&Shown> {
        self.items.get(&login.vault_id)?.get(&login.item_id)
    }

    /// The list of fills for Arg's window, the newest first.
    pub fn fills(&self) -> Vec<FillInfo> {
        let mut titles = BTreeMap::new();
        let lines = self.browsers.fills().iter().rev();
        lines
            .map(|f| FillInfo {
                login: f.login,
                title: titles
                    .entry((f.login.vault_id, f.login.item_id))
                    .or_insert_with(|| {
                        let shown = self.shown(&f.login)?;
                        let r = ItemRecordV1::from_bytes(&shown.record).ok()?;
                        Some(r.title.as_str().to_owned())
                    })
                    .clone(),
                pairing_id: f.pairing_id,
                program: self.browsers.program(&f.pairing_id).map(Into::into),
                what: f.what,
                at: f.at,
            })
            .collect()
    }

    /// The order of 08 section 3.7: exact ones first, then by last use, then by title.
    fn order(&self, l: &Login) -> impl Ord + use<> {
        (
            Reverse(l.exact),
            Reverse(self.browsers.last_use(&l.login)),
            l.record.title.as_str().to_lowercase(),
        )
    }

    /// The logins that match a page (08 section 3.6.3), in order.
    fn matching(&self, page: &Site) -> Vec<Login> {
        let mut found: Vec<Login> = self
            .logins()
            .filter_map(|(login, s, rules)| {
                let f = fit(rules, page);
                f.matches().then(|| s.login(login, f == Fit::Exact))?
            })
            .collect();
        found.sort_by_cached_key(|l| self.order(l));
        found
    }

    /// `match` (08 section 3.7), with the hints of 3.6.4.
    fn answer_match(&self, page: &Site) -> MatchAnswer {
        let found = self.matching(page);
        if !found.is_empty() {
            let first = found.iter().take(LOGINS).map(Login::entry).collect();
            let more = found.len() > LOGINS;
            return MatchAnswer::logins(List::new(first).unwrap_or_default(), more);
        }
        let near = || {
            self.logins()
                .filter(|(_, _, rules)| fit(rules, page) != Fit::Never)
        };
        let mut same: Vec<(Login, Origin)> = near()
            .filter_map(|(login, s, rules)| {
                let host = Origin::new(same_domain(rules, page)?.shown()).ok()?;
                Some((s.login(login, false)?, host))
            })
            .collect();
        if !same.is_empty() {
            same.sort_by_cached_key(|(l, _)| self.order(l));
            let entries = same.into_iter().take(HINTS).map(|(l, host)| DomainEntry {
                entry: l.entry(),
                host,
            });
            return MatchAnswer::same_domain(List::new(entries.collect()).unwrap_or_default());
        }
        let resembled = Page::new(page).and_then(|p| {
            near()
                .filter_map(|(_, _, rules)| {
                    let (likeness, saved) = look_alike(rules, &p)?;
                    Some((likeness, Origin::new(saved.shown()).ok()?))
                })
                .min_by_key(|(likeness, _)| *likeness)
        });
        resembled.map_or_else(MatchAnswer::default, |(_, host)| {
            MatchAnswer::look_alike(host)
        })
    }

    /// `check` (08 section 3.7).
    fn answer_check(&self, page: &Site, username: &str, password: &str) -> CheckAnswer {
        let mut found = self.matching(page);
        // Without a user name, a login of another password is meant only if there is one login.
        let mut changed = found.len() == 1;
        if !username.is_empty() {
            found.retain(|l| l.names().0 == username);
            changed = true;
        }
        if let Some(l) = found.iter().find(|l| l.has(password)) {
            return CheckAnswer::Known(l.entry());
        }
        match found.first() {
            Some(l) if changed => CheckAnswer::Changed(l.entry()),
            _ => CheckAnswer::New,
        }
    }

    /// [`View::answer_check`] for an offer. The password that was typed as the old one tells
    /// which login is meant, on forms that show no user name.
    fn compare(&self, o: &Offer) -> CheckAnswer {
        let (username, old) = (o.username.as_str(), o.old_password.as_str());
        let before = (!old.is_empty())
            .then(|| self.matching(&o.page))
            .and_then(|all| {
                all.into_iter()
                    .filter(|l| username.is_empty() || l.names().0 == username)
                    .find(|l| l.has(old))
            });
        match before {
            Some(l) if l.has(o.password.as_str()) => CheckAnswer::Known(l.entry()),
            Some(l) => CheckAnswer::Changed(l.entry()),
            None => self.answer_check(&o.page, username, o.password.as_str()),
        }
    }

    /// Forgets offers whose time is up.
    pub fn tidy(&mut self, now: u64) {
        // A clock that was set back says nothing about how long an offer has waited.
        let waits = |o: &Offer| now.checked_sub(o.at).is_some_and(|t| t < OFFERED);
        self.offers.retain(waits);
    }

    /// `offers`: what waits for the user, the newest first. One that the vault has meanwhile is
    /// left out.
    fn waiting(&self, pairing_id: &Id) -> List<OfferEntry, 5> {
        let mine = self.offers.iter().rev();
        let entries = mine
            .filter(|o| o.pairing_id == *pairing_id)
            .filter_map(|o| {
                Some(OfferEntry {
                    offer_id: o.offer_id,
                    host: Origin::new(o.page.shown()).ok()?,
                    username: o.username.clone(),
                    changes: match self.compare(o) {
                        CheckAnswer::Known(_) => return None,
                        CheckAnswer::Changed(e) => Some(e),
                        CheckAnswer::New => None,
                    },
                })
            })
            .collect();
        List::new(entries).unwrap_or_default()
    }

    /// Keeps an offer in place of an earlier one from the same page and user name. If there are too
    /// many, one goes that is no question any more, or else the oldest one of that page, which may
    /// have made them up, or else the oldest.
    fn keep(&mut self, offer: Offer) {
        self.forget_like(&offer);
        let mine = |o: &Offer| o.pairing_id == offer.pairing_id;
        if self.offers.iter().filter(|o| mine(o)).count() >= OFFERS {
            let first = |is: &dyn Fn(&Offer) -> bool| {
                let all = &mut self.offers.iter();
                all.position(|o| mine(o) && is(o))
            };
            let gone = first(&|o| matches!(self.compare(o), CheckAnswer::Known(_)))
                .or_else(|| first(&|o| o.address == offer.address))
                .or_else(|| first(&|_| true));
            if let Some(n) = gone {
                self.offers.remove(n);
            }
        }
        self.offers.push(offer);
    }

    fn forget_like(&mut self, offer: &Offer) {
        self.offers.retain(|o| {
            o.pairing_id != offer.pairing_id
                || o.address != offer.address
                || o.username != offer.username
        });
    }

    /// The user has answered an offer.
    pub fn settled(&mut self, offer_id: &Id) {
        self.offers.retain(|o| o.offer_id != *offer_id);
    }

    /// Ends a pairing, with what waits for it. Returns whether there was one.
    pub fn disconnect(&mut self, pairing_id: &Id) -> Result<bool, Error> {
        self.offers.retain(|o| o.pairing_id != *pairing_id);
        self.browsers.remove(pairing_id)
    }

    /// Step 4: the login that a request names, if it matches the page.
    fn find(&self, login: &LoginRef, page: &Site) -> Result<Login, Problem> {
        self.find_if(login, |rules| fit(rules, page).matches())
    }

    /// Step 4 of `add_address`: a saved address of the login has the page's domain.
    fn find_near(&self, login: &LoginRef, page: &Site) -> Result<Login, Problem> {
        self.find_if(login, |rules| match fit(rules, page) {
            Fit::Never => false,
            Fit::No => same_domain(rules, page).is_some(),
            Fit::Domain | Fit::Exact => true,
        })
    }

    fn find_if(
        &self,
        login: &LoginRef,
        fits: impl FnOnce(&[Rule]) -> bool,
    ) -> Result<Login, Problem> {
        self.shown(login)
            .filter(|s| s.rules.as_deref().is_some_and(fits))
            .and_then(|s| s.login(*login, false))
            .ok_or(Problem::NoMatch)
    }

    /// 08 section 3.7, steps 2 to 7. What it hands out is in the list of fills before it returns.
    pub fn request(
        &mut self,
        ticket: &Ticket,
        request: Request,
        guard: &mut Guard,
        now: u64,
    ) -> Result<Reply, Error> {
        let pairing_id = &ticket.pairing_id;
        let what = request.request_type();
        self.tidy(now);
        if matches!(request, Request::Disconnect) {
            self.disconnect(pairing_id)?;
            return Ok(Reply::Answer(Answer::Done(Done::Disconnect)));
        }
        let not = |p| Ok(Reply::Answer(Answer::Not(what, p)));
        let mut store = self.browsers.used(pairing_id, now);
        // Steps 2 and 3. What they refuse is not counted, or it could keep a limit up.
        let address = request.address().cloned();
        let page = address.map(|a| place(&a).map(|page| (page, a))).transpose();
        let page = page.and_then(|page| {
            let asked = self.browsers.ask(pairing_id, now);
            asked.map(|()| page).map_err(|_| Problem::Limit)
        });
        store |= page.is_ok();
        let ready = page.and_then(|page| match page {
            Some((page, address)) => self.prepare(ticket, page, address, request, guard, now),
            None => self.settle(ticket, request, now),
        });
        let line = match &ready {
            Ok(Ready::Values(login, _) | Ready::Copy(login, _)) => Some(Fill {
                login: *login,
                pairing_id: *pairing_id,
                what,
                at: now,
            }),
            _ => None,
        };
        if store && self.browsers.store(pairing_id, line).is_err() {
            return not(Problem::NotSaved);
        }
        let ready = match ready {
            Ok(r) => r,
            Err(p) => return not(p),
        };
        // Step 7. To look something up is no use of Arg, to be given something is.
        if !matches!(ready, Ready::Done(_) | Ready::Keep(..)) {
            guard.used(Instant::now());
        }
        Ok(match ready {
            Ready::Done(done) | Ready::Values(_, done) => Reply::Answer(Answer::Done(done)),
            Ready::Copy(_, value) => match guard.copy(&value, Instant::now()) {
                Ok(_) => Reply::Answer(Answer::Done(Done::Copy)),
                Err(_) => return not(Problem::NotAvailable),
            },
            Ready::Change(c) => Reply::Change(c),
            Ready::Keep(offer, compared) => {
                if matches!(compared, CheckAnswer::Known(_)) {
                    self.forget_like(&offer);
                } else {
                    self.keep(*offer);
                }
                Reply::Answer(Answer::Done(Done::Offer(compared)))
            }
        })
    }

    /// Step 6.
    fn count(
        &mut self,
        ticket: &Ticket,
        login: &LoginRef,
        change: bool,
        now: u64,
    ) -> Result<(), Problem> {
        let counted = self.browsers.uses(&ticket.pairing_id, login, change, now);
        counted.map_err(|_| Problem::Limit)
    }

    /// Names a login that is about to be created, in the user's first vault.
    fn new_login(&self) -> Result<LoginRef, Problem> {
        Ok(LoginRef {
            vault_id: self.new_logins.ok_or(Problem::NotSaved)?,
            item_id: crate::rng::id().map_err(|_| Problem::NotSaved)?,
        })
    }

    /// Steps 4 to 6 of the requests that carry no address: `offers` and `settle`.
    fn settle(&mut self, ticket: &Ticket, request: Request, now: u64) -> Result<Ready, Problem> {
        let Request::Settle {
            offer_id,
            decision,
            username,
        } = request
        else {
            let waiting = self.waiting(&ticket.pairing_id);
            return Ok(Ready::Done(Done::Offers(waiting)));
        };
        let mine = |o: &Offer| o.offer_id == offer_id && o.pairing_id == ticket.pairing_id;
        let typed = self.offers.iter_mut().find(|o| mine(o));
        let typed = typed.ok_or(Problem::NoMatch)?;
        let corrected = decision == Decision::Save && typed.username != username;
        if corrected {
            typed.username = username.clone();
        }
        let offer = self.offers.iter().find(|o| mine(o));
        let offer = offer.ok_or(Problem::NoMatch)?;
        let compared = self.compare(offer);
        let (page, password) = (offer.page.clone(), offer.password.clone());
        let origin = Text::new(offer.address.counts().into()).map_err(|_| Problem::BadAddress)?;
        let (login, what) = match decision {
            Decision::Drop => {
                self.settled(&offer_id);
                return Ok(Ready::Done(Done::Settle));
            }
            // A login may have the user name that the user corrected it to. Then there is nothing
            // to save, or `offers` now says which login it would change.
            Decision::Save if corrected && !matches!(compared, CheckAnswer::New) => {
                if matches!(compared, CheckAnswer::Changed(_)) {
                    return Err(Problem::NoMatch);
                }
                self.settled(&offer_id);
                return Ok(Ready::Done(Done::Settle));
            }
            Decision::Save => {
                let login = self.new_login()?;
                self.count(ticket, &login, false, now)?;
                let new = NewLogin {
                    title: Text::default(),
                    username,
                    password,
                };
                (login, What::Save(new))
            }
            Decision::Update => {
                let CheckAnswer::Changed(LoginEntry { login, .. }) = compared else {
                    return Err(Problem::NoMatch);
                };
                self.find(&login, &page)?.require(Permission::Edit)?;
                self.count(ticket, &login, true, now)?;
                (login, What::Update(password))
            }
        };
        Ok(Ready::Change(Change {
            ticket: *ticket,
            page,
            origin,
            login,
            what,
            at: now,
            settles: Some(offer_id),
        }))
    }

    /// Steps 4 to 6 of the requests that carry an address.
    fn prepare(
        &mut self,
        ticket: &Ticket,
        page: Site,
        address: PageAddress,
        request: Request,
        guard: &Guard,
        now: u64,
    ) -> Result<Ready, Problem> {
        let (login, what) = match request {
            Request::Match { .. } => {
                return Ok(Ready::Done(Done::Match(self.answer_match(&page))));
            }
            Request::Check {
                username, password, ..
            } => {
                let c = self.answer_check(&page, username.as_str(), password.as_str());
                return Ok(Ready::Done(Done::Check(c)));
            }
            Request::Fill { login, fields, .. } => {
                let found = self.find(&login, &page)?;
                let values = fields
                    .iter()
                    .map(|field| {
                        let value = Password::new(found.value(*field, now)?);
                        Ok(FieldValue {
                            field: *field,
                            value: value.map_err(|_| Problem::NotAvailable)?,
                        })
                    })
                    .collect::<Result<_, Problem>>()?;
                let values = List::new(values).map_err(|_| Problem::NotAvailable)?;
                self.count(ticket, &login, false, now)?;
                return Ok(Ready::Values(login, Done::Fill(values)));
            }
            Request::Copy { login, field, .. } => {
                let found = self.find(&login, &page)?;
                found.require(Permission::View)?;
                let value = found.value(field, now)?;
                if !guard.can_copy() {
                    return Err(Problem::NotAvailable);
                }
                self.count(ticket, &login, false, now)?;
                return Ok(Ready::Copy(login, value));
            }
            Request::Save {
                title,
                username,
                password,
                ..
            } => {
                let login = self.new_login()?;
                self.count(ticket, &login, false, now)?;
                let new = NewLogin {
                    title,
                    username,
                    password,
                };
                (login, What::Save(new))
            }
            Request::Create {
                title,
                username,
                max_length,
                ..
            } => {
                let (length, login) = (length(max_length)?, self.new_login()?);
                self.count(ticket, &login, false, now)?;
                let new = NewLogin {
                    title,
                    username,
                    password: create_password(length)?,
                };
                (login, What::Create(new))
            }
            Request::Update {
                login, password, ..
            } => {
                self.find(&login, &page)?.require(Permission::Edit)?;
                self.count(ticket, &login, true, now)?;
                (login, What::Update(password))
            }
            Request::Renew {
                login, max_length, ..
            } => {
                self.find(&login, &page)?.require(Permission::Edit)?;
                let length = length(max_length)?;
                self.count(ticket, &login, true, now)?;
                (login, What::Renew(create_password(length)?))
            }
            Request::AddAddress { login, .. } => {
                self.find_near(&login, &page)?.require(Permission::Edit)?;
                self.count(ticket, &login, true, now)?;
                (login, What::AddAddress)
            }
            Request::Offer {
                username,
                old_password,
                password,
                ..
            } => {
                // The user would save a password for a page that may only pose as another one.
                if self.answer_match(&page).resembles().is_some() {
                    return Err(Problem::NotAvailable);
                }
                let offer = Offer {
                    offer_id: crate::rng::id().map_err(|_| Problem::NotSaved)?,
                    pairing_id: ticket.pairing_id,
                    address,
                    page,
                    username,
                    old_password,
                    password,
                    at: now,
                };
                let compared = self.compare(&offer);
                return Ok(Ready::Keep(Box::new(offer), compared));
            }
            // They carry no address, so they do not come here.
            Request::Disconnect | Request::Offers | Request::Settle { .. } => {
                return Err(Problem::BadAddress);
            }
        };
        Ok(Ready::Change(Change {
            ticket: *ticket,
            page,
            origin: Text::new(address.counts().into()).map_err(|_| Problem::BadAddress)?,
            login,
            what,
            at: now,
            settles: None,
        }))
    }
}

impl Change {
    /// The vault that it changes.
    pub(crate) fn vault(&self) -> Id {
        self.login.vault_id
    }

    /// Its line in the list of fills.
    pub(crate) fn line(&self) -> Fill {
        Fill {
            login: self.login,
            pairing_id: self.ticket.pairing_id,
            what: match self.what {
                What::Save(_) => RequestType::Save,
                What::Create(_) => RequestType::Create,
                What::Update(_) => RequestType::Update,
                What::Renew(_) => RequestType::Renew,
                What::AddAddress => RequestType::AddAddress,
            },
            at: self.at,
        }
    }

    /// Writes the change into the vault's queue, with the list's `row`. The view shows what the
    /// vault does, but the vault may have moved on since the request was checked, so what
    /// counted then is checked again.
    pub(crate) fn store(
        self,
        view: &View,
        vault: &mut Vault,
        env: &mut Env<'_>,
        row: Row,
    ) -> Result<Done, Problem> {
        let id = self.login.item_id;
        let address = UrlRule {
            url: self.origin,
            match_mode: MatchMode::ExactOrigin,
        };
        let (kind, record, done) = match self.what {
            What::Save(new) => {
                let record = new.record(&self.page, address)?;
                (VaultEntryType::CreateItem, record, Done::Save(self.login))
            }
            What::Create(new) => {
                let done = Done::Create {
                    login: self.login,
                    password: new.password.clone(),
                };
                let record = new.record(&self.page, address)?;
                (VaultEntryType::CreateItem, record, done)
            }
            What::Update(password) => {
                let record = with_password(view.find(&self.login, &self.page)?, &password)?;
                (VaultEntryType::UpdateItem, record, Done::Update)
            }
            What::Renew(password) => {
                let record = with_password(view.find(&self.login, &self.page)?, &password)?;
                (VaultEntryType::UpdateItem, record, Done::Renew { password })
            }
            What::AddAddress => {
                let mut found = view.find_near(&self.login, &self.page)?;
                found.require(Permission::Edit)?;
                if view.find(&self.login, &self.page).is_ok() {
                    // It matches already: nothing to write but the list.
                    let stored = env.cache.put_all(&[row]);
                    stored.map_err(|_| Problem::NotSaved)?;
                    return Ok(Done::AddAddress);
                }
                if let ItemBody::Login { urls, .. } = &mut found.record.body {
                    let mut all = urls.to_vec();
                    all.push(address);
                    *urls = List::new(all).map_err(|_| Problem::NotSaved)?;
                }
                (VaultEntryType::UpdateItem, found.record, Done::AddAddress)
            }
        };
        let base = vault.view_version(&id);
        let record = items::encode(&record);
        vault
            .stage(env, id, kind, base, Some(&record), Some(row))
            .map_err(|_| Problem::NotSaved)?;
        Ok(done)
    }
}

impl NewLogin {
    fn record(self, page: &Site, address: UrlRule) -> Result<ItemRecordV1, Problem> {
        let title = match self.title.as_str().trim() {
            "" => page.host(),
            t => t,
        };
        let text = |s: &str| Text::new(s.to_owned()).map_err(|_| Problem::NotSaved);
        Ok(ItemRecordV1 {
            title: text(title)?,
            body: ItemBody::Login {
                password: text(self.password.as_str())?,
                username: self.username,
                urls: List::new(vec![address]).map_err(|_| Problem::NotSaved)?,
                totp: None,
            },
            notes: Text::default(),
            tags: Set::default(),
            fields: List::default(),
            moved_from: None,
        })
    }
}

/// The login's record with another password.
fn with_password(mut l: Login, new: &Password) -> Result<ItemRecordV1, Problem> {
    l.require(Permission::Edit)?;
    if let ItemBody::Login { password, .. } = &mut l.record.body {
        *password = Text::new(new.as_str().to_owned()).map_err(|_| Problem::NotSaved)?;
    }
    Ok(l.record)
}
