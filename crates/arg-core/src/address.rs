//! Which logins belong to a page (docs/spec/08-extension.md section 3.6): the page's address as
//! the browser reports it, the addresses saved with a login, the Public Suffix List, and the
//! hints that never fill anything.

use std::collections::HashMap;
use std::sync::LazyLock;

use arg_proto::vault::{MatchMode, UrlRule};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use url::{Host, Url};

use crate::Error;

/// The Public Suffix List and the look-alike letters; `data/README.md` has their origin.
const LIST: &str = include_str!("../data/public_suffix_list.dat");
const LOOK_ALIKES: &str = include_str!("../data/look_alikes.txt");

const HTTPS: u16 = 443;

/// Host and port of an `https` address.
#[derive(Clone)]
pub(crate) struct Site {
    host: String,
    port: u16,
    /// Not for an IP address, a public suffix, or a host with an empty label.
    name: Option<Name>,
}

/// Where a host's own name lies: `bank` in `www.bank.example`. A final dot is left out.
#[derive(Clone, Copy)]
struct Name {
    start: usize,
    suffix: usize,
    end: usize,
}

impl Site {
    /// The address of a page: an origin in the exact form of 08 section 3.6.1.
    pub fn page(origin: &str) -> Result<Self, Error> {
        let rejected = || Error::Protocol(arg_proto::Error::AddressRejected);
        let url = Url::parse(origin).map_err(|_| rejected())?;
        if url.scheme() != "https" || url.origin().ascii_serialization() != origin {
            return Err(rejected());
        }
        Self::of(&url).ok_or_else(rejected)
    }

    /// A saved address, or `None` if it matches nothing (08 section 3.6.2).
    pub fn saved(text: &str) -> Option<Self> {
        let text = text.trim_matches([' ', '\t', '\n', '\r']);
        let url = if text.contains("://") {
            Url::parse(text)
        } else {
            Url::parse(&format!("https://{text}"))
        }
        .ok()?;
        let user_info = !url.username().is_empty() || url.password().is_some_and(|p| !p.is_empty());
        // `http` is read as `https`. The parser reports a scheme's default port as none.
        (!user_info && matches!(url.scheme(), "https" | "http"))
            .then(|| Self::of(&url))
            .flatten()
    }

    fn of(url: &Url) -> Option<Self> {
        let host = url.host()?;
        let name = match &host {
            Host::Domain(d) => name(d),
            Host::Ipv4(_) | Host::Ipv6(_) => None,
        };
        Some(Self {
            host: host.to_string(),
            port: url.port().unwrap_or(HTTPS),
            name,
        })
    }

    /// The host in ASCII form.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, also if it is the default one.
    #[cfg(any(test, feature = "vectors"))]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The host as a hint names it: with the port, unless it is the default one.
    pub fn shown(&self) -> String {
        if self.port == HTTPS {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn same(&self, other: &Self) -> bool {
        self.port == other.port && self.host == other.host
    }

    fn dotted(&self) -> bool {
        self.host.ends_with('.')
    }

    /// 08 section 3.6.3, rule 3.
    pub fn registrable_domain(&self) -> Option<&str> {
        (!self.dotted()).then(|| self.domain()).flatten()
    }

    fn domain(&self) -> Option<&str> {
        self.name.map(|n| &self.host[n.start..n.end])
    }
}

/// A saved address with its mode.
#[derive(Clone)]
pub(crate) struct Rule {
    site: Site,
    mode: MatchMode,
}

/// A login's addresses, without those that match nothing.
pub(crate) fn rules(urls: &[UrlRule]) -> Vec<Rule> {
    urls.iter()
        .filter_map(|u| {
            Some(Rule {
                site: Site::saved(u.url.as_str())?,
                mode: u.match_mode,
            })
        })
        .collect()
}

/// How a login fits a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Fit {
    /// The user said never to fill it there.
    Never,
    /// None of its addresses matches.
    No,
    /// Only the registrable domain is the same.
    Domain,
    /// Host and port are the same.
    Exact,
}

impl Fit {
    pub fn matches(self) -> bool {
        self >= Self::Domain
    }
}

/// 08 section 3.6.3.
pub(crate) fn fit(rules: &[Rule], page: &Site) -> Fit {
    let mut best = Fit::No;
    for r in rules {
        let same = r.site.same(page);
        best = best.max(match r.mode {
            MatchMode::NeverFill if same => return Fit::Never,
            MatchMode::ExactOrigin | MatchMode::RegistrableDomain if same => Fit::Exact,
            MatchMode::RegistrableDomain
                if r.site.port == page.port
                    && page.registrable_domain().is_some()
                    && r.site.registrable_domain() == page.registrable_domain() =>
            {
                Fit::Domain
            }
            _ => Fit::No,
        });
    }
    best
}

/// Where a login may be filled at all: its addresses except those of "never fill".
fn places(rules: &[Rule]) -> impl Iterator<Item = &Site> {
    rules
        .iter()
        .filter(|r| r.mode != MatchMode::NeverFill)
        .map(|r| &r.site)
}

/// The login's first address with the page's registrable domain (08 section 3.6.4, item 1).
pub(crate) fn same_domain<'a>(rules: &'a [Rule], page: &Site) -> Option<&'a Site> {
    let domain = page.registrable_domain()?;
    places(rules).find(|s| s.registrable_domain() == Some(domain))
}

/// How much a page looks like a saved address that it is not: the closest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Likeness {
    /// The same name to the eye: another suffix, letters of another alphabet, a final dot.
    SameName,
    /// The saved domain or its name inside another domain.
    Inside,
    /// One letter apart.
    OneLetter,
    /// Two letters apart.
    TwoLetters,
}

/// The login's address that the page resembles most (08 section 3.6.4, item 2).
pub(crate) fn look_alike<'a>(rules: &'a [Rule], page: &Page) -> Option<(Likeness, &'a Site)> {
    places(rules)
        .filter_map(|s| Some((page.likeness(s)?, s)))
        .min_by_key(|(l, _)| *l)
}

/// A page's address, prepared for many comparisons.
pub(crate) struct Page<'a> {
    site: &'a Site,
    name: String,
    labels: Vec<String>,
}

impl<'a> Page<'a> {
    pub fn new(site: &'a Site) -> Option<Self> {
        let n = site.name?;
        Some(Self {
            site,
            name: skeleton(&site.host[n.start..n.suffix - 1]).1,
            labels: site.host[..n.suffix - 1]
                .split('.')
                .map(|l| skeleton(l).1)
                .collect(),
        })
    }

    fn likeness(&self, saved: &Site) -> Option<Likeness> {
        let n = saved.name?;
        let (domain, name) = (
            &saved.host[n.start..n.end],
            &saved.host[n.start..n.suffix - 1],
        );
        if self.site.domain() == Some(domain) {
            return (self.site.dotted() != saved.dotted()).then_some(Likeness::SameName);
        }
        let (letters, name) = skeleton(name);
        if self.name == name {
            return Some(Likeness::SameName);
        }
        let long = letters >= 5;
        let inside = format!(".{}.", self.site.host).contains(&format!(".{domain}."))
            || self
                .labels
                .iter()
                .any(|l| *l == name || l.split('-').any(|part| part == name))
            || (long && self.name.contains(&name));
        if inside {
            return Some(Likeness::Inside);
        }
        match long.then(|| distance(&self.name, &name)).flatten() {
            Some(0 | 1) => Some(Likeness::OneLetter),
            Some(2) => Some(Likeness::TwoLetters),
            _ => None,
        }
    }
}

/// How many letters a label has, and what the eye makes of it: letters without their marks,
/// letters of other alphabets as the Latin ones they look like, `rn` as `m` and `vv` as `w`.
fn skeleton(label: &str) -> (usize, String) {
    static TABLE: LazyLock<HashMap<char, char>> = LazyLock::new(|| {
        LOOK_ALIKES
            .lines()
            .flat_map(|line| {
                let mut parts = line.split(' ');
                let to = parts.next().and_then(|p| p.chars().next());
                parts.filter_map(move |p| {
                    Some((char::from_u32(u32::from_str_radix(p, 16).ok()?)?, to?))
                })
            })
            .collect()
    });
    let shown = if label.starts_with("xn--") {
        url::quirks::domain_to_unicode(label)
    } else {
        label.to_owned()
    };
    let seen: String = shown
        .nfkd()
        .filter(|c| !is_combining_mark(*c))
        .map(|c| TABLE.get(&c).copied().unwrap_or(c))
        .collect();
    (
        shown.chars().count(),
        seen.replace("rn", "m").replace("vv", "w"),
    )
}

/// How many letters to change, add, leave out or swap with their neighbour to get from one name
/// to the other; `None` if more than two.
fn distance(a: &str, b: &str) -> Option<usize> {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > 2 {
        return None;
    }
    let mut before: Vec<usize> = Vec::new();
    let mut last: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut row = vec![i];
        for j in 1..=b.len() {
            let mut d = (last[j] + 1)
                .min(row[j - 1] + 1)
                .min(last[j - 1] + usize::from(a[i - 1] != b[j - 1]));
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d = d.min(before[j - 2] + 1);
            }
            row.push(d);
        }
        before = std::mem::replace(&mut last, row);
    }
    Some(last[b.len()]).filter(|d| *d <= 2)
}

/// Finds the public suffix of a host and the label before it.
fn name(host: &str) -> Option<Name> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.split('.').any(str::is_empty) {
        return None;
    }
    let suffix = Suffixes::get().start(host);
    // The dot before the suffix, then the label before that dot.
    let before = &host[..suffix.checked_sub(1)?];
    Some(Name {
        start: before.rfind('.').map_or(0, |i| i + 1),
        suffix,
        end: host.len(),
    })
}

/// The Public Suffix List. Both sections count (08 section 3.6.3, rule 3).
struct Suffixes(HashMap<String, u8>);

impl Suffixes {
    /// `example`: this name is a suffix.
    const RULE: u8 = 1;
    /// `*.example`: every name one label below this one is a suffix.
    const BELOW: u8 = 2;
    /// `!a.example`: this name is none, whatever other rules say.
    const EXCEPTION: u8 = 4;

    fn get() -> &'static Self {
        static LOADED: LazyLock<Suffixes> = LazyLock::new(|| Suffixes::read(LIST));
        &LOADED
    }

    /// One rule per line, up to the first white space; `//` starts a comment. The names are in
    /// Unicode, a host is in ASCII form.
    fn read(list: &str) -> Self {
        let mut all = HashMap::new();
        for line in list.lines().filter(|l| !l.starts_with("//")) {
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            let (kind, name) = if let Some(name) = rule.strip_prefix("*.") {
                (Self::BELOW, name)
            } else if let Some(name) = rule.strip_prefix('!') {
                (Self::EXCEPTION, name)
            } else {
                (Self::RULE, rule)
            };
            let name = if name.is_ascii() {
                name.to_ascii_lowercase()
            } else {
                url::quirks::domain_to_ascii(name)
            };
            *all.entry(name).or_default() |= kind;
        }
        Self(all)
    }

    fn has(&self, name: &str, kind: u8) -> bool {
        self.0.get(name).is_some_and(|k| k & kind != 0)
    }

    /// Where the public suffix of `host` begins. The longest rule wins, an exception before all
    /// others. If none fits, it is the last label.
    fn start(&self, host: &str) -> usize {
        let labels = || {
            std::iter::once(0).chain(
                host.bytes()
                    .enumerate()
                    .filter_map(|(i, b)| (b == b'.').then_some(i + 1)),
            )
        };
        let next = |at: usize| host[at..].find('.').map(|i| at + i + 1);
        if let Some(parent) = labels()
            .find(|at| self.has(&host[*at..], Self::EXCEPTION))
            .and_then(next)
        {
            return parent;
        }
        labels()
            .find(|at| {
                self.has(&host[*at..], Self::RULE)
                    || next(*at).is_some_and(|p| self.has(&host[p..], Self::BELOW))
            })
            .or_else(|| labels().last())
            .unwrap_or(0)
    }
}

/// Compares a page's address, the first line, with saved ones: one in each further line, after a
/// letter for its mode. Checks the rules of 08 section 3.6 in another way than the code above.
#[cfg(feature = "fuzzing")]
pub fn fuzz(text: &str) {
    let mut lines = text.split('\n');
    let page = lines.next().unwrap_or_default();
    let saved: Vec<UrlRule> = lines
        .filter_map(|line| {
            let mode = match line.chars().next()? {
                'e' => MatchMode::ExactOrigin,
                'n' => MatchMode::NeverFill,
                'd' => MatchMode::RegistrableDomain,
                _ => return None,
            };
            Some(UrlRule {
                url: arg_proto::Text::new(line[1..].into()).ok()?,
                match_mode: mode,
            })
        })
        .take(8)
        .collect();
    for u in &saved {
        // What a saved address stands for is written in one way only.
        let Some(site) = Site::saved(u.url.as_str()) else {
            continue;
        };
        let again = Site::saved(&site.shown()).expect("a site's own text");
        assert!(site.same(&again), "a saved address changes");
    }
    let Ok(page) = Site::page(page).inspect(|site| {
        assert_eq!(
            page,
            format!("https://{}", site.shown()),
            "another form of a page's address"
        );
    }) else {
        return;
    };
    let rules = rules(&saved);
    let fit = fit(&rules, &page);
    let same = |r: &Rule| (&r.site.host, r.site.port) == (&page.host, page.port);
    let never = rules
        .iter()
        .any(|r| r.mode == MatchMode::NeverFill && same(r));
    assert_eq!(fit == Fit::Never, never, "never fill");
    if !never {
        let exact = rules.iter().any(same);
        assert_eq!(fit == Fit::Exact, exact, "the same address");
    }
    if fit == Fit::Domain {
        // Both hosts end in the same name, which is no public suffix, and nobody owns that.
        let related = |r: &Rule| {
            r.mode == MatchMode::RegistrableDomain
                && r.site.port == page.port
                && page.registrable_domain().is_some_and(|domain| {
                    let under = |host: &str| {
                        host.strip_suffix(domain)
                            .is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))
                    };
                    let list = Suffixes::get();
                    let above = domain.split_once('.').map_or("", |(_, rest)| rest);
                    let suffix = list.has(domain, Suffixes::RULE)
                        || (list.has(above, Suffixes::BELOW)
                            && !list.has(domain, Suffixes::EXCEPTION));
                    under(&page.host) && under(&r.site.host) && !suffix && !above.is_empty()
                })
        };
        assert!(rules.iter().any(related), "another site");
    }
    // The hints name an address of the login that does not match by itself.
    let hints = [
        same_domain(&rules, &page),
        Page::new(&page).and_then(|p| Some(look_alike(&rules, &p)?.1)),
    ];
    for hint in hints.into_iter().flatten() {
        assert!(places(&rules).any(|s| s.same(hint)), "a hint about nothing");
    }
}

#[cfg(test)]
mod tests {
    use arg_proto::types::Text;

    use super::*;

    fn rule(url: &str, mode: MatchMode) -> UrlRule {
        UrlRule {
            url: Text::new(url.into()).unwrap(),
            match_mode: mode,
        }
    }

    fn exact(url: &str) -> Vec<Rule> {
        rules(&[rule(url, MatchMode::ExactOrigin)])
    }

    fn domain(url: &str) -> Vec<Rule> {
        rules(&[rule(url, MatchMode::RegistrableDomain)])
    }

    fn page(origin: &str) -> Site {
        Site::page(origin).unwrap()
    }

    fn like(saved: &str, at: &str) -> Option<Likeness> {
        look_alike(&exact(saved), &Page::new(&page(at))?).map(|(l, _)| l)
    }

    /// The list's own test cases (`data/README.md`).
    #[test]
    fn the_public_suffix_lists_own_cases() {
        let mut n = 0;
        for line in include_str!("../data/public_suffix_tests.txt").lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("//") || line == "null null" {
                continue;
            }
            let (host, want) = line.split_once(' ').unwrap();
            let site = Url::parse(&format!("https://{host}/"))
                .ok()
                .and_then(|u| Site::of(&u));
            let got = site
                .as_ref()
                .and_then(|s| s.registrable_domain())
                .unwrap_or("null");
            let want = if want == "null" {
                want.into()
            } else {
                url::quirks::domain_to_ascii(want)
            };
            assert_eq!(got, want, "{host}");
            n += 1;
        }
        assert_eq!(n, 77);
    }

    /// What the lookup relies on: a wildcard only as a whole first label, and names that have an
    /// ASCII form.
    #[test]
    fn the_list_has_the_form_that_the_lookup_expects() {
        let all = Suffixes::get();
        assert!(all.0.len() > 10_000);
        for name in all.0.keys() {
            assert!(
                !name.is_empty() && !name.contains(['*', '!', ' ']),
                "{name}"
            );
            assert!(name.is_ascii() && !name.starts_with('.') && !name.ends_with('.'));
        }
        // Both sections are read.
        assert!(all.has("co.uk", Suffixes::RULE) && all.has("github.io", Suffixes::RULE));
        assert!(all.has("ck", Suffixes::BELOW) && all.has("www.ck", Suffixes::EXCEPTION));
    }

    #[test]
    fn a_page_is_an_origin_in_exactly_one_form() {
        for good in [
            "https://bank.example",
            "https://bank.example:8443",
            "https://xn--bcher-kva.example",
            "https://bank.example.",
            "https://192.0.2.7",
            "https://[2001:db8::1]:8443",
            "https://localhost",
            "https://a_b.example",
        ] {
            assert!(Site::page(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "null",
            "bank.example",
            "http://bank.example",
            "https://",
            "https://bank.example/",
            "https://bank.example/login",
            "https://bank.example?a",
            "https://bank.example#a",
            "https://bank.example:443",
            "https://bank.example:08443",
            "https://bank.example:",
            "https://user@bank.example",
            "https://@bank.example",
            "https://Bank.example",
            "HTTPS://bank.example",
            "https:bank.example",
            "https:/bank.example",
            "https://bank.example\\",
            " https://bank.example",
            "https://bank.example\n",
            "https://ba\tnk.example",
            "https://b%61nk.example",
            "https://bücher.example",
            "https://xn--a",
            "https://192.0.2.07",
            "https://192.0.2",
            "https://0xc0000207",
            "https://[2001:db8:0::1]",
            "https://[2001:DB8::1]",
            "wss://bank.example",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
            "file:///etc/passwd",
            "about:blank",
            "blob:https://bank.example",
            "data:text/html,a",
        ] {
            assert_eq!(
                Site::page(bad).err(),
                Some(Error::Protocol(arg_proto::Error::AddressRejected)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn saved_addresses_are_read_as_people_write_them() {
        for (text, shown) in [
            ("https://bank.example", "bank.example"),
            ("bank.example", "bank.example"),
            (" \tBank.Example/login?a=b#c \r\n", "bank.example"),
            ("http://bank.example", "bank.example"),
            ("http://bank.example:80", "bank.example"),
            ("http://bank.example:443", "bank.example"),
            ("http://bank.example:8080/a", "bank.example:8080"),
            ("https://bank.example:80", "bank.example:80"),
            ("bank.example:8443", "bank.example:8443"),
            ("localhost:3000", "localhost:3000"),
            ("192.0.2.7", "192.0.2.7"),
            ("https://[2001:DB8:0::1]/", "[2001:db8::1]"),
            ("https://bücher.example/", "xn--bcher-kva.example"),
            ("https://bank.example./", "bank.example."),
            ("https://bank.example\\@other.example/", "bank.example"),
            ("https://@bank.example/", "bank.example"),
            ("https://:@bank.example/", "bank.example"),
        ] {
            assert_eq!(
                Site::saved(text).map(|s| s.shown()).as_deref(),
                Some(shown),
                "{text:?}"
            );
        }
        for nothing in [
            "",
            "   ",
            "https://",
            "https://bank.example@other.example/",
            "https://user:password@bank.example/",
            "https://:password@bank.example/",
            "user@bank.example",
            "ftp://bank.example/",
            "ssh://bank.example",
            "androidapp://com.example.bank",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
            "mailto:someone@bank.example",
            "bank example",
            "https://bank.example:99999/",
            "https://xn--a/",
            "My bank",
        ] {
            assert!(Site::saved(nothing).is_none(), "{nothing:?}");
        }
    }

    #[test]
    fn rules_match_as_the_table_says() {
        let at = |r: &[Rule], p: &str| fit(r, &page(p));
        let e = exact("https://login.bank.example/start");
        assert_eq!(at(&e, "https://login.bank.example"), Fit::Exact);
        assert_eq!(at(&e, "https://login.bank.example:8443"), Fit::No);
        assert_eq!(at(&e, "https://login.bank.example."), Fit::No);
        assert_eq!(at(&e, "https://bank.example"), Fit::No);
        assert_eq!(at(&e, "https://www.login.bank.example"), Fit::No);

        let d = domain("http://login.bank.example");
        assert_eq!(at(&d, "https://login.bank.example"), Fit::Exact);
        assert_eq!(at(&d, "https://bank.example"), Fit::Domain);
        assert_eq!(at(&d, "https://a.b.bank.example"), Fit::Domain);
        assert_eq!(at(&d, "https://bank.example:8443"), Fit::No);
        assert_eq!(at(&d, "https://bank.example."), Fit::No);
        assert_eq!(at(&d, "https://mybank.example"), Fit::No);
        assert_eq!(at(&d, "https://bank.example.org"), Fit::No);
        // Names under a public suffix are not one another's.
        assert_eq!(at(&domain("a.github.io"), "https://b.github.io"), Fit::No);
        assert_eq!(at(&domain("a.co.uk"), "https://b.co.uk"), Fit::No);
        // No registrable domain: only equality is left.
        for (own, other) in [
            ("192.0.2.7", "192.0.2.8"),
            ("localhost", "a.localhost"),
            ("github.io", "a.github.io"),
            ("bank.example.", "a.bank.example."),
        ] {
            let d = domain(own);
            assert_eq!(at(&d, &format!("https://{own}")), Fit::Exact, "{own}");
            assert_eq!(at(&d, &format!("https://{other}")), Fit::No, "{own}");
        }

        let mixed = rules(&[
            rule("bank.example", MatchMode::RegistrableDomain),
            rule("pay.bank.example", MatchMode::NeverFill),
            rule("nothing here", MatchMode::ExactOrigin),
            rule("https://a@www.bank.example", MatchMode::NeverFill),
        ]);
        assert_eq!(at(&mixed, "https://pay.bank.example"), Fit::Never);
        assert_eq!(at(&mixed, "https://pay.bank.example:8443"), Fit::No);
        assert_eq!(at(&mixed, "https://a.pay.bank.example"), Fit::Domain);
        assert_eq!(at(&mixed, "https://www.bank.example"), Fit::Domain);
        assert!(Fit::Exact.matches() && Fit::Domain.matches());
        assert!(!Fit::No.matches() && !Fit::Never.matches());
    }

    #[test]
    fn same_domain_names_where_a_login_is_saved() {
        let r = rules(&[
            rule("https://never.bank.example", MatchMode::NeverFill),
            rule("https://other.example", MatchMode::ExactOrigin),
            rule("https://login.bank.example:8443", MatchMode::ExactOrigin),
            rule("https://bank.example", MatchMode::ExactOrigin),
        ]);
        let shown = |p: &str| same_domain(&r, &page(p)).map(Site::shown);
        assert_eq!(
            shown("https://www.bank.example").as_deref(),
            Some("login.bank.example:8443")
        );
        assert_eq!(shown("https://www.bank.example."), None);
        assert_eq!(shown("https://bank.test"), None);
        assert!(same_domain(&exact("localhost:1"), &page("https://localhost:2")).is_none());
        // An address that is only there to never be filled says nothing about where to fill.
        let never = rules(&[rule("https://a.bank.example", MatchMode::NeverFill)]);
        assert!(same_domain(&never, &page("https://b.bank.example")).is_none());
    }

    #[test]
    fn look_alikes_that_must_be_noticed() {
        use Likeness::{Inside, OneLetter, SameName, TwoLetters};
        for (saved, at, want) in [
            // Another suffix.
            ("paypal.com", "https://paypal.net", SameName),
            ("www.paypal.com", "https://login.paypal.co.uk", SameName),
            // Letters of other alphabets, and letters with marks: а, і, ä, ł.
            ("paypal.com", "https://xn--pypal-4ve.com", SameName),
            ("bing.com", "https://xn--bng-jhd.com", SameName),
            ("paypal.com", "https://xn--pypal-gra.com", SameName),
            ("paypal.com", "https://xn--pyp-jwa168aca.com", SameName),
            // Digits and letter pairs.
            ("paypal.com", "https://paypa1.com", SameName),
            ("amazon.com", "https://arnazon.com", SameName),
            ("wise.com", "https://vvise.com", SameName),
            // One and two letters.
            ("paypal.com", "https://paypol.com", OneLetter),
            ("paypal.com", "https://payypal.com", OneLetter),
            ("paypal.com", "https://papal.com", OneLetter),
            ("paypal.com", "https://pyapal.com", OneLetter),
            ("paypal.com", "https://pay-pal.com", OneLetter),
            ("paypal.com", "https://pyapla.com", TwoLetters),
            ("paypal.com", "https://peypol.com", TwoLetters),
            ("chase.com", "https://chese.com", OneLetter),
            // Inside another domain.
            ("bank.example", "https://bank.example.login.test", Inside),
            ("ing.nl", "https://ing.nl.login.test", Inside),
            ("ing.nl", "https://ing.secure-login.test", Inside),
            ("ing.nl", "https://secure-ing.test", Inside),
            ("paypal.com", "https://paypal.secure.test", Inside),
            ("paypal.com", "https://securepaypal.test", Inside),
            ("paypal.com", "https://xn--pypal-login-yij.test", Inside),
            ("amazonaws.com", "https://bucket.s3.amazonaws.com", Inside),
            // A final dot is another address.
            ("paypal.com", "https://paypal.com.", SameName),
        ] {
            assert_eq!(like(saved, at), Some(want), "{saved} {at}");
        }
    }

    #[test]
    fn what_is_no_look_alike() {
        for (saved, at) in [
            ("paypal.com", "https://example.org"),
            // The same registrable domain is no imitation.
            ("paypal.com", "https://www.paypal.com"),
            ("paypal.com", "https://paypal.com:8443"),
            // Short names only count whole.
            ("ing.nl", "https://king.test"),
            ("ing.nl", "https://ang.test"),
            // A long name counts inside the page's own name, not inside its other labels.
            ("office.com", "https://backoffice.company.test"),
            // Nothing to compare.
            ("192.0.2.7", "https://192.0.2.8"),
            ("localhost", "https://localhost.test"),
            ("paypal.com", "https://192.0.2.7"),
            ("paypal.com", "https://paypal"),
            ("paypal.com", "https://github.io"),
        ] {
            assert_eq!(like(saved, at), None, "{saved} {at}");
        }
    }

    #[test]
    fn the_closest_look_alike_is_named() {
        let r = rules(&[
            rule("https://paypol.com", MatchMode::ExactOrigin),
            rule("https://paypal.net:8443", MatchMode::ExactOrigin),
            rule("https://paypal.org", MatchMode::NeverFill),
        ]);
        let p = page("https://paypal.com");
        let (likeness, site) = look_alike(&r, &Page::new(&p).unwrap()).unwrap();
        assert_eq!(likeness, Likeness::SameName);
        assert_eq!(site.shown(), "paypal.net:8443");
    }

    #[test]
    fn distances() {
        for (a, b, want) in [
            ("", "", Some(0)),
            ("abc", "abc", Some(0)),
            ("abc", "", None),
            ("ab", "", Some(2)),
            ("abcde", "abcd", Some(1)),
            ("abcde", "abced", Some(1)),
            ("abcde", "bacdef", Some(2)),
            ("abcde", "badce", Some(2)),
            ("abcde", "edcba", None),
            ("abcde", "abcdefgh", None),
        ] {
            assert_eq!(distance(a, b), want, "{a} {b}");
            assert_eq!(distance(b, a), want, "{b} {a}");
        }
    }

    #[test]
    fn the_table_of_letters_is_read() {
        assert_eq!(skeleton("paypal").1, "paypal");
        assert_eq!(skeleton("xn--pypal-4ve"), (6, "paypal".into()));
        assert_eq!(skeleton("burn").1, "bum");
        assert_eq!(LOOK_ALIKES.lines().count(), 33);
        for line in LOOK_ALIKES.lines() {
            let (to, from) = line.split_once(' ').unwrap();
            assert!(to.len() == 1 && to.bytes().all(|b| b.is_ascii_alphanumeric()));
            for c in from.split(' ') {
                assert!(char::from_u32(u32::from_str_radix(c, 16).unwrap()).is_some());
            }
        }
    }
}
