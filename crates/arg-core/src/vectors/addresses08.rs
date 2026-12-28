//! 08 section 6.3, item 6: the address of a page (3.6.1), saved addresses (3.6.2), and when a
//! login's rules match a page (3.6.3).

use arg_proto::types::Text;
use arg_proto::vault::{MatchMode, UrlRule};
use serde_json::{Value, json};

use super::{File, V, file, ok};
use crate::Error;
use crate::address::{Fit, Site, fit, rules};

const SPEC: &str = "08-extension.md";
const LIST: &[u8] = include_bytes!("../../data/public_suffix_list.dat");

pub(super) fn addresses() -> File {
    let mut v = vec![
        V::new(
            "address-list",
            "The Public Suffix List that the registrable domains of this file come from",
        )
        .i("file", "crates/arg-core/data/public_suffix_list.dat")
        .oh("sha256", &arg_crypto::hash::h(LIST)),
    ];
    pages(&mut v);
    saved(&mut v);
    matches(&mut v);
    file("addresses", SPEC, "3.6", v)
}

fn site(s: &Site) -> Value {
    json!({
        "host": s.host(),
        "port": s.port(),
        "registrable_domain": s.registrable_domain(),
    })
}

fn pages(v: &mut Vec<V>) {
    for (name, what, page) in [
        ("host", "A host", "https://login.bank.example"),
        ("port", "Another port", "https://bank.example:8443"),
        (
            "idn",
            "A host that is not ASCII, in ASCII form",
            "https://xn--bcher-kva.example",
        ),
        (
            "final-dot",
            "A final dot: no registrable domain",
            "https://bank.example.",
        ),
        ("ipv4", "An IPv4 address", "https://192.0.2.7"),
        (
            "ipv6",
            "An IPv6 address and a port",
            "https://[2001:db8::1]:8443",
        ),
        ("one-label", "A host of one label", "https://localhost"),
        (
            "underscore",
            "An underscore, which the parser allows",
            "https://a_b.bank.example",
        ),
        (
            "suffix-two",
            "Below a suffix of two labels",
            "https://www.bank.co.uk",
        ),
        (
            "suffix-private",
            "Below a suffix of the list's private section",
            "https://a.b.github.io",
        ),
        ("suffix-itself", "A public suffix", "https://github.io"),
        (
            "suffix-wildcard",
            "Rule *.ck: a suffix by the wildcard",
            "https://bank.ck",
        ),
        (
            "suffix-below-wildcard",
            "Rule *.ck: a name below it",
            "https://www.bank.co.ck",
        ),
        ("suffix-exception", "Rule !www.ck", "https://a.www.ck"),
        (
            "suffix-exception-deep",
            "Rules *.kobe.jp and !city.kobe.jp",
            "https://www.city.kobe.jp",
        ),
        (
            "suffix-idn",
            "The list writes this suffix in Chinese letters",
            "https://www.bank.xn--55qx5d.cn",
        ),
        (
            "suffix-unlisted",
            "No rule: the last label is the suffix",
            "https://a.b.unlisted",
        ),
    ] {
        let id = format!("page-{name}");
        let s = ok(&id, Site::page(page));
        v.push(V::new(id, what).i("page", page).o("address", site(&s)));
    }
    for (name, what, page) in [
        ("empty", "Nothing", ""),
        ("null", "An opaque origin", "null"),
        ("no-scheme", "No scheme", "bank.example"),
        ("http", "Not https", "http://bank.example"),
        (
            "extension",
            "Another scheme",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
        ),
        ("no-host", "No host", "https://"),
        ("slash", "A final slash", "https://bank.example/"),
        ("path", "A path", "https://bank.example/login"),
        ("query", "A query", "https://bank.example?a=b"),
        ("fragment", "A fragment", "https://bank.example#a"),
        (
            "default-port",
            "The default port",
            "https://bank.example:443",
        ),
        (
            "port-zeros",
            "A port with a leading zero",
            "https://bank.example:08443",
        ),
        ("port-empty", "An empty port", "https://bank.example:"),
        ("port-large", "Port 65,536", "https://bank.example:65536"),
        ("user", "A user name", "https://user@bank.example"),
        ("user-empty", "An empty user name", "https://@bank.example"),
        (
            "upper-host",
            "An upper-case letter in the host",
            "https://Bank.example",
        ),
        (
            "upper-scheme",
            "An upper-case scheme",
            "HTTPS://bank.example",
        ),
        (
            "one-slash",
            "One slash, which the parser accepts",
            "https:/bank.example",
        ),
        (
            "backslash",
            "Backslashes, which the parser accepts",
            "https:\\\\bank.example",
        ),
        ("space", "A space in front", " https://bank.example"),
        (
            "line-break",
            "A line break at the end",
            "https://bank.example\n",
        ),
        (
            "tab",
            "A tab, which the parser removes",
            "https://ba\tnk.example",
        ),
        (
            "percent",
            "A percent-encoded letter",
            "https://b%61nk.example",
        ),
        (
            "unicode",
            "A letter that is not ASCII",
            "https://b\u{fc}cher.example",
        ),
        (
            "fullwidth-dot",
            "A dot of another alphabet",
            "https://bank\u{3002}example",
        ),
        ("bad-punycode", "xn-- without a valid rest", "https://xn--a"),
        (
            "ipv4-short",
            "An IPv4 address in short form",
            "https://192.0.519",
        ),
        (
            "ipv4-hex",
            "An IPv4 address in hexadecimal",
            "https://0xc0000207",
        ),
        (
            "ipv6-long",
            "An IPv6 address that is not shortened",
            "https://[2001:db8:0::1]",
        ),
    ] {
        v.push(
            V::new(format!("page-{name}"), what)
                .i("page", page)
                .reject("AddressRejected", Site::page(page).map(|_| ())),
        );
    }
}

fn saved(v: &mut Vec<V>) {
    for (name, what, url) in [
        ("https", "An address", "https://bank.example"),
        ("no-scheme", "Without a scheme", "bank.example"),
        (
            "page",
            "A page's address: path, query and fragment do not count",
            "https://login.bank.example/a/b?c=d#e",
        ),
        (
            "around",
            "Spaces, a tab and a line break around it",
            " \tBank.Example \r\n",
        ),
        ("http", "http is read as https", "http://bank.example/login"),
        (
            "http-80",
            "The default port of http becomes that of https",
            "http://bank.example:80",
        ),
        ("http-443", "http with port 443", "http://bank.example:443"),
        (
            "http-port",
            "http with another port keeps it",
            "http://bank.example:8080",
        ),
        ("port-only", "A host and a port", "bank.example:8443"),
        ("local", "A name without a dot", "localhost:3000"),
        ("ipv4", "An IPv4 address", "192.0.2.7"),
        ("ipv6", "An IPv6 address", "https://[2001:DB8:0::1]/"),
        (
            "idn",
            "Letters that are not ASCII",
            "https://b\u{fc}cher.example/",
        ),
        ("final-dot", "A final dot stays", "https://bank.example./"),
        ("user-empty", "An empty user name", "https://@bank.example/"),
        (
            "backslash",
            "A backslash ends the host, as in browsers",
            "https://bank.example\\@other.example/",
        ),
        ("empty", "Nothing", ""),
        (
            "user",
            "A user name that looks like the address",
            "https://bank.example@other.example/",
        ),
        (
            "password",
            "A user name and a password",
            "https://user:password@bank.example/",
        ),
        (
            "password-only",
            "A password without a user name",
            "https://:password@bank.example/",
        ),
        ("mail", "An email address", "user@bank.example"),
        ("ftp", "Another scheme", "ftp://bank.example/"),
        ("app", "An app's address", "androidapp://com.example.bank"),
        ("words", "Words", "My bank"),
        ("port-large", "Port 99,999", "https://bank.example:99999/"),
        (
            "bad-punycode",
            "xn-- without a valid rest",
            "https://xn--a/",
        ),
    ] {
        v.push(V::new(format!("saved-{name}"), what).i("url", url).o(
            "address",
            Site::saved(url).as_ref().map_or(Value::Null, site),
        ));
    }
}

fn matches(v: &mut Vec<V>) {
    use MatchMode::{ExactOrigin as E, NeverFill as N, RegistrableDomain as D};
    type Case<'a> = (&'a str, &'a str, &'a [(&'a str, MatchMode)], &'a str);
    let cases: &[Case<'_>] = &[
        (
            "exact",
            "Exact origin",
            &[("https://login.bank.example/a", E)],
            "https://login.bank.example",
        ),
        (
            "exact-http",
            "Saved with http",
            &[("http://bank.example", E)],
            "https://bank.example",
        ),
        (
            "exact-second",
            "The second rule matches",
            &[("https://a.example", E), ("bank.example", E)],
            "https://bank.example",
        ),
        (
            "exact-dot",
            "A final dot on both sides",
            &[("https://bank.example.", E)],
            "https://bank.example.",
        ),
        (
            "domain-same-host",
            "Registrable domain, the same host: counts as exact",
            &[("https://login.bank.example", D)],
            "https://login.bank.example",
        ),
        (
            "domain-parent",
            "Registrable domain, a parent",
            &[("https://login.bank.example", D)],
            "https://bank.example",
        ),
        (
            "domain-sibling",
            "Registrable domain, another host below it",
            &[("https://login.bank.example", D)],
            "https://a.www.bank.example",
        ),
        (
            "domain-port",
            "Registrable domain, the same other port",
            &[("https://bank.example:8443", D)],
            "https://www.bank.example:8443",
        ),
        (
            "domain-ipv4",
            "An IP address has no registrable domain, but is equal to itself",
            &[("https://192.0.2.7", D)],
            "https://192.0.2.7",
        ),
        (
            "domain-suffix-itself",
            "A public suffix is equal to itself",
            &[("https://github.io", D)],
            "https://github.io",
        ),
        (
            "never-elsewhere",
            "Never fill on another host",
            &[("bank.example", D), ("pay.bank.example", N)],
            "https://www.bank.example",
        ),
        (
            "never-other-port",
            "Never fill on another port",
            &[("bank.example", D), ("bank.example:8443", N)],
            "https://bank.example",
        ),
    ];
    let refused: &[Case<'_>] = &[
        ("none", "No rules", &[], "https://bank.example"),
        (
            "exact-host",
            "Exact origin, a host below",
            &[("https://bank.example", E)],
            "https://www.bank.example",
        ),
        (
            "exact-parent",
            "Exact origin, a parent",
            &[("https://www.bank.example", E)],
            "https://bank.example",
        ),
        (
            "exact-port",
            "Exact origin, another port",
            &[("https://bank.example", E)],
            "https://bank.example:8443",
        ),
        (
            "exact-final-dot",
            "Exact origin, a final dot",
            &[("https://bank.example", E)],
            "https://bank.example.",
        ),
        (
            "domain-other-port",
            "Registrable domain, another port",
            &[("https://bank.example", D)],
            "https://bank.example:8443",
        ),
        (
            "domain-final-dot",
            "Registrable domain, a final dot",
            &[("https://bank.example", D)],
            "https://www.bank.example.",
        ),
        (
            "domain-prefix",
            "Another name that ends the same",
            &[("https://bank.example", D)],
            "https://mybank.example",
        ),
        (
            "domain-inside",
            "The saved domain inside another one",
            &[("https://bank.example", D)],
            "https://bank.example.login.test",
        ),
        (
            "domain-suffix",
            "Two names below a public suffix",
            &[("https://a.co.uk", D)],
            "https://b.co.uk",
        ),
        (
            "domain-suffix-private",
            "Two names below a private suffix",
            &[("https://a.github.io", D)],
            "https://b.github.io",
        ),
        (
            "domain-suffix-below",
            "A name below a saved public suffix",
            &[("https://github.io", D)],
            "https://a.github.io",
        ),
        (
            "domain-ipv4-other",
            "Two IP addresses",
            &[("https://192.0.2.7", D)],
            "https://192.0.2.8",
        ),
        (
            "never",
            "Never fill wins",
            &[("bank.example", D), ("http://pay.bank.example/a", N)],
            "https://pay.bank.example",
        ),
        (
            "never-same",
            "Never fill wins over the same address",
            &[("bank.example", E), ("bank.example", N)],
            "https://bank.example",
        ),
        (
            "unreadable",
            "A rule that matches nothing",
            &[("https://bank.example@other.example/", E)],
            "https://other.example",
        ),
    ];
    for (accept, cases) in [(true, cases), (false, refused)] {
        for (name, what, saved, page) in cases {
            let id = format!("match-{name}");
            let list: Vec<UrlRule> = saved
                .iter()
                .map(|(url, mode)| UrlRule {
                    url: Text::new((*url).into()).expect("within the limit"),
                    match_mode: *mode,
                })
                .collect();
            let found = fit(&rules(&list), &ok(&id, Site::page(page)));
            let vector = V::new(id.as_str(), *what).i("page", *page).i(
                "rules",
                saved
                    .iter()
                    .map(|(url, mode)| json!({"url": url, "match_mode": mode.code()}))
                    .collect::<Vec<_>>(),
            );
            let result = match found {
                Fit::Exact => Ok("exact"),
                Fit::Domain => Ok("registrable_domain"),
                Fit::No | Fit::Never => Err(Error::Protocol(arg_proto::Error::AddressMismatch)),
            };
            v.push(if accept {
                vector.o("match", ok(&id, result))
            } else {
                vector.reject("AddressMismatch", result)
            });
        }
    }
}
