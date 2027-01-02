//! Export (05 section 3.17; DESIGN section 4.8): the live items of the user's vaults, at their
//! current versions, as an unencrypted JSON file. The layout is Bitwarden's unencrypted export,
//! which other password managers import; Arg's own details sit under `arg`, so that Arg's
//! import reads the file back without loss. docs/EXPORT_FORMAT.md documents it.
//!
//! The text is built in a zeroized buffer rather than through `serde_json`, whose values would
//! leave the secrets in freed memory.

use std::io::Write;
use std::path::Path;

use arg_proto::types::Id;
use arg_proto::vault::{CustomFieldKind, ItemBody, ItemRecordV1, MatchMode};
use zeroize::Zeroizing;

use crate::{Error, totp};

/// The `arg.format` value.
pub const FORMAT: &str = "arg-export";
/// The `arg.version` value.
pub const VERSION: u32 = 1;

/// What `export` wrote.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExportSummary {
    /// Items written.
    pub items: usize,
    /// Items left out, because they are shared as fill-only (05 section 3.17, rule 2).
    pub fill_only: usize,
    /// Vaults left out, because they are closed or unconfirmed ([`crate::VaultAccess`]).
    pub vaults_left_out: usize,
}

/// JSON text in a zeroized buffer.
struct Out(Zeroizing<String>);

impl Out {
    fn raw(&mut self, s: &str) {
        self.0.push_str(s);
    }

    fn str(&mut self, s: &str) {
        self.0.push('"');
        for c in s.chars() {
            match c {
                '"' => self.0.push_str("\\\""),
                '\\' => self.0.push_str("\\\\"),
                '\n' => self.0.push_str("\\n"),
                '\r' => self.0.push_str("\\r"),
                '\t' => self.0.push_str("\\t"),
                c if u32::from(c) < 0x20 => self.0.push_str(&format!("\\u{:04x}", u32::from(c))),
                c => self.0.push(c),
            }
        }
        self.0.push('"');
    }

    /// A string, or `null` when empty (Bitwarden writes absent text as `null`).
    fn opt(&mut self, s: &str) {
        if s.is_empty() {
            self.raw("null");
        } else {
            self.str(s);
        }
    }

    fn list<T>(&mut self, items: impl IntoIterator<Item = T>, mut f: impl FnMut(&mut Self, T)) {
        self.0.push('[');
        for (i, x) in items.into_iter().enumerate() {
            if i > 0 {
                self.0.push(',');
            }
            f(self, x);
        }
        self.0.push(']');
    }
}

fn match_name(m: MatchMode) -> &'static str {
    match m {
        MatchMode::ExactOrigin => "origin",
        MatchMode::RegistrableDomain => "domain",
        MatchMode::NeverFill => "never",
    }
}

/// Bitwarden's `UriMatchType`: 1 host, 0 base domain, 5 never.
fn match_code(m: MatchMode) -> &'static str {
    match m {
        MatchMode::ExactOrigin => "1",
        MatchMode::RegistrableDomain => "0",
        MatchMode::NeverFill => "5",
    }
}

fn kind_name(k: CustomFieldKind) -> &'static str {
    match k {
        CustomFieldKind::Text => "text",
        CustomFieldKind::Hidden => "hidden",
        CustomFieldKind::Url => "url",
    }
}

/// The file's text for `items` (id, record), sorted by title.
pub(crate) fn render(items: &mut [(Id, ItemRecordV1)], exported_at: u64) -> Zeroizing<String> {
    items.sort_by(|a, b| {
        (a.1.title.as_str().to_lowercase(), a.0.as_bytes())
            .cmp(&(b.1.title.as_str().to_lowercase(), b.0.as_bytes()))
    });
    // One folder per tag, in order of first use; an item's first tag is its folder.
    let mut folders: Vec<&str> = Vec::new();
    for (_, r) in items.iter() {
        for t in r.tags.iter() {
            if !folders.contains(&t.as_str()) {
                folders.push(t.as_str());
            }
        }
    }
    let folder_id = |t: &str| folders.iter().position(|f| *f == t).map(|i| i + 1);

    let mut o = Out(Zeroizing::new(String::new()));
    o.raw("{\"encrypted\":false,\"arg\":{\"format\":");
    o.str(FORMAT);
    o.raw(&format!(
        ",\"version\":{VERSION},\"exported_at\":{exported_at}}},\n\"folders\":"
    ));
    o.list(folders.iter().enumerate(), |o, (i, name)| {
        o.raw(&format!("{{\"id\":\"tag-{}\",\"name\":", i + 1));
        o.str(name);
        o.raw("}");
    });
    o.raw(",\n\"items\":[\n");
    for (n, (id, r)) in items.iter().enumerate() {
        if n > 0 {
            o.raw(",\n");
        }
        let (bw_type, kind) = match &r.body {
            ItemBody::Login { .. } => (1, "login"),
            ItemBody::Totp { .. } => (1, "totp"),
            _ => (2, "note"),
        };
        o.raw("{\"id\":");
        o.str(&crate::items::id_hex(id));
        o.raw(&format!(",\"type\":{bw_type},\"name\":"));
        o.str(r.title.as_str());
        o.raw(",\"notes\":");
        o.opt(r.notes.as_str());
        o.raw(",\"favorite\":false,\"reprompt\":0,\"folderId\":");
        match r.tags.iter().next().and_then(|t| folder_id(t.as_str())) {
            Some(f) => o.raw(&format!("\"tag-{f}\"")),
            None => o.raw("null"),
        }
        o.raw(",\"fields\":");
        o.list(r.fields.iter(), |o, f| {
            o.raw("{\"name\":");
            o.str(f.name.as_str());
            o.raw(",\"value\":");
            o.str(f.value.as_str());
            o.raw(match f.kind {
                CustomFieldKind::Hidden => ",\"type\":1,\"linkedId\":null}",
                _ => ",\"type\":0,\"linkedId\":null}",
            });
        });
        let mut url_match = Vec::new();
        match &r.body {
            ItemBody::Login {
                username,
                password,
                urls,
                totp: t,
            } => {
                o.raw(",\"login\":{\"username\":");
                o.opt(username.as_str());
                o.raw(",\"password\":");
                o.opt(password.as_str());
                o.raw(",\"totp\":");
                match t {
                    Some(t) => o.str(&totp::uri(t)),
                    None => o.raw("null"),
                }
                o.raw(",\"uris\":");
                o.list(urls.iter(), |o, u| {
                    o.raw("{\"uri\":");
                    o.str(u.url.as_str());
                    o.raw(",\"match\":");
                    o.raw(match_code(u.match_mode));
                    o.raw("}");
                });
                o.raw("}");
                url_match = urls.iter().map(|u| match_name(u.match_mode)).collect();
            }
            ItemBody::Totp { totp: t } => {
                o.raw(",\"login\":{\"username\":null,\"password\":null,\"totp\":");
                o.str(&totp::uri(t));
                o.raw(",\"uris\":[]}");
            }
            _ => o.raw(",\"secureNote\":{\"type\":0}"),
        }
        o.raw(",\"arg\":{\"kind\":");
        o.str(kind);
        o.raw(",\"tags\":");
        o.list(r.tags.iter(), |o, t| o.str(t.as_str()));
        o.raw(",\"url_match\":");
        o.list(url_match, |o, m| o.str(m));
        o.raw(",\"field_kinds\":");
        o.list(r.fields.iter(), |o, f| o.str(kind_name(f.kind)));
        o.raw("}}");
    }
    o.raw("\n]}\n");
    o.0
}

/// Writes `text` to `path`, replacing it: the user chose it in the system dialog, which asked
/// before overwriting. Readable by the user only, where the system has modes.
pub(crate) fn write(path: &Path, text: &str) -> Result<(), Error> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|_| Error::NotFound)?;
    f.write_all(text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|_| Error::Internal)
}
