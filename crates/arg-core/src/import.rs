//! Import (DESIGN section 4.9): generic CSV, Bitwarden (unencrypted JSON and CSV) and
//! 1Password (1PUX and CSV). The core reads the file; the webview never sees its contents.
//!
//! Each source record maps to `ItemRecordV1`. A value without a place there becomes a custom
//! field, hidden if it was secret in the source. Values over a field's limit are cut at a
//! character boundary, and such records count as changed.

use std::path::Path;

use arg_proto::types::{List, Set, Text};
use arg_proto::vault::{
    CustomField, CustomFieldKind, ItemBody, ItemRecordV1, ItemType, MatchMode, RECORD_MAX, UrlRule,
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{Error, names, totp};

/// Largest file read (DESIGN section 4.9, rule 2).
pub const MAX_FILE: u64 = 50 * 1024 * 1024;
/// Most records per file.
pub const MAX_ITEMS: usize = 100_000;

/// The source format, chosen by the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    /// CSV with a header row naming its columns.
    GenericCsv,
    /// Bitwarden's unencrypted JSON export.
    BitwardenJson,
    /// Bitwarden's CSV export.
    BitwardenCsv,
    /// 1Password's 1PUX export.
    OnePassword1pux,
    /// 1Password's CSV export.
    OnePasswordCsv,
}

/// What `import` reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportSummary {
    /// Records written.
    pub imported: usize,
    /// Records with nothing to import.
    pub skipped: usize,
    /// Records written with values cut or moved to custom fields.
    pub changed: usize,
}

/// One source record before mapping.
#[derive(Default)]
pub(crate) struct Raw {
    title: String,
    username: String,
    password: Zeroizing<String>,
    urls: Vec<String>,
    totp: Zeroizing<String>,
    notes: String,
    tags: Vec<String>,
    /// (name, hidden, value).
    fields: Vec<(String, bool, Zeroizing<String>)>,
    /// Arg's own export (`arg` in a Bitwarden JSON item): each URL's match mode, in order.
    url_match: Vec<MatchMode>,
    /// The same: each custom field's kind, in order.
    field_kinds: Vec<CustomFieldKind>,
    /// The same: the item type, kept even for an empty note.
    kind: Option<ItemType>,
}

/// Reads and maps a file. Returns the records and the counts of skipped and changed ones.
pub(crate) fn read(
    path: &Path,
    format: ImportFormat,
) -> Result<(Vec<ItemRecordV1>, ImportSummary), Error> {
    let meta = std::fs::metadata(path).map_err(|_| Error::NotFound)?;
    if meta.len() > MAX_FILE {
        return Err(Error::ImportFormat);
    }
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|_| Error::NotFound)?);
    parse(&bytes, format)
}

/// Maps the bytes of a file.
pub(crate) fn parse(
    bytes: &[u8],
    format: ImportFormat,
) -> Result<(Vec<ItemRecordV1>, ImportSummary), Error> {
    let raws = match format {
        ImportFormat::GenericCsv | ImportFormat::OnePasswordCsv => generic_csv(bytes)?,
        ImportFormat::BitwardenCsv => bitwarden_csv(bytes)?,
        ImportFormat::BitwardenJson => bitwarden_json(bytes)?,
        ImportFormat::OnePassword1pux => {
            let data = zip::extract(bytes, "export.data", MAX_FILE as usize)?;
            onepux(&data)?
        }
    };
    if raws.len() > MAX_ITEMS {
        return Err(Error::ImportFormat);
    }
    let mut out = Vec::new();
    let mut summary = ImportSummary::default();
    for r in raws {
        match map(r) {
            Some((rec, changed)) => {
                summary.changed += usize::from(changed);
                out.push(rec);
            }
            None => summary.skipped += 1,
        }
    }
    Ok((out, summary))
}

// Mapping to ItemRecordV1.

/// Cuts `s` to at most `max` bytes at a character boundary.
fn cut(s: &str, max: usize, changed: &mut bool) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    *changed = true;
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// `s` as a `text<N>`: U+0000 removed, then cut to `N` bytes.
fn t<const N: u32>(s: &str, changed: &mut bool) -> Text<N> {
    let s = if s.contains('\0') {
        *changed = true;
        s.replace('\0', "")
    } else {
        s.to_string()
    };
    Text::new(cut(&s, N as usize, changed)).expect("no U+0000, cut to the limit")
}

fn map(mut r: Raw) -> Option<(ItemRecordV1, bool)> {
    let mut changed = false;
    let modes = std::mem::take(&mut r.url_match);
    let mut urls: Vec<(String, MatchMode)> = std::mem::take(&mut r.urls)
        .into_iter()
        .enumerate()
        .map(|(i, u)| (u, modes.get(i).copied().unwrap_or(MatchMode::ExactOrigin)))
        .filter(|(u, _)| !u.trim().is_empty())
        .collect();
    let has_login = !r.username.is_empty()
        || !r.password.is_empty()
        || !urls.is_empty()
        || r.kind == Some(ItemType::Login);
    let totp = if r.totp.trim().is_empty() {
        None
    } else {
        match totp::parse_any(&r.totp) {
            Ok(p) => Some(p),
            Err(_) => {
                changed = true;
                r.fields.push(("TOTP".into(), true, r.totp.clone()));
                None
            }
        }
    };
    if !has_login && totp.is_none() && r.notes.is_empty() && r.fields.is_empty() && r.kind.is_none()
    {
        return None;
    }
    if r.title.trim().is_empty() {
        r.title = urls
            .first()
            .and_then(|(u, _)| crate::items::host(u))
            .unwrap_or_else(|| "Imported item".into());
    }
    let body = if has_login {
        if urls.len() > 32 {
            changed = true;
            for (u, _) in urls.split_off(32) {
                r.fields.push(("URL".into(), false, Zeroizing::new(u)));
            }
        }
        ItemBody::Login {
            username: t(&r.username, &mut changed),
            password: t(&r.password, &mut changed),
            urls: List::new(
                urls.iter()
                    .map(|(u, m)| UrlRule {
                        url: t(u.trim(), &mut changed),
                        match_mode: *m,
                    })
                    .collect(),
            )
            .expect("at most 32"),
            totp,
        }
    } else if let Some(totp) = totp {
        ItemBody::Totp { totp }
    } else {
        ItemBody::Note
    };
    let mut tags: Vec<Text<64>> = Vec::new();
    for tag in &r.tags {
        let tag = t::<64>(tag.trim(), &mut changed);
        // A file must not name the user's devices.
        if tag.as_str() == names::TAG {
            changed = true;
            continue;
        }
        if !tag.as_str().is_empty() && !tags.contains(&tag) && tags.len() < 32 {
            tags.push(tag);
        }
    }
    if r.fields.len() > 64 {
        changed = true;
        r.fields.truncate(64);
    }
    let fields: Vec<CustomField> = r
        .fields
        .iter()
        .enumerate()
        .map(|(i, (n, hidden, v))| CustomField {
            name: t(n, &mut changed),
            // A field secret in the source stays hidden, whatever `arg` says.
            kind: match (hidden, r.field_kinds.get(i)) {
                (true, _) => CustomFieldKind::Hidden,
                (false, Some(k)) => *k,
                (false, None) => CustomFieldKind::Text,
            },
            value: t(v, &mut changed),
        })
        .collect();
    let mut rec = ItemRecordV1 {
        title: t(r.title.trim(), &mut changed),
        body,
        notes: t(&r.notes, &mut changed),
        tags: Set::new(tags).ok()?,
        fields: List::new(fields).expect("at most 64"),
        moved_from: None,
    };
    // 05 section 2.2, rule 3: drop custom fields from the end, then cut the notes, until the
    // record fits. A record that still does not fit (long URLs, title and tags) is skipped.
    while crate::items::encode(&rec).len() > RECORD_MAX as usize {
        changed = true;
        let mut f = rec.fields.clone().into_vec();
        let n = rec.notes.as_str().len();
        if f.pop().is_some() {
            rec.fields = List::new(f).expect("shorter");
        } else if n > 0 {
            let over = crate::items::encode(&rec).len() - RECORD_MAX as usize;
            rec.notes = t(
                &cut(rec.notes.as_str(), n.saturating_sub(over), &mut changed),
                &mut changed,
            );
        } else {
            return None;
        }
    }
    Some((rec, changed))
}

// CSV (RFC 4180).

/// Parses CSV into rows. Accepts LF or CRLF, quoted fields with `""` escapes and newlines, and
/// a UTF-8 byte-order mark.
pub(crate) fn csv(bytes: &[u8]) -> Result<Vec<Vec<Zeroizing<String>>>, Error> {
    let s = std::str::from_utf8(bytes).map_err(|_| Error::ImportFormat)?;
    let s = s.strip_prefix('\u{feff}').unwrap_or(s);
    let mut rows = Vec::new();
    let mut row: Vec<Zeroizing<String>> = Vec::new();
    let mut field = Zeroizing::new(String::new());
    let mut quoted = false;
    let mut chars = s.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        any = true;
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            ',' => row.push(std::mem::replace(&mut field, Zeroizing::new(String::new()))),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                row.push(std::mem::replace(&mut field, Zeroizing::new(String::new())));
                rows.push(std::mem::take(&mut row));
                any = false;
            }
            c => field.push(c),
        }
        if rows.len() > MAX_ITEMS + 1 {
            return Err(Error::ImportFormat);
        }
    }
    if quoted {
        return Err(Error::ImportFormat);
    }
    if any {
        row.push(field);
        rows.push(row);
    }
    rows.retain(|r| !(r.len() == 1 && r[0].is_empty()));
    Ok(rows)
}

fn header_index(h: &[Zeroizing<String>], names: &[&str]) -> Option<usize> {
    h.iter()
        .position(|c| names.iter().any(|n| c.trim().eq_ignore_ascii_case(n)))
}

fn secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["password", "secret", "pin", "key", "token", "cvv", "code"]
        .iter()
        .any(|w| n.contains(w))
}

fn generic_csv(bytes: &[u8]) -> Result<Vec<Raw>, Error> {
    let rows = csv(bytes)?;
    let Some((head, body)) = rows.split_first() else {
        return Ok(Vec::new());
    };
    let col = |names: &[&str]| header_index(head, names);
    let title = col(&["title", "name", "item name"]);
    let user = col(&[
        "username",
        "user name",
        "login",
        "user",
        "login_username",
        "email",
    ]);
    let pass = col(&["password", "login_password", "pass"]);
    let url = col(&["url", "uri", "website", "web site", "login_uri", "urls"]);
    let notes = col(&["notes", "note", "comments", "extra"]);
    let otp = col(&["totp", "otp", "otpauth", "login_totp", "one-time password"]);
    let tags = col(&["tags", "tag", "folder", "grouping", "category"]);
    let known = [title, user, pass, url, notes, otp, tags];
    if title.is_none() && user.is_none() && pass.is_none() && url.is_none() {
        return Err(Error::ImportFormat);
    }
    let mut out = Vec::new();
    for row in body {
        let get = |i: Option<usize>| -> String {
            i.and_then(|i| row.get(i))
                .map(|v| v.to_string())
                .unwrap_or_default()
        };
        let mut r = Raw {
            title: get(title),
            username: get(user),
            password: Zeroizing::new(get(pass)),
            urls: get(url)
                .split([',', '\n'])
                .map(|u| u.trim().to_string())
                .collect(),
            totp: Zeroizing::new(get(otp)),
            notes: get(notes),
            tags: get(tags)
                .split([',', ';'])
                .map(|x| x.trim().to_string())
                .collect(),
            fields: Vec::new(),
            ..Raw::default()
        };
        for (i, v) in row.iter().enumerate() {
            if known.contains(&Some(i)) || v.is_empty() {
                continue;
            }
            let name = head
                .get(i)
                .map(|h| h.to_string())
                .unwrap_or_else(|| format!("Column {}", i + 1));
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "favorite" | "archived" | "type" | "reprompt"
            ) {
                continue;
            }
            r.fields.push((name.clone(), secret_name(&name), v.clone()));
        }
        out.push(r);
    }
    Ok(out)
}

/// Bitwarden CSV: `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,
/// login_password,login_totp`. `fields` holds `name: value` lines.
fn bitwarden_csv(bytes: &[u8]) -> Result<Vec<Raw>, Error> {
    let rows = csv(bytes)?;
    let Some((head, body)) = rows.split_first() else {
        return Ok(Vec::new());
    };
    let col = |n: &str| header_index(head, &[n]);
    let (Some(name), Some(ty)) = (col("name"), col("type")) else {
        return Err(Error::ImportFormat);
    };
    let (folder, notes, fields) = (col("folder"), col("notes"), col("fields"));
    let (uri, user, pass, otp) = (
        col("login_uri"),
        col("login_username"),
        col("login_password"),
        col("login_totp"),
    );
    let mut out = Vec::new();
    for row in body {
        let get = |i: Option<usize>| -> Zeroizing<String> {
            Zeroizing::new(
                i.and_then(|i| row.get(i))
                    .map(|v| v.to_string())
                    .unwrap_or_default(),
            )
        };
        let mut r = Raw {
            title: get(Some(name)).to_string(),
            notes: get(notes).to_string(),
            tags: vec![get(folder).to_string()],
            ..Raw::default()
        };
        if get(Some(ty)).trim() == "login" {
            r.username = get(user).to_string();
            r.password = get(pass);
            r.urls = get(uri).split(',').map(|u| u.trim().to_string()).collect();
            r.totp = get(otp);
        }
        for line in get(fields).lines() {
            let (n, v) = line.split_once(": ").unwrap_or((line, ""));
            r.fields
                .push((n.to_string(), secret_name(n), Zeroizing::new(v.to_string())));
        }
        out.push(r);
    }
    Ok(out)
}

fn js(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn json(bytes: &[u8]) -> Result<Value, Error> {
    serde_json::from_slice(bytes).map_err(|_| Error::ImportFormat)
}

/// Arg's own fields in an item of its export (docs/EXPORT_FORMAT.md): every tag, each URL's
/// match mode, each field's kind, and the item type. Unknown values fall back to the defaults.
fn arg_extension(a: &Value, r: &mut Raw) {
    let strs = |k: &str| -> Vec<String> {
        a.get(k)
            .and_then(Value::as_array)
            .map(|v| {
                v.iter()
                    .map(|x| x.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    if a.get("tags").is_some_and(Value::is_array) {
        r.tags = strs("tags");
    }
    r.url_match = strs("url_match")
        .iter()
        .map(|m| match m.as_str() {
            "domain" => MatchMode::RegistrableDomain,
            "never" => MatchMode::NeverFill,
            _ => MatchMode::ExactOrigin,
        })
        .collect();
    r.field_kinds = strs("field_kinds")
        .iter()
        .map(|k| match k.as_str() {
            "hidden" => CustomFieldKind::Hidden,
            "url" => CustomFieldKind::Url,
            _ => CustomFieldKind::Text,
        })
        .collect();
    r.kind = match a.get("kind").and_then(Value::as_str) {
        Some("login") => Some(ItemType::Login),
        Some("totp") => Some(ItemType::Totp),
        Some("note") => Some(ItemType::Note),
        _ => None,
    };
}

/// Bitwarden JSON: `items[]` with `type` 1 login, 2 note, 3 card, 4 identity. An encrypted
/// export is refused.
fn bitwarden_json(bytes: &[u8]) -> Result<Vec<Raw>, Error> {
    let v = json(bytes)?;
    if v.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(Error::ImportFormat);
    }
    let folders: Vec<(String, String)> = v
        .get("folders")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(|f| (js(f, "id"), js(f, "name"))).collect())
        .unwrap_or_default();
    let items = v
        .get("items")
        .and_then(Value::as_array)
        .ok_or(Error::ImportFormat)?;
    let mut out = Vec::new();
    for it in items {
        let mut r = Raw {
            title: js(it, "name"),
            notes: js(it, "notes"),
            ..Raw::default()
        };
        let fid = js(it, "folderId");
        if let Some((_, n)) = folders.iter().find(|(id, _)| *id == fid) {
            r.tags.push(n.clone());
        }
        if let Some(l) = it.get("login") {
            r.username = js(l, "username");
            r.password = Zeroizing::new(js(l, "password"));
            r.totp = Zeroizing::new(js(l, "totp"));
            if let Some(u) = l.get("uris").and_then(Value::as_array) {
                r.urls = u.iter().map(|x| js(x, "uri")).collect();
            }
        }
        // Cards and identities: every value becomes a custom field.
        for (section, secret) in [
            ("card", &["number", "code"][..]),
            ("identity", &["ssn", "passportNumber", "licenseNumber"][..]),
        ] {
            if let Some(Value::Object(m)) = it.get(section) {
                for (k, val) in m {
                    if let Some(s) = val.as_str().filter(|s| !s.is_empty()) {
                        r.fields.push((
                            k.clone(),
                            secret.contains(&k.as_str()),
                            Zeroizing::new(s.to_string()),
                        ));
                    }
                }
            }
        }
        if let Some(f) = it.get("fields").and_then(Value::as_array) {
            for x in f {
                // Type 1 is hidden.
                let hidden = x.get("type").and_then(Value::as_u64) == Some(1);
                r.fields
                    .push((js(x, "name"), hidden, Zeroizing::new(js(x, "value"))));
            }
        }
        if let Some(a) = it.get("arg") {
            arg_extension(a, &mut r);
        }
        out.push(r);
    }
    Ok(out)
}

/// 1PUX: `export.data` holds `accounts[].vaults[].items[]`. Login fields carry a
/// `designation`; section fields carry a typed `value`, of which `concealed` is secret.
fn onepux(bytes: &[u8]) -> Result<Vec<Raw>, Error> {
    let v = json(bytes)?;
    let accounts = v
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or(Error::ImportFormat)?;
    let mut out = Vec::new();
    for a in accounts {
        for vault in a
            .get("vaults")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for it in vault
                .get("items")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let ov = it.get("overview").unwrap_or(&Value::Null);
                let d = it.get("details").unwrap_or(&Value::Null);
                let mut r = Raw {
                    title: js(ov, "title"),
                    notes: js(d, "notesPlain"),
                    ..Raw::default()
                };
                if let Some(t) = ov.get("tags").and_then(Value::as_array) {
                    r.tags = t
                        .iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect();
                }
                if js(it, "state") == "archived" {
                    r.tags.push("archived".into());
                }
                let url = js(ov, "url");
                if !url.is_empty() {
                    r.urls.push(url.clone());
                }
                for u in ov
                    .get("urls")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let x = js(u, "url");
                    if !x.is_empty() && x != url {
                        r.urls.push(x);
                    }
                }
                let pw = js(d, "password");
                if !pw.is_empty() {
                    r.password = Zeroizing::new(pw);
                }
                for f in d
                    .get("loginFields")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let value = js(f, "value");
                    match js(f, "designation").as_str() {
                        "username" => r.username = value,
                        "password" => r.password = Zeroizing::new(value),
                        _ if !value.is_empty() => {
                            let hidden = js(f, "fieldType") == "P";
                            r.fields
                                .push((js(f, "name"), hidden, Zeroizing::new(value)));
                        }
                        _ => {}
                    }
                }
                for s in d
                    .get("sections")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    for f in s
                        .get("fields")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                    {
                        let Some(Value::Object(m)) = f.get("value") else {
                            continue;
                        };
                        let name = js(f, "title");
                        for (kind, val) in m {
                            let text = match val {
                                Value::String(s) => s.clone(),
                                Value::Number(n) => n.to_string(),
                                Value::Object(o) => o
                                    .values()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(" "),
                                _ => continue,
                            };
                            if text.is_empty() {
                                continue;
                            }
                            match kind.as_str() {
                                "totp" if r.totp.is_empty() => r.totp = Zeroizing::new(text),
                                "url" => r.urls.push(text),
                                k => r.fields.push((
                                    name.clone(),
                                    k == "concealed" || k == "creditCardNumber",
                                    Zeroizing::new(text),
                                )),
                            }
                        }
                    }
                }
                out.push(r);
            }
        }
    }
    Ok(out)
}

/// A minimal ZIP reader for 1PUX: the central directory, stored or deflated entries, CRC-32
/// checked. ZIP64 and encryption are refused.
pub(crate) mod zip {
    use super::Error;
    use zeroize::Zeroizing;

    fn u16le(b: &[u8], at: usize) -> Result<usize, Error> {
        b.get(at..at + 2)
            .map(|x| u16::from_le_bytes([x[0], x[1]]) as usize)
            .ok_or(Error::ImportFormat)
    }

    fn u32le(b: &[u8], at: usize) -> Result<usize, Error> {
        b.get(at..at + 4)
            .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize)
            .ok_or(Error::ImportFormat)
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut table = [0u32; 256];
        for (i, e) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        let mut c = !0u32;
        for &b in data {
            c = table[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
        }
        !c
    }

    /// The contents of the entry named `name`, at most `limit` bytes uncompressed.
    pub(crate) fn extract(b: &[u8], name: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        // End of central directory: signature 0x06054b50 within the last 65,557 bytes.
        let start = b.len().saturating_sub(22 + 65_535);
        let eocd = (start..b.len().saturating_sub(21))
            .rev()
            .find(|&i| b[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
            .ok_or(Error::ImportFormat)?;
        let count = u16le(b, eocd + 10)?;
        let mut p = u32le(b, eocd + 16)?;
        for _ in 0..count {
            if u32le(b, p)? != 0x0201_4b50 {
                return Err(Error::ImportFormat);
            }
            let flags = u16le(b, p + 8)?;
            let method = u16le(b, p + 10)?;
            let crc = u32le(b, p + 16)? as u32;
            let csize = u32le(b, p + 20)?;
            let usize_ = u32le(b, p + 24)?;
            let (nlen, xlen, clen) = (u16le(b, p + 28)?, u16le(b, p + 30)?, u16le(b, p + 32)?);
            let local = u32le(b, p + 42)?;
            let entry = b.get(p + 46..p + 46 + nlen).ok_or(Error::ImportFormat)?;
            p += 46 + nlen + xlen + clen;
            if entry != name.as_bytes() {
                continue;
            }
            if flags & 1 != 0 || csize == 0xffff_ffff || usize_ == 0xffff_ffff || usize_ > limit {
                return Err(Error::ImportFormat);
            }
            if u32le(b, local)? != 0x0403_4b50 {
                return Err(Error::ImportFormat);
            }
            let data_at = local + 30 + u16le(b, local + 26)? + u16le(b, local + 28)?;
            let data = b.get(data_at..data_at + csize).ok_or(Error::ImportFormat)?;
            let out = Zeroizing::new(match method {
                0 => data.to_vec(),
                8 => miniz_oxide::inflate::decompress_to_vec_with_limit(data, limit)
                    .map_err(|_| Error::ImportFormat)?,
                _ => return Err(Error::ImportFormat),
            });
            if out.len() != usize_ || crc32(&out) != crc {
                return Err(Error::ImportFormat);
            }
            return Ok(out);
        }
        Err(Error::ImportFormat)
    }

    #[cfg(test)]
    pub(crate) fn stored(name: &str, data: &[u8]) -> Vec<u8> {
        let mut z = Vec::new();
        let crc = crc32(data).to_le_bytes();
        let n = name.len() as u16;
        let len = (data.len() as u32).to_le_bytes();
        z.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&crc);
        z.extend_from_slice(&len);
        z.extend_from_slice(&len);
        z.extend_from_slice(&n.to_le_bytes());
        z.extend_from_slice(&[0, 0]);
        z.extend_from_slice(name.as_bytes());
        z.extend_from_slice(data);
        let cd = z.len() as u32;
        z.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02, 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        z.extend_from_slice(&crc);
        z.extend_from_slice(&len);
        z.extend_from_slice(&len);
        z.extend_from_slice(&n.to_le_bytes());
        z.extend_from_slice(&[0; 12]);
        z.extend_from_slice(&0u32.to_le_bytes());
        z.extend_from_slice(name.as_bytes());
        let cdlen = (z.len() as u32 - cd).to_le_bytes();
        z.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 1, 0, 1, 0]);
        z.extend_from_slice(&cdlen);
        z.extend_from_slice(&cd.to_le_bytes());
        z.extend_from_slice(&[0, 0]);
        z
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(r: &ItemRecordV1) -> (&str, &str, Vec<&str>, bool) {
        match &r.body {
            ItemBody::Login {
                username,
                password,
                urls,
                totp,
            } => (
                username.as_str(),
                password.as_str(),
                urls.iter().map(|u| u.url.as_str()).collect(),
                totp.is_some(),
            ),
            _ => panic!("not a login"),
        }
    }

    #[test]
    fn csv_rfc4180() {
        let rows = csv(b"\xef\xbb\xbfa,b\r\n\"x, \"\"y\"\"\",\"line\nbreak\"\n").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(&*rows[1][0], "x, \"y\"");
        assert_eq!(&*rows[1][1], "line\nbreak");
        assert!(csv(b"\"open").is_err());
    }

    #[test]
    fn generic_and_1password_csv() {
        let f = b"Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes,PIN\n\
                  Bank,https://bank.example/login,ann,s3cret,otpauth://totp/Bank:ann?secret=JBSWY3DPEHPK3PXP,false,false,money,hello,1234\n\
                  ,,,,,,,,,\n";
        let (recs, s) = parse(f, ImportFormat::OnePasswordCsv).unwrap();
        assert_eq!((recs.len(), s.skipped), (1, 1));
        let (u, p, urls, has_totp) = login(&recs[0]);
        assert_eq!(
            (u, p, urls, has_totp),
            ("ann", "s3cret", vec!["https://bank.example/login"], true)
        );
        assert_eq!(recs[0].fields[0].kind, CustomFieldKind::Hidden);
        assert_eq!(recs[0].tags[0].as_str(), "money");
    }

    #[test]
    fn bitwarden() {
        let j = br#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[
            {"type":1,"name":"Mail","folderId":"f1","notes":null,"login":{"username":"bob","password":"pw","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://mail.example"}]},
             "fields":[{"name":"recovery","value":"abc","type":1},{"name":"plan","value":"pro","type":0}]},
            {"type":2,"name":"Wifi","notes":"key: 1234"},
            {"type":3,"name":"Visa","card":{"number":"4111","code":"123","brand":"Visa"}}]}"#;
        let (recs, s) = parse(j, ImportFormat::BitwardenJson).unwrap();
        assert_eq!((recs.len(), s.skipped), (3, 0));
        assert_eq!(login(&recs[0]).0, "bob");
        assert_eq!(recs[0].tags[0].as_str(), "Work");
        assert_eq!(recs[0].fields[0].kind, CustomFieldKind::Hidden);
        assert!(matches!(recs[1].body, ItemBody::Note));
        assert!(
            recs[2]
                .fields
                .iter()
                .any(|f| f.name.as_str() == "number" && f.kind == CustomFieldKind::Hidden)
        );
        assert!(
            parse(
                br#"{"encrypted":true,"items":[]}"#,
                ImportFormat::BitwardenJson
            )
            .is_err()
        );
        let c = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                  ,,login,Shop,,\"pin: 99\",0,\"https://a.example,https://b.example\",carol,pw2,\n";
        let (recs, _) = parse(c, ImportFormat::BitwardenCsv).unwrap();
        assert_eq!(login(&recs[0]).2.len(), 2);
        assert_eq!(recs[0].fields[0].kind, CustomFieldKind::Hidden);
    }

    /// Only Arg writes the item with the device names.
    #[test]
    fn a_file_names_no_devices() {
        let j = br#"{"encrypted":false,"folders":[{"id":"f1","name":" arg:device-names "}],"items":[
            {"type":2,"name":"Device names","folderId":"f1","notes":"",
             "fields":[{"name":"01010101010101010101010101010101","value":"My laptop","type":0}]}]}"#;
        let (recs, s) = parse(j, ImportFormat::BitwardenJson).unwrap();
        assert_eq!((recs.len(), s.changed), (1, 1));
        assert!(recs[0].tags.is_empty() && !names::is_names(&recs[0]));
    }

    #[test]
    fn onepassword_1pux() {
        let data = br#"{"accounts":[{"vaults":[{"items":[{"state":"active","overview":{"title":"Git","url":"https://git.example","tags":["dev"]},
            "details":{"loginFields":[{"value":"dan","designation":"username"},{"value":"pw3","designation":"password"}],"notesPlain":"n",
            "sections":[{"fields":[{"title":"one-time","value":{"totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"}},{"title":"api key","value":{"concealed":"k"}}]}]}}]}]}]}"#;
        let z = zip::stored("export.data", data);
        let (recs, _) = parse(&z, ImportFormat::OnePassword1pux).unwrap();
        let (u, p, urls, has_totp) = login(&recs[0]);
        assert_eq!(
            (u, p, urls, has_totp),
            ("dan", "pw3", vec!["https://git.example"], true)
        );
        assert_eq!(recs[0].fields[0].kind, CustomFieldKind::Hidden);
        let mut bad = z.clone();
        let at = bad.len() / 3;
        bad[at] ^= 1;
        assert!(parse(&bad, ImportFormat::OnePassword1pux).is_err());
    }

    #[test]
    fn oversized_records_fit() {
        let mut f = String::from("title,notes\nbig,");
        f.push_str(&"x".repeat(40_000));
        f.push('\n');
        let (recs, s) = parse(f.as_bytes(), ImportFormat::GenericCsv).unwrap();
        assert_eq!(s.changed, 1);
        assert!(crate::items::encode(&recs[0]).len() <= RECORD_MAX as usize);
    }

    #[test]
    fn nul_characters_are_removed() {
        let f = b"title,username,password\na\0b,u\0,p\0w\n";
        let (recs, s) = parse(f, ImportFormat::GenericCsv).unwrap();
        assert_eq!(s.changed, 1);
        assert_eq!(recs[0].title.as_str(), "ab");
        assert_eq!(login(&recs[0]).0, "u");
        assert_eq!(login(&recs[0]).1, "pw");
    }

    #[test]
    fn a_record_too_large_without_notes_is_skipped() {
        // 32 URLs of 2,000 bytes plus a long title, username and password exceed RECORD_MAX
        // with no notes or custom fields left to remove.
        let uris: Vec<String> = (0..32)
            .map(|i| format!(r#"{{"uri":"https://{i}.example/{}"}}"#, "x".repeat(1980)))
            .collect();
        let f = format!(
            r#"{{"items":[{{"type":1,"name":"{}","login":{{"username":"{}","password":"{}","uris":[{}]}}}}]}}"#,
            "t".repeat(1024),
            "u".repeat(1024),
            "p".repeat(1024),
            uris.join(",")
        );
        let (recs, s) = parse(f.as_bytes(), ImportFormat::BitwardenJson).unwrap();
        assert!(recs.is_empty());
        assert_eq!(s.skipped, 1);
    }
}
