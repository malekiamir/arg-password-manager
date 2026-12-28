//! The names that the user gave their devices (05 section 2.2, rule 8). They are in one item of
//! the personal vault, so only the user's own devices read them, and that item is shown nowhere.
//!
//! A name is for the eye only: whoever controls one of the user's devices can give any name to
//! any device. So Arg shows it next to the device's own id, never in its place.

use std::collections::BTreeMap;

use arg_proto::Decode;
use arg_proto::types::{Id, List, Set, Text};
use arg_proto::vault::{CustomField, CustomFieldKind, ItemBody, ItemRecordV1, VaultEntryType};

use crate::vault::{Env, Vault};
use crate::{Error, items};

/// Marks the item. No other item may carry it.
pub(crate) const TAG: &str = "arg:device-names";
/// Characters in a name.
const LONGEST: usize = 64;
/// Names in the item: the custom fields that an item has room for.
const MOST: usize = 64;

/// Device and name. An empty name means that the user took it back.
pub(crate) type Names = BTreeMap<Id, String>;

/// A name as the user typed it, without the spaces around it. An empty one takes a name back.
pub(crate) fn check(name: &str) -> Result<&str, Error> {
    let name = name.trim();
    if name.chars().count() <= LONGEST && !name.chars().any(char::is_control) {
        Ok(name)
    } else {
        Err(Error::InvalidInput)
    }
}

/// The names that `r` holds, or `None` if it is an ordinary item. An item with the tag but of
/// another form is ordinary, so that nothing else can hide behind the tag.
pub(crate) fn read(r: &ItemRecordV1) -> Option<Names> {
    let is_ours = matches!(r.body, ItemBody::Note) && r.tags.iter().any(|t| t.as_str() == TAG);
    if !is_ours {
        return None;
    }
    let mut names = Names::new();
    for f in r.fields.iter() {
        let device = items::parse_id(f.name.as_str()).ok()?;
        let name = check(f.value.as_str()).ok()?;
        if f.kind != CustomFieldKind::Text || names.insert(device, name.into()).is_some() {
            return None;
        }
    }
    Some(names)
}

/// Whether `r` is the item with the names, which no list shows.
pub(crate) fn is_names(r: &ItemRecordV1) -> bool {
    read(r).is_some()
}

pub(crate) fn record(names: &Names) -> Result<ItemRecordV1, Error> {
    fn text<const N: u32>(s: &str) -> Result<Text<N>, Error> {
        Text::new(s.into()).map_err(|_| Error::InvalidInput)
    }
    let fields = names.iter().map(|(device, name)| {
        Ok(CustomField {
            name: text(&device.to_string())?,
            kind: CustomFieldKind::Text,
            value: text(name)?,
        })
    });
    let fields: Vec<_> = fields.collect::<Result<_, Error>>()?;
    Ok(ItemRecordV1 {
        title: text("Device names")?,
        body: ItemBody::Note,
        notes: text("Arg keeps the names of your devices here.")?,
        tags: Set::new(vec![text(TAG)?]).map_err(|_| Error::Internal)?,
        fields: List::new(fields).map_err(|_| Error::InvalidInput)?,
        moved_from: None,
    })
}

/// The items with names, the one that changed last at the end. There are several only if two
/// devices each gave the first name before they heard of each other.
fn holders(vault: &Vault) -> Vec<(Id, Names)> {
    let mut all: Vec<_> = vault
        .shown()
        .filter_map(|(id, r)| {
            let names = read(&ItemRecordV1::from_bytes(r).ok()?)?;
            // Not on the server yet: newer than anything there.
            let changed = match vault.state.items.get(id) {
                Some(i) if vault.view_version(id) == i.current_version => {
                    i.newest_content().created_at
                }
                _ => u64::MAX,
            };
            Some((changed, *id, names))
        })
        .collect();
    all.sort_by_key(|(changed, id, _)| (*changed, *id));
    all.into_iter().map(|(_, id, names)| (id, names)).collect()
}

fn together(holders: &[(Id, Names)]) -> Names {
    // The later one wins.
    holders.iter().flat_map(|(_, n)| n.clone()).collect()
}

/// The devices that have a name.
pub(crate) fn all(vault: &Vault) -> Names {
    let mut names = together(&holders(vault));
    names.retain(|_, n| !n.is_empty());
    names
}

/// Gives `device` a name that [`check`] let through. `devices`: all that the user ever had, and
/// whether they are active. The names of removed ones stay, for the notices, while there is room.
pub(crate) fn give(
    env: &mut Env<'_>,
    vault: &mut Vault,
    device: Id,
    name: &str,
    devices: &BTreeMap<Id, bool>,
) -> Result<(), Error> {
    let holders = holders(vault);
    let mut names = together(&holders);
    names.insert(device, name.into());
    names.retain(|id, _| devices.contains_key(id));
    for removed in devices.iter().filter(|(_, active)| !**active) {
        if names.len() > MOST {
            names.remove(removed.0);
        }
    }
    let record = items::encode(&record(&names)?);
    let (item, kind, base) = match holders.last() {
        Some((id, _)) => (*id, VaultEntryType::UpdateItem, vault.view_version(id)),
        None => (crate::rng::id()?, VaultEntryType::CreateItem, 0),
    };
    vault.write(env, item, kind, base, Some(&record))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Id {
        Id::new([n; 16]).unwrap()
    }

    #[test]
    fn names_are_short_and_on_one_line() {
        assert_eq!(check("  My laptop "), Ok("My laptop"));
        assert_eq!(check(" "), Ok(""));
        assert_eq!(check(&"é".repeat(64)).map(str::len), Ok(128));
        for bad in [&"é".repeat(65), "a\nb", "a\u{7}b", "a\0b"] {
            assert_eq!(check(bad), Err(Error::InvalidInput), "{bad:?}");
        }
    }

    /// Only an item of exactly this form is taken for the names and hidden.
    #[test]
    fn nothing_else_hides_behind_the_tag() {
        let names = Names::from([(id(1), "Laptop".into()), (id(2), String::new())]);
        let r = record(&names).unwrap();
        assert_eq!(read(&r), Some(names));

        type Change = fn(&mut ItemRecordV1);
        let changes: [Change; 6] = [
            |r| r.tags = Set::default(),
            |r| r.tags = Set::new(vec![Text::new("arg:device-name".into()).unwrap()]).unwrap(),
            |r| {
                r.body = ItemBody::Login {
                    username: Text::default(),
                    password: Default::default(),
                    urls: List::default(),
                    totp: None,
                }
            },
            |r| {
                let mut f = r.fields.clone().into_vec();
                f[0].name = Text::new("PIN".into()).unwrap();
                r.fields = List::new(f).unwrap();
            },
            |r| {
                let mut f = r.fields.clone().into_vec();
                f[0].kind = CustomFieldKind::Hidden;
                r.fields = List::new(f).unwrap();
            },
            |r| {
                let mut f = r.fields.clone().into_vec();
                f[1].name = f[0].name.clone();
                r.fields = List::new(f).unwrap();
            },
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut other = r.clone();
            change(&mut other);
            assert!(!is_names(&other), "{i}");
        }
    }
}
