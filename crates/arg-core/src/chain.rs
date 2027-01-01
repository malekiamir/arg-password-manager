//! The wraps that the user's own device list names by hash (01 section 2.6; 03 section 2.2).
//! The server serves them apart from the list, in a `full` session, and this device keeps them
//! in its cache. Only the chain wraps matter here: the recovery wrap opens with the kit alone.
//!
//! The server can leave one out or send another. Neither ever opens: a wrap counts only if its
//! hash is the one in the record. What is missing is asked for again at the next unlock, and
//! stops only what needs it.

use std::collections::BTreeMap;

use arg_proto::keys::AccountKeyWraps;
use arg_proto::logs::DeviceList;
use arg_proto::transport::AccountKeyWrapsList;
use arg_proto::{Decode, Encode};

use crate::Error;
use crate::cache::{Cache, table};
use crate::session::Session;
use crate::transport::{Api, decode};

/// The chain wraps held, by generation.
#[derive(Clone, Default)]
pub(crate) struct KeyChain(BTreeMap<u32, AccountKeyWraps>);

impl KeyChain {
    /// What the cache holds for the generations of `list`.
    pub fn load(cache: &Cache, list: &DeviceList) -> Result<Self, Error> {
        let mut out = Self::default();
        for (_, v) in cache.scan(table::ACCOUNT_KEY_WRAPS)? {
            out.take(
                list,
                AccountKeyWraps::from_bytes(&v).map_err(|_| Error::Storage)?,
            );
        }
        Ok(out)
    }

    /// The wraps of generation `j`. `BlobMissing` if the server has not sent them.
    pub fn get(&self, j: u32) -> Result<&AccountKeyWraps, Error> {
        self.0
            .get(&j)
            .ok_or(Error::Protocol(arg_proto::Error::BlobMissing))
    }

    /// Keeps `w` if it is what the record of its generation names.
    pub fn take(&mut self, list: &DeviceList, w: AccountKeyWraps) {
        let g = w.generation.get();
        if list.generation(g).is_some_and(|r| w.check(r).is_ok()) {
            self.0.insert(g, w);
        }
    }

    /// The first generation above 1 whose wraps are missing: generation 1 links to nothing.
    fn first_missing(&self, list: &DeviceList) -> Option<u32> {
        (2..=list.current().generation.get()).find(|g| !self.0.contains_key(g))
    }

    /// Asks the server for what is missing, if anything is.
    pub fn complete(
        &mut self,
        session: &mut Session,
        api: &Api<'_>,
        list: &DeviceList,
    ) -> Result<(), Error> {
        let Some(missing) = self.first_missing(list) else {
            return Ok(());
        };
        let path = format!("/v1/account/wraps?after={}", missing - 1);
        let l: AccountKeyWrapsList = decode(&session.call(api, "GET", &path, Vec::new())?)?;
        for w in l.wraps.into_vec() {
            self.take(list, w);
        }
        Ok(())
    }

    /// Adds what `other` holds. Returns how many that were.
    pub fn merge(&mut self, other: Self) -> usize {
        let n = other.len();
        self.0.extend(other.0);
        n
    }

    /// How many generations' wraps are held.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Writes what is held to the cache.
    pub fn store(&self, cache: &mut Cache) -> Result<(), Error> {
        let rows: Vec<_> = self
            .0
            .iter()
            .map(|(g, w)| {
                (
                    table::ACCOUNT_KEY_WRAPS,
                    g.to_be_bytes().to_vec(),
                    w.to_bytes(),
                )
            })
            .collect();
        cache.put_all(&rows)
    }
}

#[cfg(any(test, feature = "vectors"))]
impl KeyChain {
    /// The chain as given, whatever a list says.
    pub fn unchecked(wraps: impl IntoIterator<Item = AccountKeyWraps>) -> Self {
        Self(wraps.into_iter().map(|w| (w.generation.get(), w)).collect())
    }
}
