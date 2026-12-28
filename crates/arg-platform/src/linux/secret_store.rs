//! Secret Service over the D-Bus session bus (`0x0103`, tier C, 07 section 3.11), through the
//! `secret-service` crate's blocking API with an encrypted transfer session
//! (`dh-ietf1024-sha256-aes128-cbc-pkcs7`, never "plain"). Each device key is one item holding
//! its 32-byte P-256 scalar, created in the default collection with the attribute `arg-key` =
//! the key's name (`arg-<device_id hex>-<sig|enc>`, 07 section 3.1). Gnome Keyring and KWallet
//! implement the service.
//!
//! The store stops a reader of the disk while the collection is locked [unverified], not a
//! process in the session while it is unlocked (07 section 3.11). The DH transfer session keeps
//! the scalar off the bus in clear; any process on the bus can still ask for the item.
//!
//! Failure classes (07 section 3.18): an item that is missing while every collection is
//! unlocked, or that does not hold exactly 32 bytes, is [`Error::KeyUnavailable`]; everything
//! else is [`Error::ChipUnavailable`]: no session bus, no Secret Service, D-Bus errors, a
//! locked collection or item, and a dismissed prompt. This code never asks the service to unlock
//! anything, so it never waits for a password dialog; the user unlocks the keyring and the core
//! retries.

use std::collections::HashMap;

use ::secret_service::EncryptionType;
use ::secret_service::blocking::SecretService;
use arg_crypto::Secret;
use zeroize::Zeroizing;

use crate::keystore::SecretStore;
use crate::{Error, KeyStorage};

/// The item attribute that names a key.
const ATTRIBUTE: &str = "arg-key";
/// The MIME type of the stored scalar.
const CONTENT_TYPE: &str = "application/octet-stream";

/// Not proof of loss (07 section 3.18).
fn temporary(_: ::secret_service::Error) -> Error {
    Error::ChipUnavailable
}

/// Connects to the session bus and opens an encrypted session with the Secret Service.
pub(super) fn connect<'a>() -> Result<SecretService<'a>, Error> {
    SecretService::connect(EncryptionType::Dh).map_err(temporary)
}

/// True if the Secret Service answers and has a default collection, where `put` creates items.
pub(super) fn reachable() -> bool {
    connect().is_ok_and(|service| service.get_default_collection().is_ok())
}

fn attributes(name: &str) -> HashMap<&str, &str> {
    HashMap::from([(ATTRIBUTE, name)])
}

/// After a search that found nothing: [`Error::ChipUnavailable`] if any collection is locked.
/// Some services may not search locked collections [unverified per service], so an item is
/// proven missing only while every collection is unlocked.
fn all_unlocked(service: &SecretService<'_>) -> Result<(), Error> {
    for collection in service.get_all_collections().map_err(temporary)? {
        if collection.is_locked().map_err(temporary)? {
            return Err(Error::ChipUnavailable);
        }
    }
    Ok(())
}

/// The Secret Service store. Holds nothing: each call connects anew, so a restarted session bus
/// or keyring daemon costs nothing.
pub(crate) struct SecretServiceStore;

impl SecretStore for SecretServiceStore {
    fn storage(&self) -> KeyStorage {
        KeyStorage::SecretService
    }

    fn put(&self, name: &str, secret: &Secret<32>) -> Result<(), Error> {
        let service = connect()?;
        // Names are unique per device; an existing item is an error, as in `MemoryStore`.
        let found = service.search_items(attributes(name)).map_err(temporary)?;
        if !found.unlocked.is_empty() || !found.locked.is_empty() {
            return Err(Error::ChipUnavailable);
        }
        let collection = service.get_default_collection().map_err(temporary)?;
        if collection.is_locked().map_err(temporary)? {
            return Err(Error::ChipUnavailable);
        }
        collection
            .create_item(
                &format!("Arg device key {name}"),
                attributes(name),
                secret.expose(),
                false,
                CONTENT_TYPE,
            )
            .map_err(temporary)?;
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Secret<32>, Error> {
        let service = connect()?;
        // Searched in every collection, not only the default one: the user may have made another
        // collection the default since the item was created.
        let found = service.search_items(attributes(name)).map_err(temporary)?;
        if !found.locked.is_empty() {
            return Err(Error::ChipUnavailable);
        }
        match found.unlocked.as_slice() {
            [] => {
                all_unlocked(&service)?;
                Err(Error::KeyUnavailable)
            }
            [item] => {
                let value = Zeroizing::new(item.get_secret().map_err(temporary)?);
                // Not 32 bytes: the item was altered, and the key it held is gone.
                Secret::from_slice(&value).map_err(|_| Error::KeyUnavailable)
            }
            // Two items with the attribute (any process in the session can add one): neither is
            // proof of anything, and picking one would be arbitrary.
            _ => Err(Error::ChipUnavailable),
        }
    }

    fn delete(&self, name: &str) -> Result<(), Error> {
        let service = connect()?;
        let found = service.search_items(attributes(name)).map_err(temporary)?;
        if found.unlocked.is_empty() && found.locked.is_empty() {
            // Already gone is not an error, once a locked collection cannot be hiding it.
            return all_unlocked(&service);
        }
        // A locked item refuses deletion (`Error::Locked`): temporary.
        for item in found.unlocked.iter().chain(&found.locked) {
            item.delete().map_err(temporary)?;
        }
        Ok(())
    }
}
