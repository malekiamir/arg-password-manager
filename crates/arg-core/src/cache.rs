//! The encrypted local cache: spec 05 sections 2.10 and 3.13, as DECISIONS.md M-08 changes
//! them. One plain SQLite database per (user, device) holds `(table, key) → value`. Every value
//! is sealed with XChaCha20-Poly1305 under the cache key `CK`, label `arg/S1/aead/cache-record`,
//! context `Encode(CacheRecordContext)`, so a value cannot be moved to another key, table or
//! device. Keys are not secret: log kinds and ids, sequence numbers, counters and statement
//! hashes, all of which the server holds too.
//!
//! `CK` is random and reaches the core only through `CacheKeyFile`: an AEAD layer under `AWK_n`
//! sealed by HPKE to this device's chip-held `DK_enc` (05 section 2.10). A copied database and
//! key file therefore open only on this chip, and only with the account key.
//!
//! Not protected: a local attacker with write access can delete rows or put back older values
//! of a row from a copy of the same database (SQLCipher's page MACs have the same limit).

use std::path::{Path, PathBuf};

use arg_crypto::{Secret, reg};
use arg_proto::codec::{Decode, Encode};
use arg_proto::types::{AeadBox, Id};
use arg_proto::vault::{CacheKeyFile, CacheKeyFormat, CacheKeyRef};
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::{
    AccountKey, Device, aead_open_32, aead_seal, ctx_cache_key, ctx_cache_key_to_device, hpke_seal,
};
use crate::profile::write_atomic;

/// Tables. Keys within a table sort as the protocol orders them (big-endian numbers).
pub(crate) mod table {
    /// Small values by name.
    pub const META: u16 = 0x0001;
    /// Accepted statements: `StatementHash` → exact statement bytes.
    pub const STATEMENT: u16 = 0x0002;
    /// Log positions: `log_kind || log_id || seq` → `StatementHash`.
    pub const LOG: u16 = 0x0003;
    /// The own-signature record: `counter` → `StatementHash` of what this device signed.
    pub const OWN_SIGNATURE: u16 = 0x0004;
    /// Item blobs by `CiphertextHash` (05 section 3.13: blobs within retention).
    pub const BLOB: u16 = 0x0005;
    /// Queued writes (05 section 3.8) by a rising `u64`.
    pub const QUEUE: u16 = 0x0006;
    /// Held logs (03 section 3.4): `log_kind || log_id` → the position and two times.
    pub const HELD: u16 = 0x0007;
    /// Conflict marks the user dismissed (05 section 3.7): item id → the version marked.
    pub const SEEN_CONFLICT: u16 = 0x0008;
    /// Connected browsers (08 section 2.8): pairing id → its record (`browsers`).
    pub const PAIRING: u16 = 0x0009;
    /// What each of them did, for the limits of 08 section 3.8: pairing id → its counts.
    pub const PAIRING_COUNTS: u16 = 0x000A;
    /// The list of fills (08 section 3.8, rule 3), in one row, so that no item id shows.
    pub const FILLS: u16 = 0x000B;
    /// What the own device list names by hash (`chain`): generation → `AccountKeyWraps`.
    pub const ACCOUNT_KEY_WRAPS: u16 = 0x000C;
}

/// A row to write: table, key, plaintext value (sealed by [`Cache::put_all`]).
pub(crate) type Row<V = Vec<u8>> = (u16, Vec<u8>, V);

/// A row read back: key and opened value.
pub(crate) type Opened = (Vec<u8>, Zeroizing<Vec<u8>>);

/// `META` key of the next signer counter (00 section 7.5).
pub(crate) const META_NEXT_COUNTER: &[u8] = b"next-counter";

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS records (
    tbl INTEGER NOT NULL,
    k BLOB NOT NULL,
    v BLOB NOT NULL,
    PRIMARY KEY (tbl, k)
) WITHOUT ROWID";

/// The cache of one (user, device), open.
pub(crate) struct Cache {
    conn: Connection,
    ck: Secret<32>,
    reference: CacheKeyRef,
}

/// Why opening failed.
pub(crate) enum OpenError {
    /// No key file or database: there is nothing to open.
    Missing,
    /// The key file did not open (05 section 3.13, Opening, step 2): rebuild from the server.
    Unreadable,
    /// The chip or the file system failed; retrying may work. Nothing is rebuilt.
    Failed(Error),
    /// The key file is sealed under a newer generation than the one opened: this device has
    /// seen a newer device list than the one served. Nothing is rebuilt, since a rebuild
    /// would drop the pins (00 section 8.3).
    Newer,
}

fn paths(dir: &Path) -> (PathBuf, PathBuf) {
    (dir.join("cache.sqlite"), dir.join("cache.key"))
}

fn configure(conn: &Connection) -> Result<(), Error> {
    // 05 section 3.13, items 3 and 4: transient files in memory, freed pages overwritten.
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.execute_batch(SCHEMA)?;
    Ok(())
}

/// Deletes the database, its journal and the key file (05 section 3.13, wipe steps 2 and 4).
pub(crate) fn delete(dir: &Path) {
    let (db, key) = paths(dir);
    for p in [
        key,
        db.with_extension("sqlite-journal"),
        db.with_extension("sqlite-wal"),
        db.with_extension("sqlite-shm"),
        db,
    ] {
        let _ = std::fs::remove_file(p);
    }
}

impl Cache {
    /// `CK`, for the lock scan's hook only.
    #[cfg(feature = "lock-scan")]
    pub fn scan_key(&self) -> &[u8; 32] {
        self.ck.expose()
    }

    /// A new cache without a key file.
    #[cfg(test)]
    pub fn for_tests(dir: &Path) -> Self {
        let conn = Connection::open(paths(dir).0).expect("a database");
        configure(&conn).expect("a schema");
        Self {
            conn,
            ck: Secret::random().expect("a key"),
            reference: CacheKeyRef {
                user_id: Id::new([1; 16]).expect("an id"),
                device_id: Id::new([2; 16]).expect("an id"),
            },
        }
    }

    /// Creates a new cache with a fresh `CK`, replacing any old one.
    pub fn create(dir: &Path, device: &Device, ak: &AccountKey) -> Result<Self, Error> {
        delete(dir);
        let (db, key_path) = paths(dir);
        let reference = CacheKeyRef {
            user_id: ak.user,
            device_id: device.device_id,
        };
        let ck = Secret::<32>::random()?;
        let file = seal_key_file(
            &reference,
            &ck,
            ak,
            device.enc.public_key(),
            device.enc_ref(&ak.user),
        )?;
        write_atomic(&key_path, &file.to_bytes())?;
        let conn = Connection::open(db)?;
        configure(&conn)?;
        Ok(Self {
            conn,
            ck,
            reference,
        })
    }

    /// Opens the cache (05 section 3.13, Opening, steps 1 to 3). A key file under an older
    /// generation `g` opens under `older(g)`, which walks the chain (01 section 3.3), and is
    /// sealed again under the current one. If the server withholds a link, `older` has to say
    /// `Failed`: `Unreadable` would rebuild the cache, so the server could make this device
    /// forget its pins and its queued writes.
    pub fn open(
        dir: &Path,
        device: &Device,
        ak: &AccountKey,
        older: impl FnOnce(u32) -> Result<AccountKey, OpenError>,
    ) -> Result<Self, OpenError> {
        let (db, key_path) = paths(dir);
        let bytes = match std::fs::read(&key_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(OpenError::Missing),
            Err(_) => return Err(OpenError::Failed(Error::Storage)),
        };
        if !db.exists() {
            return Err(OpenError::Missing);
        }
        let unreadable = |_: Error| OpenError::Unreadable;
        let reference = CacheKeyRef {
            user_id: ak.user,
            device_id: device.device_id,
        };
        let generation = CacheKeyFile::from_bytes(&bytes)
            .map_err(|_| OpenError::Unreadable)?
            .generation;
        let older = match generation {
            g if g == ak.generation.get() => None,
            g if g > ak.generation.get() => return Err(OpenError::Newer),
            g => Some(older(g)?),
        };
        let ck = open_key_file(
            &bytes,
            &reference,
            older.as_ref().unwrap_or(ak),
            device.enc_ref(&ak.user),
            |label, ctx, b| device.hpke_open(label, ctx, b),
        )
        .map_err(|e| match e {
            Error::Platform(_) | Error::Internal => OpenError::Failed(e),
            e => unreadable(e),
        })?;
        if older.is_some() {
            Self::reseal(&key_path, &reference, &ck, device, ak).map_err(OpenError::Failed)?;
        }
        let conn = Connection::open(db).map_err(|_| OpenError::Failed(Error::Storage))?;
        configure(&conn).map_err(OpenError::Failed)?;
        Ok(Self {
            conn,
            ck,
            reference,
        })
    }

    /// A second connection to the same database, for the fill channel, which must not wait for
    /// the core (`gate`). The two wait for each other's transactions, which are short.
    pub fn again(&self, dir: &Path) -> Result<Self, Error> {
        let conn = Connection::open(paths(dir).0)?;
        configure(&conn)?;
        Ok(Self {
            conn,
            ck: self.ck.clone(),
            reference: self.reference.clone(),
        })
    }

    /// Seals `CK` under the current generation (05 section 2.10), replacing the key file.
    fn reseal(
        key_path: &Path,
        reference: &CacheKeyRef,
        ck: &Secret<32>,
        device: &Device,
        ak: &AccountKey,
    ) -> Result<(), Error> {
        let file = seal_key_file(
            reference,
            ck,
            ak,
            device.enc.public_key(),
            device.enc_ref(&ak.user),
        )?;
        write_atomic(key_path, &file.to_bytes())
    }

    /// After a new generation: the key file follows it (05 section 2.10).
    pub fn rekey(&self, dir: &Path, device: &Device, ak: &AccountKey) -> Result<(), Error> {
        let (_, key_path) = paths(dir);
        Self::reseal(&key_path, &self.reference, &self.ck, device, ak)
    }

    fn context(&self, tbl: u16, key: &[u8]) -> Vec<u8> {
        let mut ctx = self.reference.to_bytes();
        tbl.encode(&mut ctx);
        (key.len() as u32).encode(&mut ctx);
        ctx.extend_from_slice(key);
        ctx
    }

    fn seal(&self, tbl: u16, key: &[u8], value: &[u8]) -> Result<Vec<u8>, Error> {
        let b = arg_crypto::aead::seal(
            reg::AEAD_CACHE_RECORD,
            &self.ck,
            &self.context(tbl, key),
            value,
        )?;
        let mut out = b.nonce.to_vec();
        out.extend_from_slice(&b.ciphertext);
        Ok(out)
    }

    fn open_value(&self, tbl: u16, key: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if sealed.len() < arg_crypto::aead::NONCE_LEN + arg_crypto::aead::TAG_LEN {
            return Err(Error::Storage);
        }
        let (nonce, ct) = sealed.split_at(arg_crypto::aead::NONCE_LEN);
        let b = arg_crypto::aead::AeadBox {
            nonce: nonce.try_into().map_err(|_| Error::Storage)?,
            ciphertext: ct.to_vec(),
        };
        arg_crypto::aead::open(
            reg::AEAD_CACHE_RECORD,
            &self.ck,
            &self.context(tbl, key),
            &b,
        )
        .map_err(|_| Error::Storage)
    }

    /// One value.
    pub fn get(&self, tbl: u16, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        let v: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT v FROM records WHERE tbl = ?1 AND k = ?2",
                params![tbl, key],
                |r| r.get(0),
            )
            .optional()?;
        v.map(|v| self.open_value(tbl, key, &v)).transpose()
    }

    /// Every row of a table, in key order.
    pub fn scan(&self, tbl: u16) -> Result<Vec<Opened>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT k, v FROM records WHERE tbl = ?1 ORDER BY k")?;
        let rows = stmt.query_map(params![tbl], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (k, v) = row?;
            let v = self.open_value(tbl, &k, &v)?;
            out.push((k, v));
        }
        Ok(out)
    }

    /// Writes rows in one transaction (00 section 7.4, step 11: one atomic commit).
    pub fn put_all<V: AsRef<[u8]>>(&mut self, rows: &[Row<V>]) -> Result<(), Error> {
        let sealed = rows
            .iter()
            .map(|(t, k, v)| Ok((*t, k.clone(), self.seal(*t, k, v.as_ref())?)))
            .collect::<Result<Vec<Row>, Error>>()?;
        let tx = self.conn.transaction()?;
        for (t, k, v) in sealed {
            tx.execute(
                "INSERT OR REPLACE INTO records (tbl, k, v) VALUES (?1, ?2, ?3)",
                params![t, k, v],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Deletes rows of `tbl` in one transaction.
    pub fn delete_all(&mut self, tbl: u16, keys: &[Vec<u8>]) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        for k in keys {
            tx.execute(
                "DELETE FROM records WHERE tbl = ?1 AND k = ?2",
                params![tbl, k],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The next signer counter, if one was stored.
    pub fn next_counter(&self) -> Result<Option<u64>, Error> {
        match self.get(table::META, META_NEXT_COUNTER)? {
            Some(v) => Ok(Some(u64::from_be_bytes(
                v[..].try_into().map_err(|_| Error::Storage)?,
            ))),
            None => Ok(None),
        }
    }
}

/// `CacheKeyFile` (05 section 2.10) for `CK`: the inner box under `AWK_n`, sealed to `DK_enc`.
pub(crate) fn seal_key_file(
    reference: &CacheKeyRef,
    ck: &Secret<32>,
    ak: &AccountKey,
    enc_pk: &arg_proto::types::PublicKey,
    enc_ref: arg_proto::keys::DeviceKeyRef,
) -> Result<CacheKeyFile, Error> {
    let inner: AeadBox<48> = aead_seal(
        reg::AEAD_CACHE_KEY,
        &ak.awk()?,
        &ctx_cache_key(reference, &ak.reference()),
        ck.expose(),
    )?;
    let outer = hpke_seal(
        reg::HPKE_CACHE_KEY_TO_DEVICE,
        enc_pk,
        &ctx_cache_key_to_device(reference, enc_ref),
        &inner.to_bytes(),
    )?;
    Ok(CacheKeyFile {
        format: CacheKeyFormat::V1,
        r#ref: reference.clone(),
        generation: ak.generation.get(),
        outer,
    })
}

/// 05 section 3.13, "Opening", steps 1 and 2: checks the file's format, reference and
/// generation (`WrongRecipient`), opens the outer box with `hpke_open` and the inner box with
/// `AWK_n`; returns `CK`.
pub(crate) fn open_key_file(
    bytes: &[u8],
    reference: &CacheKeyRef,
    ak: &AccountKey,
    enc_ref: arg_proto::keys::DeviceKeyRef,
    hpke_open: impl FnOnce(
        arg_crypto::label::HpkeLabel,
        &arg_proto::keys::WrapContext,
        &arg_proto::types::HpkeBox<92>,
    ) -> Result<Zeroizing<Vec<u8>>, Error>,
) -> Result<Secret<32>, Error> {
    let file = CacheKeyFile::from_bytes(bytes)?;
    // The caller passes the account key of the file's generation (01 section 3.3).
    if file.r#ref != *reference || file.generation != ak.generation.get() {
        return Err(Error::Protocol(arg_proto::Error::WrongRecipient));
    }
    let inner = hpke_open(
        reg::HPKE_CACHE_KEY_TO_DEVICE,
        &ctx_cache_key_to_device(reference, enc_ref),
        &file.outer,
    )?;
    let inner = AeadBox::<48>::from_bytes(&inner)?;
    if inner.ciphertext.len() != 48 {
        return Err(Error::Protocol(arg_proto::Error::Malformed));
    }
    aead_open_32(
        reg::AEAD_CACHE_KEY,
        &ak.awk()?,
        &ctx_cache_key(reference, &ak.reference()),
        &inner,
    )
}

/// Key of a [`table::LOG`] row.
pub(crate) fn log_key(kind: u16, log_id: &Id, seq: u64) -> Vec<u8> {
    let mut k = kind.to_be_bytes().to_vec();
    k.extend_from_slice(log_id.as_bytes());
    k.extend_from_slice(&seq.to_be_bytes());
    k
}
