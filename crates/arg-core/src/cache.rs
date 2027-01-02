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
use arg_proto::registry::LogKind;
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
    /// Item blobs (05 section 3.13: blobs within retention): `vault_id || CiphertextHash`.
    pub const BLOB: u16 = 0x0005;
    /// Queued writes (05 section 3.8): `vault_id ||` a rising `u64`.
    pub const QUEUE: u16 = 0x0006;
    /// Held logs (03 section 3.4): `log_kind || log_id` → the position and two times.
    pub const HELD: u16 = 0x0007;
    /// Conflict marks the user dismissed (05 section 3.7): `vault_id || item_id` → the version
    /// marked.
    pub const SEEN_CONFLICT: u16 = 0x0008;
    /// Connected browsers (08 section 2.8): pairing id → its record (`browsers`).
    pub const PAIRING: u16 = 0x0009;
    /// What each of them did, for the limits of 08 section 3.8: pairing id → its counts.
    pub const PAIRING_COUNTS: u16 = 0x000A;
    /// The list of fills (08 section 3.8, rule 3), in one row, so that no item id shows.
    pub const FILLS: u16 = 0x000B;
    /// What the own device list names by hash (`chain`): generation → `AccountKeyWraps`.
    pub const ACCOUNT_KEY_WRAPS: u16 = 0x000C;
    /// The vaults whose logs a rebuilt cache has not fetched to their ends yet: vault id → empty.
    /// This device's own entries in them are not in its own-signature record (05 section 3.13).
    pub const UNFETCHED: u16 = 0x000D;
}

/// A row to write: table, key, plaintext value (sealed by [`Cache::put_all`]).
pub(crate) type Row<V = Vec<u8>> = (u16, Vec<u8>, V);

/// A row read back: key and opened value.
pub(crate) type Opened = (Vec<u8>, Zeroizing<Vec<u8>>);

/// `META` key of the next signer counter (00 section 7.5).
pub(crate) const META_NEXT_COUNTER: &[u8] = b"next-counter";
/// `META` key that says that the rows of vaults carry their vault in the key. Caches from before
/// M4 held one vault and lack it ([`Cache::name_vault`]).
const META_BY_VAULT: &[u8] = b"by-vault";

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
        self.scan_from(tbl, &[])
    }

    /// The rows of a table whose keys begin with `prefix`, in key order.
    pub fn scan_from(&self, tbl: u16, prefix: &[u8]) -> Result<Vec<Opened>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT k, v FROM records WHERE tbl = ?1 AND k >= ?2 AND (?3 IS NULL OR k < ?3)
             ORDER BY k",
        )?;
        let rows = stmt.query_map(params![tbl, prefix, end_of(prefix)], |r| {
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

    /// Takes over a cache from before M4, which held the rows of one vault, `vault`, without
    /// its id in their keys.
    pub fn name_vault(&mut self, vault: &Id) -> Result<(), Error> {
        if self.get(table::META, META_BY_VAULT)?.is_some() {
            return Ok(());
        }
        let mut rows: Vec<Row<Zeroizing<Vec<u8>>>> = Vec::new();
        let mut old = Vec::new();
        for tbl in [table::BLOB, table::QUEUE, table::SEEN_CONFLICT] {
            for (k, v) in self.scan(tbl)? {
                rows.push((tbl, of_vault(vault, &k), v));
                old.push((tbl, k));
            }
        }
        rows.push((table::META, META_BY_VAULT.to_vec(), Vec::new().into()));
        self.replace(&old, &rows)
    }

    /// Deletes everything about a vault: its log, its content, its queue and what was noted
    /// about it. The own-signature record stays.
    pub fn forget_vault(&mut self, vault: &Id) -> Result<(), Error> {
        let log = log_prefix(LogKind::VaultLog.code(), vault);
        let mut gone = vec![
            (table::HELD, log.clone()),
            (table::UNFETCHED, vault.as_bytes().to_vec()),
        ];
        for (k, hash) in self.scan_from(table::LOG, &log)? {
            gone.push((table::LOG, k));
            gone.push((table::STATEMENT, hash.to_vec()));
        }
        for tbl in [table::BLOB, table::QUEUE, table::SEEN_CONFLICT] {
            let rows = self.scan_from(tbl, vault.as_bytes())?;
            gone.extend(rows.into_iter().map(|(k, _)| (tbl, k)));
        }
        self.replace::<Vec<u8>>(&gone, &[])
    }

    /// Writes rows in one transaction (00 section 7.4, step 11: one atomic commit).
    pub fn put_all<V: AsRef<[u8]>>(&mut self, rows: &[Row<V>]) -> Result<(), Error> {
        self.replace(&[], rows)
    }

    /// Deletes rows, by table and key, and writes others in one transaction.
    fn replace<V: AsRef<[u8]>>(
        &mut self,
        gone: &[(u16, Vec<u8>)],
        rows: &[Row<V>],
    ) -> Result<(), Error> {
        let sealed = rows
            .iter()
            .map(|(t, k, v)| Ok((*t, k.clone(), self.seal(*t, k, v.as_ref())?)))
            .collect::<Result<Vec<Row>, Error>>()?;
        let tx = self.conn.transaction()?;
        for (t, k) in gone {
            tx.execute(
                "DELETE FROM records WHERE tbl = ?1 AND k = ?2",
                params![t, k],
            )?;
        }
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
        let gone: Vec<_> = keys.iter().map(|k| (tbl, k.clone())).collect();
        self.replace::<Vec<u8>>(&gone, &[])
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

/// What the keys of a log's rows begin with.
pub(crate) fn log_prefix(kind: u16, log_id: &Id) -> Vec<u8> {
    [&kind.to_be_bytes()[..], log_id.as_bytes()].concat()
}

/// Key of a [`table::LOG`] row.
pub(crate) fn log_key(kind: u16, log_id: &Id, seq: u64) -> Vec<u8> {
    let mut k = log_prefix(kind, log_id);
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

/// Key of a row of [`table::BLOB`], [`table::QUEUE`] or [`table::SEEN_CONFLICT`].
pub(crate) fn of_vault(vault: &Id, key: &[u8]) -> Vec<u8> {
    [vault.as_bytes(), key].concat()
}

/// The first key after all that begin with `prefix`, if there is one.
fn end_of(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|b| *b != 0xff)?;
    let mut end = prefix[..=last].to_vec();
    end[last] += 1;
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Id {
        Id::new([n; 16]).unwrap()
    }

    fn keys(c: &Cache, tbl: u16) -> Vec<Vec<u8>> {
        c.scan(tbl).unwrap().into_iter().map(|(k, _)| k).collect()
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("arg-cache-{}", Id::random().unwrap()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The end of a range is right for every prefix, also one of bytes that cannot rise.
    #[test]
    fn a_prefix_finds_its_rows_and_no_others() {
        let dir = Dir::new();
        let mut c = Cache::for_tests(&dir.0);
        let all: [&[u8]; 6] = [
            &[1],
            &[1, 0xff],
            &[1, 0xff, 0],
            &[1, 0xff, 0xff, 7],
            &[2],
            &[0xff, 0xff, 1],
        ];
        let rows: Vec<Row> = all.iter().map(|k| (1, k.to_vec(), vec![9])).collect();
        c.put_all(&rows).unwrap();
        c.put_all(&[(2, vec![1, 0xff, 3], vec![9])]).unwrap();
        for prefix in [&[][..], &[1], &[1, 0xff], &[1, 0xff, 0xff], &[0xff], &[3]] {
            let found: Vec<_> = c.scan_from(1, prefix).unwrap();
            let found: Vec<_> = found.into_iter().map(|(k, _)| k).collect();
            let want: Vec<_> = all.iter().filter(|k| k.starts_with(prefix)).collect();
            assert_eq!(found.iter().collect::<Vec<_>>(), want, "{prefix:?}");
        }
    }

    /// A cache from before M4 held one vault. Its rows get that vault's id, once.
    #[test]
    fn an_earlier_cache_gets_its_vault_named() {
        let dir = Dir::new();
        let mut c = Cache::for_tests(&dir.0);
        let tables = [table::BLOB, table::QUEUE, table::SEEN_CONFLICT];
        for t in tables {
            c.put_all(&[(t, vec![t as u8; 8], vec![t as u8])]).unwrap();
        }
        c.name_vault(&id(3)).unwrap();
        let named = |t: u16| of_vault(&id(3), &[t as u8; 8]);
        for t in tables {
            assert_eq!(keys(&c, t), [named(t)]);
            assert_eq!(c.get(t, &named(t)).unwrap().unwrap()[..], [t as u8]);
        }
        c.name_vault(&id(4)).unwrap();
        assert_eq!(keys(&c, table::QUEUE), [named(table::QUEUE)]);
    }

    /// Everything about one vault goes, and nothing about another or about the device list.
    #[test]
    fn a_vault_is_forgotten_alone() {
        let dir = Dir::new();
        let mut c = Cache::for_tests(&dir.0);
        let fill = |c: &mut Cache, kind: LogKind, log: u8| {
            let hash = vec![log ^ kind.code() as u8; 32];
            c.put_all(&[
                (table::LOG, log_key(kind.code(), &id(log), 0), hash.clone()),
                (table::STATEMENT, hash, vec![1]),
                (table::HELD, log_prefix(kind.code(), &id(log)), vec![1]),
            ])
            .unwrap();
        };
        for v in [3, 4] {
            fill(&mut c, LogKind::VaultLog, v);
            for t in [table::BLOB, table::QUEUE, table::SEEN_CONFLICT] {
                c.put_all(&[(t, of_vault(&id(v), &[7]), vec![1])]).unwrap();
            }
            c.put_all(&[(table::UNFETCHED, id(v).as_bytes().to_vec(), vec![])])
                .unwrap();
        }
        fill(&mut c, LogKind::DeviceList, 3);
        c.put_all(&[(table::OWN_SIGNATURE, vec![0; 8], vec![1])])
            .unwrap();
        let count = |c: &Cache| {
            let n: i64 = c
                .conn
                .query_row("SELECT count(*) FROM records", [], |r| r.get(0))
                .unwrap();
            n
        };
        assert_eq!(count(&c), 2 * 7 + 3 + 1);
        c.forget_vault(&id(3)).unwrap();
        assert_eq!(count(&c), 7 + 3 + 1);
        for t in [table::BLOB, table::QUEUE, table::SEEN_CONFLICT] {
            assert_eq!(keys(&c, t), [of_vault(&id(4), &[7])]);
        }
        assert_eq!(keys(&c, table::UNFETCHED), [id(4).as_bytes().to_vec()]);
        assert_eq!(keys(&c, table::LOG).len(), 2);
    }
}
