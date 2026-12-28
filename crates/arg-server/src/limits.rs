//! Rate limits (spec 02 section 4.3; 06 section 4.2). The structure is what the spec requires:
//! separate enrolled-device, new-device and network budgets, and identical behaviour for real
//! and fake accounts. The numbers are the spec's defaults.
//!
//! Every counted event is a row in `rate_events`, so the limits survive a restart (DESIGN M2
//! section 6). A check and its record run in one transaction under advisory locks on the keys
//! involved, so concurrent requests cannot both take the last unit of a budget.

use std::net::IpAddr;

use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};

/// Budgets; [`Limits::default`] gives the spec's defaults.
#[derive(Clone, Debug)]
pub struct Limits {
    /// B1: login messages per /32 (IPv6 /64) per 10 minutes.
    pub b1_per_10_min: usize,
    /// B2: failed logins per /24 (IPv6 /48) per hour.
    pub b2_per_hour: usize,
    /// B3: failed logins per enrolled device per 24 hours.
    pub b3_per_day: usize,
    /// B3: alert the user at this many failures of one enrolled device in 24 hours.
    pub b3_alert_at: usize,
    /// B4: candidate-key logins per account per /24 per 24 hours.
    pub b4_per_net_day: usize,
    /// B4: candidate-key logins per account per 24 hours, all networks.
    pub b4_per_day: usize,
    /// B4: alert the user after this many failed candidate-key logins in 24 hours.
    pub b4_alert_after: usize,
    /// B5: new-device logins per candidate key per 24 hours.
    pub b5_per_day: usize,
    /// B6: concurrent pending sessions per account.
    pub b6_pending: usize,
    /// B7: sign-up starts per /24 per hour.
    pub b7_per_net_hour: usize,
    /// B7: sign-up starts per email per 24 hours.
    pub b7_per_email_day: usize,
    /// B8: re-registrations per account per 24 hours.
    pub b8_per_day: usize,
    /// 06 section 4.2: Recovery Kit hellos per account per 24 hours.
    pub kit_hellos_per_day: usize,
    /// 06 section 4.2: recovery opens per account per 30 days.
    pub recovery_opens_per_30_days: usize,
    /// 06 section 4.2: SAS runs per account per 24 hours.
    pub sas_runs_per_day: usize,
    /// 06 section 4.2: open enrollment requests per account.
    pub enrollments_open: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            b1_per_10_min: 60,
            b2_per_hour: 200,
            b3_per_day: 20,
            b3_alert_at: 5,
            b4_per_net_day: 5,
            b4_per_day: 20,
            b4_alert_after: 3,
            b5_per_day: 3,
            b6_pending: 3,
            b7_per_net_hour: 5,
            b7_per_email_day: 3,
            b8_per_day: 10,
            kit_hellos_per_day: 5,
            recovery_opens_per_30_days: 3,
            sas_runs_per_day: 3,
            enrollments_open: 3,
        }
    }
}

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// A counter. The codes are stored; never renumber one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code, reason = "B8 and the 06 budgets are counted from WP4 on")]
pub(crate) enum Bucket {
    /// Login messages per host.
    B1 = 1,
    /// Failed logins per network block.
    B2 = 2,
    /// Failed logins per enrolled device.
    B3 = 3,
    /// Candidate-key logins per account and network block.
    B4Net = 4,
    /// Candidate-key logins per account.
    B4 = 5,
    /// New-device logins per candidate key.
    B5 = 6,
    /// Sign-up starts per network block.
    B7Net = 7,
    /// Sign-up starts per email.
    B7Email = 8,
    /// Re-registrations per account.
    B8 = 9,
    /// Failed candidate-key logins per account, for B4's alert.
    NewDeviceFailures = 10,
    /// Recovery Kit hellos per account.
    KitHello = 11,
    /// Recovery opens per account.
    RecoveryOpen = 12,
    /// SAS runs per account.
    SasRun = 13,
    /// Completed new-device logins per account and candidate key: the password proof of a
    /// kit recovery (06 section 3.8, steps 3 and 7). Not a limit.
    PasswordProof = 14,
}

impl Bucket {
    /// The window, in ms.
    pub(crate) fn span(self) -> i64 {
        match self {
            Self::B1 => 10 * MINUTE,
            Self::B2 | Self::B7Net => HOUR,
            Self::RecoveryOpen => 30 * DAY,
            Self::PasswordProof => 30 * MINUTE,
            _ => DAY,
        }
    }

    fn lock_key(self, key: &[u8]) -> i64 {
        let mut h = Sha256::new();
        h.update((self as i32).to_be_bytes());
        h.update(key);
        let d = h.finalize();
        i64::from_be_bytes(d[..8].try_into().expect("8 bytes"))
    }
}

/// Takes the advisory locks of `keys`, in a fixed order, until the transaction ends.
pub(crate) async fn lock(
    conn: &mut PgConnection,
    keys: &[(Bucket, &[u8])],
) -> Result<(), sqlx::Error> {
    let mut ids: Vec<i64> = keys.iter().map(|(b, k)| b.lock_key(k)).collect();
    ids.sort_unstable();
    ids.dedup();
    for id in ids {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Events for `key` within the bucket's window.
pub(crate) async fn count(
    conn: &mut PgConnection,
    b: Bucket,
    key: &[u8],
    now: i64,
) -> Result<usize, sqlx::Error> {
    count_between(conn, b, key, now - b.span(), now).await
}

/// Events for `key` recorded after `from` and no later than `to`.
pub(crate) async fn count_between(
    conn: &mut PgConnection,
    b: Bucket,
    key: &[u8],
    from: i64,
    to: i64,
) -> Result<usize, sqlx::Error> {
    let n: i64 = sqlx::query(
        "SELECT count(*) AS n FROM rate_events WHERE bucket = $1 AND key = $2 AND at > $3 AND at <= $4",
    )
    .bind(b as i32)
    .bind(key)
    .bind(from)
    .bind(to)
    .fetch_one(&mut *conn)
    .await?
    .try_get("n")?;
    Ok(n as usize)
}

/// Records an event; returns its id for [`forget`].
pub(crate) async fn record(
    conn: &mut PgConnection,
    b: Bucket,
    key: &[u8],
    now: i64,
) -> Result<i64, sqlx::Error> {
    sqlx::query("INSERT INTO rate_events (bucket, key, at) VALUES ($1, $2, $3) RETURNING id")
        .bind(b as i32)
        .bind(key)
        .bind(now)
        .fetch_one(&mut *conn)
        .await?
        .try_get("id")
}

/// Removes events by id: provisional failures that turned into successes (RFC 9807 section
/// 9.2).
pub(crate) async fn forget(db: &PgPool, ids: &[i64]) -> Result<(), sqlx::Error> {
    if !ids.is_empty() {
        sqlx::query("DELETE FROM rate_events WHERE id = ANY($1)")
            .bind(ids)
            .execute(db)
            .await?;
    }
    Ok(())
}

/// Records an event if fewer than `limit` are in the window, in its own transaction; false if
/// refused.
pub(crate) async fn admit(
    db: &PgPool,
    b: Bucket,
    key: &[u8],
    limit: usize,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    lock(&mut tx, &[(b, key)]).await?;
    if count(&mut tx, b, key, now).await? >= limit {
        return Ok(false);
    }
    record(&mut tx, b, key, now).await?;
    tx.commit().await?;
    Ok(true)
}

/// B3's backoff: `2^(k-3)` minutes from the third consecutive failure, capped at 60.
pub(crate) async fn consecutive_blocked(
    conn: &mut PgConnection,
    device: &[u8],
    now: i64,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query("SELECT failures, last_at FROM device_failures WHERE device_id = $1")
        .bind(device)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let k: i32 = row.try_get("failures")?;
    let last: i64 = row.try_get("last_at")?;
    if k < 3 {
        return Ok(false);
    }
    let minutes = (1i64 << (k - 3).min(6)).min(60);
    Ok(now - last < minutes * MINUTE)
}

/// Counts one more consecutive failure, provisionally (undone by [`consecutive_reset`]).
pub(crate) async fn consecutive_fail(
    conn: &mut PgConnection,
    device: &[u8],
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO device_failures (device_id, failures, last_at) VALUES ($1, 1, $2)
         ON CONFLICT (device_id) DO UPDATE SET failures = device_failures.failures + 1, last_at = $2",
    )
    .bind(device)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A successful login ends the run of failures.
pub(crate) async fn consecutive_reset(db: &PgPool, device: &[u8]) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM device_failures WHERE device_id = $1")
        .bind(device)
        .execute(db)
        .await?;
    Ok(())
}

/// Drops events older than every window.
pub(crate) async fn prune(db: &PgPool, now: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM rate_events WHERE at < $1")
        .bind(now - 31 * DAY)
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM device_failures WHERE last_at < $1")
        .bind(now - DAY)
        .execute(db)
        .await?;
    Ok(())
}

/// A network prefix: IPv4 /32 or /24, IPv6 /64 or /48, as a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Net([u8; 17]);

impl Net {
    fn masked(ip: IpAddr, v4_bits: u8, v6_bits: u8) -> Self {
        let mut out = [0u8; 17];
        let (bytes, bits): (Vec<u8>, u8) = match ip {
            IpAddr::V4(a) => (a.octets().to_vec(), v4_bits),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => (v4.octets().to_vec(), v4_bits),
                None => (a.octets().to_vec(), v6_bits),
            },
        };
        out[0] = bytes.len() as u8;
        for (i, b) in bytes.iter().enumerate() {
            let keep = bits.saturating_sub(8 * i as u8).min(8);
            out[1 + i] = if keep == 0 {
                0
            } else {
                b & (0xFFu8 << (8 - keep))
            };
        }
        Self(out)
    }

    /// IPv4 /32, IPv6 /64.
    pub fn host(ip: IpAddr) -> Self {
        Self::masked(ip, 32, 64)
    }

    /// IPv4 /24, IPv6 /48.
    pub fn block(ip: IpAddr) -> Self {
        Self::masked(ip, 24, 48)
    }

    /// The key bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The /24 or /48 block as text, for alerts: an approximate location.
    pub fn label(ip: IpAddr) -> String {
        let ip = match ip {
            IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        match ip {
            IpAddr::V4(a) => {
                let o = a.octets();
                format!("{}.{}.{}.0/24", o[0], o[1], o[2])
            }
            IpAddr::V6(a) => {
                let s = a.segments();
                format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
            }
        }
    }
}
