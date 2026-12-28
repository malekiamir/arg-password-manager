//! TPM dictionary-attack (DA) settings: decoding, guess arithmetic, and the weak-setting rules
//! the plan asks for ("Enrollment reads the TPM's lockout settings and lowers the device's tier
//! if they are weak", docs/PLAN.md section 3.2; docs/spec/02-auth-unlock.md section 3.8 step 4).
//!
//! Pure functions; step 6 of the Linux probe feeds them the values it reads with
//! TPM2_GetCapability.
//!
//! TPM behaviour used here, checked in the reference-derived libtpms v0.10.3 source
//! (src/tpm2/DA.c and src/tpm2/SessionProcess.c, read 2026-12-07):
//! - `recoveryTime` (TPM_PT_LOCKOUT_INTERVAL) = 0 disables DA: `DASelfHeal` clears
//!   `failedTries` at once ("if recovery time is 0, DA logic has been disabled").
//! - A DA-protected authorization is refused with TPM_RC_LOCKOUT while
//!   `failedTries >= maxTries` (`CheckLockedOut`), so `maxTries` = 0 locks every DA-protected
//!   object permanently.
//! - One failure is forgiven per `recoveryTime` seconds of TPM run time, counted from the
//!   last failure (`DARegisterFailure` restarts the timer).
//! - All permanent handles except TPM_RH_LOCKOUT are exempt from DA (`IsDAExempted`), and an
//!   empty lockoutAuth lets anyone who can send commands run TPM2_DictionaryAttackLockReset.

/// TPM_PT_PERMANENT (0x200) bits (tss2_tpm2_types.h, tpm2-tss 4.1.3).
pub const PERMANENT_OWNER_AUTH_SET: u32 = 0x0000_0001;
/// endorsementAuthSet.
pub const PERMANENT_ENDORSEMENT_AUTH_SET: u32 = 0x0000_0002;
/// lockoutAuthSet.
pub const PERMANENT_LOCKOUT_AUTH_SET: u32 = 0x0000_0004;
/// disableClear.
pub const PERMANENT_DISABLE_CLEAR: u32 = 0x0000_0100;
/// inLockout.
pub const PERMANENT_IN_LOCKOUT: u32 = 0x0000_0200;
/// tpmGeneratedEPS.
pub const PERMANENT_TPM_GENERATED_EPS: u32 = 0x0000_0400;

/// Property tags (TPM2_PT_*), tss2_tpm2_types.h, tpm2-tss 4.1.3.
pub const PT_PERMANENT: u32 = 0x200;
/// TPM_PT_STARTUP_CLEAR.
pub const PT_STARTUP_CLEAR: u32 = 0x201;
/// TPM_PT_LOCKOUT_COUNTER: the current `failedTries`.
pub const PT_LOCKOUT_COUNTER: u32 = 0x20E;
/// TPM_PT_MAX_AUTH_FAIL: `maxTries`.
pub const PT_MAX_AUTH_FAIL: u32 = 0x20F;
/// TPM_PT_LOCKOUT_INTERVAL: `recoveryTime`, seconds.
pub const PT_LOCKOUT_INTERVAL: u32 = 0x210;
/// TPM_PT_LOCKOUT_RECOVERY: `lockoutRecovery`, seconds.
pub const PT_LOCKOUT_RECOVERY: u32 = 0x211;

/// Proposed threshold: settings that allow more guesses than this in the first 24 hours
/// (starting from a zero counter) are weak. A proposal for docs/spec/07-platform-keys.md,
/// which does not exist yet; spec 02 section 3.8 says only "below its threshold". For scale:
/// Windows' defaults allow 176 (32 + 144) and libtpms' defaults 89 (3 + 86).
pub const WEAK_GUESSES_FIRST_24H: u64 = 1000;

/// Seconds in a day.
const DAY_S: u64 = 86_400;

/// The DA values as read from the TPM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaParams {
    /// TPM_PT_MAX_AUTH_FAIL.
    pub max_tries: u32,
    /// TPM_PT_LOCKOUT_INTERVAL, seconds.
    pub recovery_time_s: u32,
    /// TPM_PT_LOCKOUT_RECOVERY, seconds.
    pub lockout_recovery_s: u32,
    /// TPM_PT_PERMANENT.
    pub permanent: u32,
    /// TPM_PT_LOCKOUT_COUNTER.
    pub failed_tries: u32,
}

/// Why a setting is weak (or unusable). Stable strings for the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weakness {
    /// recoveryTime = 0: failures are not counted at all.
    DaDisabled,
    /// maxTries = 0: every DA-protected object is locked out permanently; a TPM-protected
    /// local-unlock record cannot be used at all.
    MaxTriesZero,
    /// lockoutAuthSet is clear: anyone who can send TPM commands (root, group tss, or a thief
    /// who boots another OS) can reset the counter with TPM2_DictionaryAttackLockReset, so the
    /// limit does not bind an attacker.
    LockoutAuthEmpty,
    /// More than [`WEAK_GUESSES_FIRST_24H`] guesses in the first 24 hours.
    TooManyGuesses,
}

impl Weakness {
    /// The string written to the report.
    pub fn as_str(self) -> &'static str {
        match self {
            Weakness::DaDisabled => "da_disabled_recovery_time_zero",
            Weakness::MaxTriesZero => "max_tries_zero_permanent_lockout",
            Weakness::LockoutAuthEmpty => "lockout_auth_empty_counter_resettable_by_anyone",
            Weakness::TooManyGuesses => "more_guesses_than_threshold",
        }
    }
}

/// The evaluation of [`DaParams`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaAssessment {
    /// Failures allowed in the first 24 hours of TPM run time, from a zero counter:
    /// `maxTries + floor(86400 / recoveryTime)`. `None` when DA is disabled (unlimited).
    pub guesses_first_24h: Option<u64>,
    /// Failures allowed in each later 24 hours: `floor(86400 / recoveryTime)`.
    pub guesses_per_day_after: Option<u64>,
    /// Failures possible right now before lockout: `maxTries - failedTries` (0 in lockout).
    pub remaining_now: u32,
    /// lockoutAuthSet.
    pub lockout_auth_set: bool,
    /// inLockout.
    pub in_lockout: bool,
    /// Every reason found; empty means the settings meet the proposed rules.
    pub weaknesses: Vec<Weakness>,
}

impl DaAssessment {
    /// True when the settings do not give a chip-enforced guess limit: the local-unlock record
    /// must be labelled tier C (spec 02 section 3.8 step 4).
    pub fn weak(&self) -> bool {
        !self.weaknesses.is_empty()
    }

    /// The label a local-unlock record on this TPM would get: "C" when weak, otherwise the
    /// device's own tier (A or B, decided by attestation, not here).
    pub fn local_unlock_record_tier(&self) -> &'static str {
        if self.weak() {
            "C"
        } else {
            "device tier (A or B)"
        }
    }
}

/// Evaluates DA settings against the rules above. `threshold` is normally
/// [`WEAK_GUESSES_FIRST_24H`].
pub fn assess(p: &DaParams, threshold: u64) -> DaAssessment {
    let lockout_auth_set = p.permanent & PERMANENT_LOCKOUT_AUTH_SET != 0;
    let in_lockout = p.permanent & PERMANENT_IN_LOCKOUT != 0;
    let mut weaknesses = Vec::new();
    let (first, after) = if p.recovery_time_s == 0 {
        weaknesses.push(Weakness::DaDisabled);
        (None, None)
    } else {
        let per_day = DAY_S / u64::from(p.recovery_time_s);
        (Some(u64::from(p.max_tries) + per_day), Some(per_day))
    };
    if p.max_tries == 0 {
        weaknesses.push(Weakness::MaxTriesZero);
    }
    if !lockout_auth_set {
        weaknesses.push(Weakness::LockoutAuthEmpty);
    }
    if first.is_some_and(|g| g > threshold) {
        weaknesses.push(Weakness::TooManyGuesses);
    }
    DaAssessment {
        guesses_first_24h: first,
        guesses_per_day_after: after,
        remaining_now: p.max_tries.saturating_sub(p.failed_tries),
        lockout_auth_set,
        in_lockout,
        weaknesses,
    }
}

/// Names of the TPMA_PERMANENT bits that are set, for the report.
pub fn permanent_bits(permanent: u32) -> Vec<&'static str> {
    [
        (PERMANENT_OWNER_AUTH_SET, "ownerAuthSet"),
        (PERMANENT_ENDORSEMENT_AUTH_SET, "endorsementAuthSet"),
        (PERMANENT_LOCKOUT_AUTH_SET, "lockoutAuthSet"),
        (PERMANENT_DISABLE_CLEAR, "disableClear"),
        (PERMANENT_IN_LOCKOUT, "inLockout"),
        (PERMANENT_TPM_GENERATED_EPS, "tpmGeneratedEPS"),
    ]
    .iter()
    .filter(|(bit, _)| permanent & bit != 0)
    .map(|(_, name)| *name)
    .collect()
}

/// Whether the wrong-password test (step 5) may run. It adds one failure, and the DA-protected
/// use in step 5 marks the boot as "DA used", so a crash or power loss before the next
/// TPM2_Shutdown adds one more at the next startup (libtpms v0.10.3 `StartupCommands.c` and
/// `DA.c`, `DAStartup`, with `USE_DA_USED`; README, "What the probe changes"). Both together
/// must stay below `maxTries`: reaching it would lock out every DA-protected object on the
/// machine, including other programs' keys such as a TPM-and-PIN disk key, until the counter
/// heals.
pub fn wrong_guess_is_safe(p: &DaParams) -> Result<(), &'static str> {
    if p.recovery_time_s == 0 {
        // DA disabled: the failure is not counted. The test still runs, to show that.
        return Ok(());
    }
    if p.permanent & PERMANENT_IN_LOCKOUT != 0 {
        return Err("the TPM is in lockout");
    }
    if p.failed_tries.saturating_add(2) >= p.max_tries {
        return Err(
            "one more failure, plus the one an unclean shutdown may add at the next startup, would reach TPM_PT_MAX_AUTH_FAIL and lock the TPM out",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(max: u32, interval: u32, permanent: u32, failed: u32) -> DaParams {
        DaParams {
            max_tries: max,
            recovery_time_s: interval,
            lockout_recovery_s: 86_400,
            permanent,
            failed_tries: failed,
        }
    }

    #[test]
    fn windows_defaults_are_not_weak() {
        // Microsoft's documented defaults: 32 failures, one forgiven every 10 minutes
        // (docs/research/platforms.md; the Windows probe computes the same 176 and 144).
        let a = assess(
            &params(32, 600, PERMANENT_LOCKOUT_AUTH_SET, 0),
            WEAK_GUESSES_FIRST_24H,
        );
        assert_eq!(a.guesses_first_24h, Some(176));
        assert_eq!(a.guesses_per_day_after, Some(144));
        assert!(!a.weak());
        assert_eq!(a.remaining_now, 32);
        assert_eq!(a.local_unlock_record_tier(), "device tier (A or B)");
    }

    #[test]
    fn libtpms_defaults_with_empty_lockout_auth_are_weak() {
        // libtpms v0.10.3 DA.c: maxTries 3, recoveryTime 1000 s; swtpm leaves lockoutAuth empty.
        let a = assess(&params(3, 1000, 0, 1), WEAK_GUESSES_FIRST_24H);
        assert_eq!(a.guesses_first_24h, Some(89));
        assert_eq!(a.guesses_per_day_after, Some(86));
        assert_eq!(a.weaknesses, vec![Weakness::LockoutAuthEmpty]);
        assert_eq!(a.remaining_now, 2);
        assert_eq!(a.local_unlock_record_tier(), "C");
    }

    #[test]
    fn disabled_and_zero_settings() {
        let a = assess(
            &params(32, 0, PERMANENT_LOCKOUT_AUTH_SET, 0),
            WEAK_GUESSES_FIRST_24H,
        );
        assert_eq!(a.guesses_first_24h, None);
        assert_eq!(a.weaknesses, vec![Weakness::DaDisabled]);
        let a = assess(
            &params(0, 600, PERMANENT_LOCKOUT_AUTH_SET, 0),
            WEAK_GUESSES_FIRST_24H,
        );
        assert_eq!(a.weaknesses, vec![Weakness::MaxTriesZero]);
        assert_eq!(a.remaining_now, 0);
        // One failure a second: 86,432 guesses on the first day.
        let a = assess(
            &params(32, 1, PERMANENT_LOCKOUT_AUTH_SET, 0),
            WEAK_GUESSES_FIRST_24H,
        );
        assert_eq!(a.guesses_first_24h, Some(86_432));
        assert_eq!(a.weaknesses, vec![Weakness::TooManyGuesses]);
        // Exactly at the threshold is not weak.
        let a = assess(&params(0, 87, PERMANENT_LOCKOUT_AUTH_SET, 0), 993);
        assert_eq!(a.guesses_first_24h, Some(993));
        assert!(!a.weaknesses.contains(&Weakness::TooManyGuesses));
    }

    #[test]
    fn permanent_bit_names_and_lockout() {
        assert_eq!(
            permanent_bits(0x0000_0605),
            vec![
                "ownerAuthSet",
                "lockoutAuthSet",
                "inLockout",
                "tpmGeneratedEPS"
            ]
        );
        let a = assess(
            &params(
                32,
                600,
                PERMANENT_IN_LOCKOUT | PERMANENT_LOCKOUT_AUTH_SET,
                32,
            ),
            WEAK_GUESSES_FIRST_24H,
        );
        assert!(a.in_lockout && a.lockout_auth_set);
        assert_eq!(a.remaining_now, 0);
    }

    #[test]
    fn wrong_guess_safety_rule() {
        // Reference defaults, 3 tries: from 0 the test and a crash reach 2, below 3.
        assert!(wrong_guess_is_safe(&params(3, 1000, 0, 0)).is_ok());
        // failed 1 of 3: the test brings it to 2, and a crash before TPM2_Shutdown to 3.
        assert!(wrong_guess_is_safe(&params(3, 1000, 0, 1)).is_err());
        // failed 2 of 3: the next failure alone would lock out.
        assert!(wrong_guess_is_safe(&params(3, 1000, 0, 2)).is_err());
        // Two tries: even from 0, the test plus a crash would reach the limit.
        assert!(wrong_guess_is_safe(&params(2, 1000, 0, 0)).is_err());
        // Windows' 32: room to spare until 30.
        assert!(wrong_guess_is_safe(&params(32, 600, 0, 29)).is_ok());
        assert!(wrong_guess_is_safe(&params(32, 600, 0, 30)).is_err());
        assert!(wrong_guess_is_safe(&params(32, 600, PERMANENT_IN_LOCKOUT, 0)).is_err());
        assert!(wrong_guess_is_safe(&params(0, 600, 0, 0)).is_err());
        // DA disabled: nothing is counted, so the test is safe.
        assert!(wrong_guess_is_safe(&params(0, 0, 0, 0)).is_ok());
    }
}
