//! Registries: suite, key usages, statement types and log kinds (spec 00 sections 3.2, 3.6,
//! 7.2 and 8.2).

use arg_crypto::label::{SigLabel, reg};

/// ARG-S1, the only suite (section 3.2).
pub const SUITE_S1: u16 = arg_crypto::SUITE_S1;

code_enum! {
    /// Key-usage codes (section 3.6). Each key has exactly one usage.
    pub enum KeyUsage, unlisted = Malformed {
        /// Device signing key `DK_sig`.
        DeviceSigning = 0x0001,
        /// Device encryption key `DK_enc`.
        DeviceEncryption = 0x0002,
        /// User encryption key `UEK_n`, public part.
        UserEncryption = 0x0003,
        /// Recovery Kit signing key.
        KitSigning = 0x0004,
        /// Recovery Kit encryption key.
        KitEncryption = 0x0005,
        /// Group encryption key.
        GroupEncryption = 0x0006,
        /// Local-unlock key `LK`.
        LocalUnlock = 0x0007,
        /// Quick-unlock key `BK`.
        QuickUnlock = 0x0008,
    }
}

code_enum! {
    /// Log kinds (section 8.2). An unregistered kind is `UnknownType` (section 10.2).
    pub enum LogKind, unlisted = UnknownType {
        /// A user's device list; `log_id` is the `user_id`.
        DeviceList = 0x0001,
        /// An organization's roster; `log_id` is the `org_id`.
        Roster = 0x0002,
        /// A vault log; `log_id` is the `vault_id`.
        VaultLog = 0x0003,
    }
}

code_enum! {
    /// Statement types (section 7.2). An unregistered type is `UnknownType` (section 10.2).
    pub enum StatementType, unlisted = UnknownType {
        /// Device-list entry (03).
        DeviceListEntry = 0x0001,
        /// Roster entry (03).
        RosterEntry = 0x0002,
        /// Checkpoint (03).
        Checkpoint = 0x0003,
        /// Key wrap (04; wrap kinds in 01).
        KeyWrap = 0x0004,
        /// Grant (04).
        Grant = 0x0005,
        /// Grant revocation (04).
        GrantRevocation = 0x0006,
        /// Rotation-queue entry (04).
        RotationQueueEntry = 0x0007,
        /// Vault write (05).
        VaultWrite = 0x0008,
        /// Enrollment handover (06).
        EnrollmentHandover = 0x0009,
        /// Recovery statement: open, cancel, release (06).
        RecoveryStatement = 0x000A,
        /// Emergency-access statement (06).
        EmergencyAccessStatement = 0x000B,
        /// Invite acceptance (03).
        InviteAcceptance = 0x000C,
    }
}

impl StatementType {
    /// The signature label.
    pub const fn label(self) -> SigLabel {
        match self {
            Self::DeviceListEntry => reg::SIG_DEVICE_LIST_ENTRY,
            Self::RosterEntry => reg::SIG_ROSTER_ENTRY,
            Self::Checkpoint => reg::SIG_CHECKPOINT,
            Self::KeyWrap => reg::SIG_KEY_WRAP,
            Self::Grant => reg::SIG_GRANT,
            Self::GrantRevocation => reg::SIG_GRANT_REVOCATION,
            Self::RotationQueueEntry => reg::SIG_ROTATION_QUEUE_ENTRY,
            Self::VaultWrite => reg::SIG_VAULT_WRITE,
            Self::EnrollmentHandover => reg::SIG_ENROLLMENT_HANDOVER,
            Self::RecoveryStatement => reg::SIG_RECOVERY_REQUEST,
            Self::EmergencyAccessStatement => reg::SIG_EMERGENCY_ACCESS_REQUEST,
            Self::InviteAcceptance => reg::SIG_INVITE_ACCEPTANCE,
        }
    }

    /// The log a statement of this type extends, for log-entry types.
    pub const fn log_kind(self) -> Option<LogKind> {
        match self {
            Self::DeviceListEntry => Some(LogKind::DeviceList),
            Self::RosterEntry => Some(LogKind::Roster),
            Self::VaultWrite => Some(LogKind::VaultLog),
            _ => None,
        }
    }
}

code_enum! {
    /// Key-storage registry (spec 07 section 2.1). An unlisted value is `Malformed`.
    pub enum KeyStorage, unlisted = Malformed {
        /// Windows, CNG Platform Crypto Provider (TPM).
        Pcp = 0x0001,
        /// Windows, TBS commands (TPM). Reserved.
        Tbs = 0x0002,
        /// Linux, `tss-esapi` over `/dev/tpmrm0` (TPM).
        Esapi = 0x0003,
        /// macOS Secure Enclave through CryptoKit.
        SecureEnclave = 0x0004,
        /// Windows DPAPI, user scope (tier C).
        Dpapi = 0x0101,
        /// macOS file-based login keychain, Macs without a Secure Enclave (tier C).
        Keychain = 0x0102,
        /// Linux Secret Service (tier C).
        SecretService = 0x0103,
    }
}

impl KeyStorage {
    /// Codes `0x0001`–`0x00FF` are hardware; `0x0100`–`0x01FF` are keystores.
    pub const fn is_hardware(self) -> bool {
        self.code() < 0x0100
    }
}
