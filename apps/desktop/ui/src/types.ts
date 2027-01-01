// Shapes of the command results and arguments (src/commands.rs, src/account.rs).

export type Phase =
  | 'no_account'
  | 'signing_up'
  | 'recovering'
  | 'pending'
  | 'locked'
  | 'unlocked'
  | 'wiped';

export interface Device {
  storage: string;
  tier: string;
  reason: string;
}

export interface Status {
  phase: Phase;
  email: string | null;
  device: Device | null;
  sync: 'synced' | 'pending' | null;
  /** Why this device may not show the newest state. `withheld`: for 24 hours or more.
   * `incomplete`: an item is hidden because its content is missing. */
  sync_problem: 'held' | 'withheld' | 'incomplete' | 'rejected' | null;
  /** While held or withheld: since when, ms. */
  sync_problem_since: number | null;
  queued: number;
  clone_alert: boolean;
  lock_events: boolean;
  /** Arg can tell when the computer was last used. */
  sees_input: boolean;
  /** Browsers that a limit stopped, until the user answers. */
  limits: Limit[];
  removed_by: string | null;
  removed_at: number | null;
  removed_by_recovery: boolean;
  rotation_pending: boolean;
  /** Unlocked without the server (local or quick unlock). */
  offline: boolean;
  /** A quick-unlock box waits. */
  quick_unlock: boolean;
  memory_locked: boolean;
  dumps_limited: boolean;
  debugger_refused: boolean;
  breach_service: string;
}

export interface PasswordCheck {
  long_enough: boolean;
  score: number;
  guesses_log10: number;
  warning: string | null;
  suggestions: string[];
  breach: 'not_found' | 'found' | 'unavailable' | 'not_checked';
  breach_count: number | null;
  acceptable: boolean;
}

export type Kind = 'login' | 'totp' | 'note';
export type Matching = 'origin' | 'domain' | 'never';
export type FieldKind = 'text' | 'hidden' | 'url';

export interface Summary {
  id: string;
  kind: Kind;
  title: string;
  username: string;
  host: string | null;
  tags: string[];
  has_totp: boolean;
  deleted: boolean;
  conflicted: boolean;
}

export interface Url {
  url: string;
  matching: Matching;
}

export interface Totp {
  issuer: string;
  account: string;
  digits: number;
  period: number;
  algorithm: string;
  short_secret: boolean;
}

export interface Field {
  name: string;
  kind: FieldKind;
  /** Absent for a hidden field: `present` says whether it has a value. */
  value: string | null;
  present: boolean;
}

export interface Item {
  id: string;
  version: number;
  kind: Kind;
  title: string;
  username: string;
  password_present: boolean;
  urls: Url[];
  totp: Totp | null;
  notes: string;
  tags: string[];
  fields: Field[];
  deleted: boolean;
  conflicted: boolean;
  /** A change made here waits for the user's decision (`resolve_conflict`). */
  waiting: boolean;
}

export interface TotpCode {
  code: string;
  seconds_left: number;
}

export type SecretEdit = { op: 'keep' } | { op: 'remove' } | { op: 'set'; value: string };

export interface FieldDraft {
  name: string;
  kind: FieldKind;
  keep_from: number | null;
  value: string | null;
}

export interface Draft {
  id: string | null;
  base_version: number;
  kind: Kind;
  title: string;
  username: string;
  password: SecretEdit;
  urls: Url[];
  totp: SecretEdit;
  notes: string;
  tags: string[];
  fields: FieldDraft[];
}

export interface Saved {
  id: string;
  version: number;
}

export interface History {
  version: number;
  created_at: number;
  current: boolean;
  available: boolean;
}

export type GeneratorOptions =
  | {
      type: 'password';
      length: number;
      lower: boolean;
      upper: boolean;
      digits: boolean;
      symbols: boolean;
      avoid_ambiguous: boolean;
    }
  | { type: 'passphrase'; words: number; separator: string; capitalize: boolean; digit: boolean };

export interface Generated {
  value: string;
  bits: number;
}

export interface ImportSummary {
  imported: number;
  skipped: number;
  changed: number;
}

export interface Settings {
  idle_lock_minutes: number;
  clipboard_clear_seconds: number;
  /** Only use of Arg counts for the idle lock, not all use of the computer. */
  only_arg_counts: boolean;
  quit_on_close: boolean;
}

// M2 (src/account.rs).

export interface DeviceRow {
  id: string;
  /** What the user calls it. */
  name: string | null;
  storage: string;
  tier: string;
  tier_reason: string;
  fingerprint: string;
  added_by: string | null;
  added_at: number;
  this_device: boolean;
}

export interface RemovalPreview {
  device: DeviceRow;
  introduced: DeviceRow[];
  kit_introduced: boolean;
}

export type RemoveReason = 'retired' | 'lost' | 'compromised' | 'other';

export interface RemovalOutcome {
  removed: string[];
  rotated: boolean;
  kit_replacement_required: boolean;
  /** Titles of the items the removed devices could read. */
  exposed: string[];
}

export interface EnrollRequest {
  id: string;
  device_id: string;
  storage: string;
  tier: string;
  tier_reason: string;
  requested_at: number;
  network: string;
}

export interface Approve {
  state: 'waiting_for_code' | 'show_code' | 'waiting_for_device' | 'done';
  code: string | null;
}

export type EnrollState = 'waiting_for_approver' | 'enter_code' | 'waiting_for_approval' | 'done';

export interface RecoverProgress {
  state: 'waiting' | 'ready' | 'closed' | 'unanswered';
  end_time: number;
}

export interface LocalUnlock {
  window_days: number;
  record: boolean;
  tier_c: boolean;
  guess_limit: 'no_record' | 'tpm_lockout' | 'presence_then_offline' | 'chip_then_offline' | 'none';
  max_auth_fail: number | null;
  lockout_interval: number | null;
  quick_unlock: boolean;
  quick_available: boolean;
}

export interface RecoveryRequest {
  id: string;
  device_id: string;
  storage: string;
  end_time: number;
  state: 'waiting' | 'ready' | 'closed';
  cancelled_by_kit: boolean;
}

export interface Notice {
  kind:
    | 'device_added'
    | 'device_removed'
    | 'kit_replaced'
    | 'recovery_contact_added'
    | 'recovery_contact_removed'
    | 'account_recovered'
    | 'new_generation'
    | 'recovery_request'
    | 'new_device_login'
    | 'login_failures';
  at: number;
  device: string | null;
  device_name: string | null;
  storage: string | null;
  tier: string | null;
  by: string | null;
  by_name: string | null;
  by_this_device: boolean;
  active: boolean;
  removal_reason: RemoveReason | null;
  request: RecoveryRequest | null;
  network: string | null;
  failures: number;
  server_reported: boolean;
  prominent: boolean;
}

// M3 (src/browsers.rs).

export interface Browsers {
  programs: {
    code: string;
    /** More than one if they share a switch. */
    names: string[];
    state: 'off' | 'on' | 'other' | 'denied';
    /** A Snap or Flatpak. */
    apart: boolean;
  }[];
  helper: 'ready' | 'asks' | 'missing' | 'temporary' | 'unsupported';
  /** With `asks`: the folder that Arg is in. */
  folder: string | null;
  listening: boolean;
  connected: {
    id: string;
    program: string;
    paired_at: number;
    last_used: number | null;
    lifted_until: number | null;
  }[];
}

export interface Pairing {
  state: 'none' | 'waiting' | 'asking' | 'connected' | 'ended';
  seconds: number | null;
  failed: number;
  program: string | null;
  reason: 'time_up' | 'wrong_codes' | 'declined' | 'not_saved' | 'interrupted' | null;
}

export interface Fill {
  title: string | null;
  program: string | null;
  what: 'filled' | 'copied' | 'saved' | 'updated' | 'address';
  at: number;
}

export interface Limit {
  id: string;
  program: string;
  limit: 'logins' | 'requests' | 'changes';
}
