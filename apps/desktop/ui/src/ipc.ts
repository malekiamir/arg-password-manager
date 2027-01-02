// The only way to the core. Every command is on the allow-list in capabilities/main.json.

type Invoke = (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;

const internals = (window as unknown as { __TAURI_INTERNALS__?: { invoke: Invoke } })
  .__TAURI_INTERNALS__;

/** What every command throws: a code, and for server, protocol and chip errors an inner code. */
export interface CmdError {
  code: string;
  detail: string | null;
}

export function isCmdError(e: unknown): e is CmdError {
  return typeof e === 'object' && e !== null && typeof (e as CmdError).code === 'string';
}

export async function call<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  if (!internals) throw { code: 'NoIpc', detail: null } satisfies CmdError;
  try {
    return (await internals.invoke(cmd, args)) as T;
  } catch (e) {
    throw isCmdError(e) ? e : ({ code: 'Ipc', detail: String(e) } satisfies CmdError);
  }
}

const MESSAGES: Record<string, string> = {
  AuthFailed: 'Wrong email or password, or the server refused the login.',
  ServerKeyMismatch:
    "The server's identity does not match the one built into Arg, so Arg stopped. This can mean an attack.",
  StagedRecordMismatch:
    'The server returned a different account record from the one just registered, so Arg stopped. This can mean an attack.',
  Server: 'The server refused the request.',
  Unreachable: 'The server cannot be reached.',
  Protocol: 'Data from the server or from this device failed a check, so Arg stopped.',
  Platform: "This device's security chip or keystore failed.",
  Storage: "Arg could not read or write its files on this device.",
  BrowserDenied: "Your system does not let Arg into this browser's folder. Allow it there first.",
  WrongState: 'That is not possible right now.',
  PasswordPolicy: 'The master password must have at least 12 characters.',
  InvalidInput: 'Something in the form is not valid.',
  KitNotConfirmed: 'Confirm your Recovery Kit first.',
  NoKeyPath: 'This device cannot open your current account key.',
  AwaitingWrap:
    'This device needs your current account key from another of your devices. Unlock Arg on one of them, then try again.',
  Unsupported: 'This device or this version of Arg does not support that.',
  NotFound: 'Not found.',
  Conflict:
    'Another change came first: an item change waiting for your decision, or a key change made on another device. Resolve the item, or lock and unlock Arg, then try again.',
  Locked: 'Arg is locked.',
  NotPermitted: 'This item is shared with you for filling in only. Arg does not show, copy or change it.',
  VaultClosed: 'Arg could not open this vault. Your other vaults are not affected.',
  VaultUnconfirmed:
    'A device that is no longer in your account created this vault. Confirm that the vault is yours before you use it.',
  NotRecovered: 'The recovery did not go through. Enter your Recovery Kit again to continue it.',
  BreachCheckUnavailable: 'The breach check could not be reached.',
  ImportFormat: 'The file is not in the chosen format, or it is too large.',
  KitReplacementRequired:
    'The device is removed, but your Recovery Kit was set up by that device. Replace the kit (Account) to finish changing your account key.',
  DeviceRemoved: 'This device was removed from your account, so Arg erased its data here.',
  Internal: 'Something went wrong inside Arg.',
  NoIpc: 'This page is not running inside Arg.',
};

/** Inner codes with their own text. */
const DETAILS: Record<string, string> = {
  SasMismatch: 'The codes did not match, so Arg stopped and added nothing. Start again on both devices.',
  EnrollmentMismatch:
    'The request changed on its way between your devices, so Arg stopped and added nothing. This can mean an attack.',
  RolledBack:
    'The server sent older data than this device has already seen, so Arg stopped. This can mean an attack.',
  Pending:
    'The server has newer data that it did not send. Try again later. If this lasts, it may be holding data back.',
  BlobMissing:
    'The server did not send everything, such as the content of some items. Try again later. If this lasts, it may be holding data back.',
  Fork:
    'The server sent data that contradicts what this device has already seen, so Arg stopped. This can mean an attack.',
  QuickUnlockUnavailable: 'Touch ID unlock is not available now. Use your master password.',
  LocalUnlockFailed:
    'The password is wrong, or Touch ID refused. Arg is offline: after five failures in a row, this device can only be unlocked online.',
  WindowExpired:
    'This device has been offline too long for offline unlock. Connect to the internet to unlock Arg.',
  ClockRollback:
    "This device's clock is behind the time of the last unlock. Correct the clock, or connect to the internet to unlock Arg.",
  LocalRecordInvalid:
    'Offline unlock is not available on this device right now. Connect to the internet to unlock Arg.',
  ChipLockedOut:
    "This device's security chip takes no more tries for now. Connect to the internet to unlock Arg, or try again later.",
  DeviceNotActive: 'The server no longer accepts this device.',
};

export function describe(e: unknown): string {
  if (!isCmdError(e)) return 'Something went wrong.';
  if (e.detail && DETAILS[e.detail]) return DETAILS[e.detail];
  const text = MESSAGES[e.code] ?? `Error: ${e.code}.`;
  return e.detail ? `${text} (${e.detail})` : text;
}
