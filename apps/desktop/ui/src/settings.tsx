import { useEffect, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { LocalUnlock, Settings, Status } from './types';
import { BrowsersTab } from './browsers';
import { isLinux, isMac, isWindows } from './shared';

export type Tab = 'general' | 'browsers';

const TABS: [Tab, string][] = [
  ['general', 'General'],
  ['browsers', 'Browsers'],
];

const TIER_LABEL: Record<string, string> = {
  A: 'Tier A: hardware, attested',
  B: 'Tier B: hardware, not attested',
  C: 'Tier C: software keystore',
};

export function SettingsScreen({
  status,
  settings,
  onSaved,
  tab,
  onTab,
}: {
  status: Status;
  settings: Settings | null;
  onSaved: (s: Settings) => void;
  tab: Tab;
  onTab: (t: Tab) => void;
}) {
  return (
    <div class="pad narrow-content">
      <h2>Settings</h2>
      <div class="tabs" role="tablist">
        {TABS.map(([t, label]) => (
          <button
            key={t}
            type="button"
            role="tab"
            aria-selected={tab === t}
            class={tab === t ? 'active' : ''}
            onClick={() => onTab(t)}
          >
            {label}
          </button>
        ))}
      </div>
      {tab === 'browsers' && <BrowsersTab />}
      {tab === 'general' && settings && (
        <General status={status} settings={settings} onSaved={onSaved} />
      )}
    </div>
  );
}

function General({
  status,
  settings,
  onSaved,
}: {
  status: Status;
  settings: Settings;
  onSaved: (s: Settings) => void;
}) {
  const [idle, setIdle] = useState(settings.idle_lock_minutes);
  const [clear, setClear] = useState(settings.clipboard_clear_seconds);
  const [onlyArg, setOnlyArg] = useState(settings.only_arg_counts);
  const [quits, setQuits] = useState(settings.quit_on_close);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const save = async (event: Event) => {
    event.preventDefault();
    setMessage(null);
    setError(null);
    const next: Settings = {
      idle_lock_minutes: idle,
      clipboard_clear_seconds: clear,
      only_arg_counts: onlyArg,
      quit_on_close: quits,
    };
    try {
      await call('settings_set', { settings: next });
      onSaved(next);
      setMessage('Saved.');
    } catch (e) {
      setError(describe(e));
    }
  };

  return (
    <div>
      <form onSubmit={save}>
        <h3>Auto-lock</h3>
        <label>
          Lock after this many minutes without use (1 to 240)
          <input
            type="number"
            min={1}
            max={240}
            value={idle}
            onInput={(e) => setIdle(Number(e.currentTarget.value))}
          />
        </label>
        {status.sees_input ? (
          <div>
            <label class="check">
              <input
                type="checkbox"
                checked={onlyArg}
                onChange={(e) => setOnlyArg(e.currentTarget.checked)}
              />
              Count only use of Arg itself
            </label>
            <p class="hint">
              Off, Arg stays open while you use this computer, whatever program it is. On, it locks
              although you work in other programs. Filling a login in a browser counts as use of
              Arg.
            </p>
          </div>
        ) : (
          <p class="hint">
            On this system Arg cannot tell whether you use other programs. So only use of Arg
            counts: input in its window, and filling a login in a browser.
          </p>
        )}
        <p class="hint">
          {status.lock_events
            ? 'Arg also locks when the computer sleeps, the screen locks, or you switch user.'
            : 'On this system Arg cannot see sleep, screen-lock or user-switch events yet, so it relies on the idle timer. It also locks when it notices the computer was asleep.'}
        </p>

        <h3>Clipboard</h3>
        <label>
          Clear a copied secret after this many seconds (10 to 300)
          <input
            type="number"
            min={10}
            max={300}
            value={clear}
            onInput={(e) => setClear(Number(e.currentTarget.value))}
          />
        </label>
        <p class="hint">
          Arg marks copied secrets so clipboard managers and clipboard history skip them, and
          clears the clipboard only if it still holds what Arg copied.
          {isLinux &&
            ' On Linux with X11, any application can read the clipboard while a secret is on it.'}
        </p>

        <h3>Closing the window</h3>
        <label class="check">
          <input
            type="checkbox"
            checked={!quits}
            onChange={(e) => setQuits(!e.currentTarget.checked)}
          />
          Keep Arg running when I close its window
        </label>
        <p class="hint">
          Browsers can then go on filling, and Arg still locks as set above.{' '}
          {isMac && 'It stays in the Dock. Quitting it (⌘Q) also locks it.'}
          {isWindows &&
            'It stays in the notification area next to the clock, where Windows may put its icon behind the arrow. “Quit Arg” there or in the sidebar ends it, which also locks it.'}
          {isLinux &&
            'Its window is minimised. “Quit Arg” in the sidebar ends it, which also locks it.'}
        </p>

        {error && <p class="error">{error}</p>}
        {message && <p class="hint">{message}</p>}
        <button type="submit" class="primary">
          Save
        </button>
      </form>

      <OfflineUse />

      <h3>This device</h3>
      {status.device ? (
        <div>
          <p>
            <strong>{TIER_LABEL[status.device.tier] ?? `Tier ${status.device.tier}`}</strong> ·{' '}
            {status.device.storage}
          </p>
          <p class="muted">{status.device.reason}</p>
        </div>
      ) : (
        <p class="muted">Unknown.</p>
      )}
      <ul class="muted">
        <li>
          {status.memory_locked
            ? 'Keys are kept in memory the system does not write to the swap file.'
            : 'The system refused to keep keys out of the swap file, so they may be written to disk.'}
        </li>
        <li>
          {status.dumps_limited
            ? 'Crash reports leave out memory contents.'
            : 'Crash reports may include memory contents.'}
        </li>
        <li>
          {status.debugger_refused
            ? 'Other programs you run cannot attach a debugger to Arg.'
            : 'Other programs you run can attach a debugger to Arg.'}{' '}
          An administrator can always read Arg's memory.
        </li>
      </ul>

      <h3>About</h3>
      <p class="muted">
        Arg, development build. Password breach check: {status.breach_service}. Passphrases use
        the EFF long word list by the Electronic Frontier Foundation, under CC BY 3.0. Web
        addresses are compared with the Public Suffix List, under the Mozilla Public License 2.0;
        its source is at publicsuffix.org/list. Look-alike letters come from Unicode's security
        data, © 2026 Unicode, Inc., under the Unicode License V3.
      </p>
    </div>
  );
}

const GUESS_TEXT: Record<LocalUnlock['guess_limit'], string> = {
  no_record:
    'Offline unlock is ready after your next unlock with the server while the window is on.',
  tpm_lockout: '',
  presence_then_offline:
    'Offline, the Secure Enclave asks for your Mac login or Touch ID first. It does not limit password guesses after that, so someone with your Mac and its login could keep guessing.',
  chip_then_offline:
    "Offline, the security chip must agree first; it does not limit password guesses after that.",
  none: 'This device has no chip lockout for offline unlock: only the cost of each guess slows an attacker who has the device.',
};

/** The offline window and quick unlock (02 sections 2.9, 3.8 to 3.10). */
function OfflineUse() {
  const [info, setInfo] = useState<LocalUnlock | null>(null);
  const [days, setDays] = useState(14);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const i = await call<LocalUnlock>('local_unlock_settings');
      setInfo(i);
      setDays(i.window_days);
    } catch (e) {
      setError(describe(e));
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const saveWindow = async () => {
    setMessage(null);
    setError(null);
    try {
      await call('set_offline_window', { days });
      setMessage(days === 0 ? 'Offline unlock is off.' : 'Saved.');
      await load();
    } catch (e) {
      setError(describe(e));
    }
  };

  const setQuick = async (on: boolean) => {
    setMessage(null);
    setError(null);
    try {
      await call('set_quick_unlock', { on });
      await load();
    } catch (e) {
      setError(describe(e));
    }
  };

  return (
    <div>
      <h3>Offline use</h3>
      <p class="muted">
        Unlocking normally needs the server, so a stolen device cannot be used to guess your
        password. For a limited time after an unlock with the server, Arg can also unlock here
        without it.
      </p>
      <label>
        Days Arg may unlock without the server (0 turns it off, at most 30)
        <div class="row">
          <input
            class="short"
            type="number"
            min={0}
            max={30}
            value={days}
            onInput={(e) => setDays(Number(e.currentTarget.value))}
          />
          <button type="button" onClick={saveWindow}>
            Save
          </button>
        </div>
      </label>
      {info && (
        <p class="hint">
          {info.guess_limit === 'tpm_lockout'
            ? `Offline, the TPM allows ${info.max_auth_fail ?? '?'} wrong passwords, then one more every ${Math.round((info.lockout_interval ?? 0) / 60)} minutes. That count is shared with other programs that use the TPM.`
            : GUESS_TEXT[info.guess_limit]}
          {info.tier_c && ' This is software-tier protection.'}
        </p>
      )}
      {info?.quick_available && (
        <div>
          <label class="check">
            <input
              type="checkbox"
              checked={info.quick_unlock}
              onChange={(e) => void setQuick(e.currentTarget.checked)}
            />
            Unlock with Touch ID after locking
          </label>
          <p class="hint">
            Off by default. It unlocks without the server, within the offline window and for at
            most 7 days after you last typed your master password. While Arg is locked, your
            account key stays in memory, sealed to a Secure Enclave key that needs Touch ID.
            "Lock, password next time" in the sidebar skips it once.
          </p>
        </div>
      )}
      {error && <p class="error">{error}</p>}
      {message && <p class="hint">{message}</p>}
    </div>
  );
}
