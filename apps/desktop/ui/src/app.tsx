import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { Settings, Status } from './types';
import { Start } from './start';
import { Unlock } from './unlock';
import { Devices } from './devices';
import { Account } from './account';
import { Notices } from './notices';
import type { Notice } from './types';
import { Items } from './items';
import { Generator } from './generator';
import { Import } from './importer';
import { SettingsScreen, type Tab } from './settings';
import { LimitQuestion } from './browsers';
import { Quit } from './shared';

const POLL_MS = 2000;
const ACTIVITY_MS = 10_000;

/** Input in Arg's window resets the idle timer (DESIGN section 4.6), at most every 10 s. */
function useActivity(active: boolean): void {
  const last = useRef(0);
  useEffect(() => {
    if (!active) return undefined;
    const onInput = () => {
      const now = Date.now();
      if (now - last.current < ACTIVITY_MS) return;
      last.current = now;
      call('note_activity').catch(() => undefined);
    };
    const events = ['keydown', 'pointerdown', 'wheel'] as const;
    for (const e of events) window.addEventListener(e, onInput, { passive: true });
    return () => {
      for (const e of events) window.removeEventListener(e, onInput);
    };
  }, [active]);
}

export function App() {
  const [status, setStatus] = useState<Status | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setStatus(await call<Status>('status'));
      setError(null);
    } catch (e) {
      setError(describe(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  useActivity(status?.phase === 'unlocked');

  if (!status) return <div class="center">{error ?? 'Starting Arg…'}</div>;
  switch (status.phase) {
    case 'locked':
      return (
        <>
          <Unlock status={status} onDone={refresh} />
          <div class="corner">
            <Quit />
          </div>
        </>
      );
    case 'unlocked':
      return <Main status={status} refresh={refresh} />;
    default:
      // No account, signing up, adding this device, recovering, or removed: one element, so a
      // phase change between them keeps the screen's state.
      return (
        <>
          <Start status={status} onDone={refresh} />
          <div class="corner">
            <Quit />
          </div>
        </>
      );
  }
}

/** The sidebar's words for each sync problem. */
const PROBLEMS: Record<NonNullable<Status['sync_problem']>, string> = {
  held: 'Waiting for data from the server',
  withheld: 'Waiting for data from the server',
  incomplete: 'Some items are missing',
  rejected: 'Sync stopped',
};

/** The sidebar's words for the state of the sync. */
function syncText(status: Status): string {
  if (status.sync === 'pending' || status.queued > 0)
    return `${status.queued} change${status.queued === 1 ? '' : 's'} waiting to sync`;
  return status.sync_problem ? '' : 'Synced';
}

type View =
  | 'items'
  | 'trash'
  | 'generator'
  | 'import'
  | 'devices'
  | 'notices'
  | 'account'
  | 'settings';

const NAV: [View, string][] = [
  ['items', 'Items'],
  ['trash', 'Recently deleted'],
  ['generator', 'Generator'],
  ['import', 'Import'],
  ['devices', 'Devices'],
  ['notices', 'Notices'],
  ['account', 'Account'],
  ['settings', 'Settings'],
];

/** How often the unlocked app looks for prominent notices (recovery, kit replacement). */
const NOTICE_POLL_MS = 60_000;

function Main({ status, refresh }: { status: Status; refresh: () => Promise<void> }) {
  const [view, setView] = useState<View>('items');
  const [tab, setTab] = useState<Tab>('general');
  const [settings, setSettings] = useState<Settings | null>(null);
  const [generated, setGenerated] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  const [alerts, setAlerts] = useState(0);

  useEffect(() => {
    call<Settings>('settings_get').then(setSettings, () => undefined);
  }, []);

  const checkNotices = useCallback(() => {
    if (status.offline) return;
    call<Notice[]>('notices').then(
      (n) => setAlerts(n.filter((x) => x.prominent).length),
      () => undefined,
    );
  }, [status.offline]);

  useEffect(() => {
    checkNotices();
    const timer = setInterval(checkNotices, NOTICE_POLL_MS);
    return () => clearInterval(timer);
  }, [checkNotices]);

  const lock = async () => {
    try {
      await call('lock');
    } finally {
      await refresh();
    }
  };

  const lockWithPassword = async () => {
    try {
      await call('lock_with_password');
    } finally {
      await refresh();
    }
  };

  const sync = async () => {
    setSyncing(true);
    setNote(null);
    try {
      const state = await call<string>('sync');
      setNote(state === 'synced' ? 'Up to date.' : 'Some changes are still waiting.');
    } catch (e) {
      setNote(describe(e));
    } finally {
      setSyncing(false);
      await refresh();
    }
  };

  const useGenerated = (value: string) => {
    setGenerated(value);
    setView('items');
  };

  return (
    <div class="shell">
      <nav class="sidebar">
        <div class="brand">Arg</div>
        <div class="account">{status.email}</div>
        {NAV.map(([v, label]) => (
          <button
            key={v}
            type="button"
            class={view === v ? 'nav active' : 'nav'}
            onClick={() => setView(v)}
          >
            {label}
            {v === 'notices' && alerts > 0 && <span class="badge warn">{alerts}</span>}
          </button>
        ))}
        <div class="spacer" />
        <div class="sync">
          {status.offline && <div>Offline: unlocked on this device</div>}
          {status.sync_problem && <div>{PROBLEMS[status.sync_problem]}</div>}
          {syncText(status)}
          <button type="button" class="link" disabled={syncing} onClick={sync}>
            {syncing ? 'Syncing…' : 'Sync now'}
          </button>
          {note && <div class="hint">{note}</div>}
        </div>
        <button type="button" class="primary" onClick={lock}>
          Lock
        </button>
        <button type="button" class="link" onClick={lockWithPassword}>
          Lock, password next time
        </button>
        <Quit />
      </nav>
      <main class="content">
        {status.clone_alert && (
          <div class="banner danger">
            Your account contains a change signed with this device's key that this copy of Arg
            did not make. This profile may have been copied or restored onto another machine.
            Treat this device as exposed: remove it, and any device you do not recognize.{' '}
            <button type="button" class="link" onClick={() => setView('devices')}>
              See devices
            </button>
          </div>
        )}
        {status.limits.map((l) => (
          <LimitQuestion key={l.id} limit={l} onDone={refresh} />
        ))}
        {alerts > 0 && view !== 'notices' && (
          <div class="banner danger">
            Something important happened to your account.{' '}
            <button type="button" class="link" onClick={() => setView('notices')}>
              See notices
            </button>
          </div>
        )}
        {status.sync_problem === 'withheld' && (
          <div class="banner danger">
            The server has not sent all of your data since{' '}
            {new Date(status.sync_problem_since ?? 0).toLocaleString()}. It may be holding data
            back, so what you see here may be out of date. Compare it with another of your
            devices. Changes you make here are kept and wait to be sent.
          </div>
        )}
        {status.sync_problem === 'incomplete' && (
          <div class="banner danger">
            The server did not send the content of every item, so some items are not shown here.
            Arg asks for them again. If this lasts, the server may be holding data back.
          </div>
        )}
        {status.sync_problem === 'rejected' && (
          <div class="banner danger">
            Data from the server failed a check, so Arg stopped syncing. This can mean an attack.
            What you see here passed every check, but it may be out of date. Changes you make here
            are kept and wait to be sent.
          </div>
        )}
        {status.rotation_pending && (
          <div class="banner danger">
            A device was removed, but your account key has not changed yet. Lock Arg and unlock
            it with your master password to finish.
          </div>
        )}
        {view === 'items' && (
          <Items
            key="items"
            deleted={false}
            settings={settings}
            generated={generated}
            onGeneratedUsed={() => setGenerated(null)}
            refresh={refresh}
          />
        )}
        {view === 'trash' && (
          <Items
            key="trash"
            deleted
            settings={settings}
            generated={null}
            onGeneratedUsed={() => undefined}
            refresh={refresh}
          />
        )}
        {view === 'generator' && <Generator onUse={useGenerated} />}
        {view === 'import' && <Import onImported={refresh} />}
        {view === 'devices' && <Devices status={status} refresh={refresh} />}
        {view === 'notices' && (
          <Notices onGoTo={setView} onChanged={checkNotices} />
        )}
        {view === 'account' && <Account status={status} refresh={refresh} />}
        {view === 'settings' && (
          <SettingsScreen
            status={status}
            settings={settings}
            onSaved={setSettings}
            tab={tab}
            onTab={setTab}
          />
        )}
      </main>
    </div>
  );
}
