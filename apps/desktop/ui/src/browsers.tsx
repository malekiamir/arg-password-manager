// Browsers (docs/m3/DESIGN.md section 7): which of them may start Arg's helper, connecting one with
// a code, the connected ones, the list of fills, and the question after a limit.
import { useCallback, useEffect, useRef, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { Browsers, Fill, Limit, Pairing } from './types';
import { useClosed, when } from './shared';

const POLL_MS = 5000;
const PAIR_POLL_MS = 1000;
/** Lines of the list of fills before "Show all". */
const SHORT = 20;

export function BrowsersTab() {
  const [info, setInfo] = useState<Browsers | null>(null);
  const [fills, setFills] = useState<Fill[]>([]);
  const [all, setAll] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const [i, f] = await Promise.all([call<Browsers>('browsers'), call<Fill[]>('fills')]);
    setInfo(i);
    setFills(f);
  }, []);

  useEffect(() => {
    const tick = () => void load().catch((e) => setError(describe(e)));
    tick();
    const timer = setInterval(tick, POLL_MS);
    return () => clearInterval(timer);
  }, [load]);

  // The code has ended with the window (src/window.rs).
  useClosed(() => setConnecting(false));

  const act = async (cmd: string, args: Record<string, unknown>) => {
    setError(null);
    try {
      await call(cmd, args);
    } catch (e) {
      setError(describe(e));
    }
    // The switch shows what is, also after a failure.
    await load().catch(() => undefined);
  };

  if (connecting) {
    return (
      <Connect
        folder={info?.helper === 'asks' ? info.folder : null}
        onClose={() => {
          setConnecting(false);
          void load().catch(() => undefined);
        }}
      />
    );
  }
  if (!info) return error ? <p class="error">{error}</p> : <p class="muted">Loading…</p>;

  const on = info.programs.some((p) => p.state === 'on');
  const cannot = CANNOT[info.helper];

  return (
    <div>
      <h3>Browsers on this computer</h3>
      <p class="muted">
        Arg's extension reaches Arg through a small program, arg-host. A browser can start that
        program only if you turn the browser on here. Turning it off does not disconnect it: turned
        on again, it works as before.
      </p>
      {cannot && <div class="banner warn">{cannot}</div>}
      {!cannot && !info.listening && (
        <div class="banner warn">
          Browsers cannot reach Arg right now. Quit Arg and start it again.
        </div>
      )}
      {info.programs.map((p) => (
        <div key={p.code}>
          <label class="check">
            <input
              type="checkbox"
              checked={p.state === 'on'}
              disabled={(!!cannot || p.apart) && p.state === 'off'}
              onChange={(e) =>
                void act('set_browser_enabled', { browser: p.code, on: e.currentTarget.checked })
              }
            />
            {p.names.join(', ')}
          </label>
          {p.names.length > 1 && (
            <p class="hint">These look for Arg in the same place, so they share this switch.</p>
          )}
          {p.apart && (
            <p class="hint">
              This browser is a Snap or Flatpak, and Arg does not work with those. Install it from
              its maker's own packages to use it with Arg.
            </p>
          )}
          {p.state === 'denied' && (
            <p class="hint">
              Your system keeps Arg out of this browser's folder, so Arg cannot turn it on or off.
              On a Mac, open System Settings, Privacy &amp; Security, Files &amp; Folders, and allow
              Arg to use the data of this browser. Then try again here.
            </p>
          )}
          {p.state === 'other' && (
            <p class="hint">
              This browser starts another copy of Arg, or an older one. Turn it on to use this one.
              <button
                type="button"
                class="link"
                onClick={() => void act('set_browser_enabled', { browser: p.code, on: false })}
              >
                Turn it off
              </button>
            </p>
          )}
        </div>
      ))}
      {info.programs.length === 0 && info.helper !== 'unsupported' && (
        <p class="muted">
          Arg found none. It looks for Chrome, Firefox, Edge, Brave, Vivaldi and Chromium where
          programs are usually installed.
        </p>
      )}
      {info.helper === 'asks' && (
        <p class="hint">
          Arg is in your {info.folder} folder. So macOS asks whether “arg-host” may use the files
          there, and starts it only if you allow that. It does not ask if Arg is in the
          Applications folder.
        </p>
      )}

      <div class="section-head">
        <h3>Connected browsers</h3>
        <button type="button" class="primary" disabled={!on} onClick={() => setConnecting(true)}>
          Connect a browser
        </button>
      </div>
      {info.connected.length === 0 && (
        <p class="muted">
          {on || cannot || info.programs.length === 0
            ? 'None yet.'
            : 'None yet. Turn on a browser above first, then connect it.'}
        </p>
      )}
      {info.connected.map((b) => (
        <div key={b.id} class="field">
          <div class="field-value">
            <strong>{b.program}</strong>
            <span class="spacer" />
            <button
              type="button"
              class="danger"
              onClick={() => void act('disconnect_browser', { id: b.id })}
            >
              Disconnect
            </button>
          </div>
          <div class="hint">
            Connected {when(b.paired_at)}
            {b.last_used ? `, last used ${when(b.last_used)}` : ', not used yet'}
            {b.lifted_until ? `. Its limits are lifted until ${when(b.lifted_until)}` : ''}
          </div>
        </div>
      ))}

      <h3>What browsers got</h3>
      <p class="muted">
        Every login that a connected browser got or changed. The list stays on this device.
      </p>
      {fills.length === 0 && <p class="muted">Nothing yet.</p>}
      {fills.length > 0 && (
        <table class="fills">
          <tbody>
            {(all ? fills : fills.slice(0, SHORT)).map((f, i) => (
              <tr key={i}>
                <td class="muted">{minute(f.at)}</td>
                <td>{WHAT[f.what]}</td>
                <td class="title">
                  {f.title === null ? <i>deleted login</i> : f.title || '(untitled)'}
                </td>
                <td class="muted" title={f.program ?? undefined}>
                  {f.program === null ? 'disconnected' : plain(f.program, info.connected)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {!all && fills.length > SHORT && (
        <button type="button" class="link" onClick={() => setAll(true)}>
          Show all {fills.length}
        </button>
      )}
      {error && <p class="error">{error}</p>}
    </div>
  );
}

/** A program without who signed it or where it is, which the list of connected browsers above says.
 * Any program can call itself Chrome, so the rest stays if two of the connected ones have the same
 * name. */
function plain(program: string, connected: Browsers['connected']): string {
  const cut = (p: string) => p.replace(/, (signed by .*|not signed|\/.*)$/, '');
  const alike = connected.some((b) => b.program !== program && cut(b.program) === cut(program));
  return alike ? program : cut(program);
}

/** A time without its seconds. */
const minute = (ms: number) =>
  new Date(ms).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' });

/** Why no browser can be turned on. */
const CANNOT: Partial<Record<Browsers['helper'], string>> = {
  missing: 'The program arg-host is missing next to Arg. Install Arg again to use it in a browser.',
  temporary:
    'macOS runs Arg from a temporary place, where a browser cannot find it again. Move Arg to the Applications folder and start it again.',
  unsupported: 'Arg does not work with browsers on this system yet.',
};

const WHAT: Record<Fill['what'], string> = {
  filled: 'Filled',
  copied: 'Copied',
  saved: 'New login',
  updated: 'New password',
  address: 'New address',
};

/** Why a code ended without a browser (08 section 3.4). */
const ENDED: Record<NonNullable<Pairing['reason']>, string> = {
  time_up: 'Nobody used the code within 2 minutes, so it has ended.',
  wrong_codes:
    'Something tried to connect with a wrong code five times, so the code has ended. If that was not you, a program on this computer may be trying to get in.',
  declined: 'The program was not allowed, so nothing is connected.',
  not_saved:
    'Arg could not store the connection. It keeps at most 32 browsers: disconnect one that you no longer use, then try again.',
  interrupted: 'The browser went away before it was connected.',
};

function Connect({ folder, onClose }: { folder: string | null; onClose: () => void }) {
  const [code, setCode] = useState<string | null>(null);
  const [pairing, setPairing] = useState<Pairing | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // The last start of a code, so that leaving ends that code and not an earlier one.
  const started = useRef<Promise<void>>(Promise.resolve());

  const begin = useCallback(() => {
    const start = async () => {
      setMessage(null);
      setError(null);
      try {
        setCode(await call<string>('pair_begin'));
        setPairing(await call<Pairing>('pair_status'));
      } catch (e) {
        setError(describe(e));
      }
    };
    started.current = start();
  }, []);

  // Leaving this screen in any way ends the code.
  useEffect(() => {
    begin();
    return () => void started.current.then(() => call('pair_cancel')).catch(() => undefined);
  }, [begin]);

  const state = pairing?.state;
  useEffect(() => {
    if (state !== 'waiting' && state !== 'asking') return undefined;
    const timer = setInterval(() => {
      call<Pairing>('pair_status').then(setPairing, (e) => setError(describe(e)));
    }, PAIR_POLL_MS);
    return () => clearInterval(timer);
  }, [state]);

  const copy = async () => {
    try {
      await call('pair_copy_code');
      setMessage('Copied. Arg removes it from the clipboard when the code ends.');
    } catch (e) {
      setError(describe(e));
    }
  };

  const accept = async () => {
    try {
      await call('pair_accept');
    } catch (e) {
      setError(describe(e));
    }
  };

  const time = (s: number) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;

  return (
    <div>
      <h3>Connect a browser</h3>
      {state === 'waiting' && (
        <div>
          <ol class="todo">
            <li>
              In the browser, press the button of Arg's extension and choose “Connect this browser
              to Arg”.
            </li>
            <li>Paste this code there:</li>
          </ol>
          <p class="code mono">{code}</p>
          <div class="row">
            <button type="button" class="primary" onClick={copy}>
              Copy
            </button>
            <span class="muted">Works once, for {time(pairing?.seconds ?? 0)} more</span>
          </div>
          {(pairing?.failed ?? 0) > 0 && (
            <p class="error">
              A wrong code came in. After five of them this code ends ({pairing?.failed} so far).
            </p>
          )}
          <p class="hint">
            Give the code to nobody and type it nowhere else: whoever has it can connect a program
            on this computer to Arg.
          </p>
          {folder && (
            <p class="hint">
              If macOS asks whether “arg-host” may use files in your {folder} folder, choose Allow.
              Otherwise the browser cannot reach Arg.
            </p>
          )}
        </div>
      )}
      {state === 'asking' && (
        <div class="banner warn">
          <p>Arg does not know the program that wants to connect:</p>
          <p class="mono wrap">{pairing?.program}</p>
          <p>
            Is this the browser where you just pasted the code? If you allow it, it can ask Arg for
            your logins.
          </p>
          <div class="row">
            <button type="button" onClick={onClose}>
              Do not allow
            </button>
            <button type="button" class="primary" onClick={accept}>
              Allow
            </button>
          </div>
        </div>
      )}
      {state === 'connected' && (
        <div>
          <p>
            Connected: <strong>{pairing?.program}</strong>.
          </p>
          <p>To fill a login, press the button of Arg's extension on the login page.</p>
          <button type="button" class="primary" onClick={onClose}>
            Done
          </button>
        </div>
      )}
      {(state === 'ended' || state === 'none') && (
        <div>
          <p>{pairing?.reason ? ENDED[pairing.reason] : 'The code has ended.'}</p>
          <div class="row">
            <button type="button" onClick={onClose}>
              Close
            </button>
            <button type="button" class="primary" onClick={begin}>
              New code
            </button>
          </div>
        </div>
      )}
      {message && state === 'waiting' && <p class="hint">{message}</p>}
      {error && <p class="error">{error}</p>}
      {(state === 'waiting' || !state) && (
        <button type="button" onClick={onClose}>
          Cancel
        </button>
      )}
    </div>
  );
}

/** What the browser did, for the question (08 section 3.8). */
const STOPPED: Record<Limit['limit'], string> = {
  logins: 'asked for more than 10 different logins in 10 minutes, or more than 50 in a day.',
  requests: 'asked Arg more than 200 times in 10 minutes, or more than 1,000 times in a day.',
  changes: 'tried to change the same login more than 10 times in a day.',
};

/** The question after a limit. It stays until the user answers or Arg locks. */
export function LimitQuestion({ limit, onDone }: { limit: Limit; onDone: () => Promise<void> }) {
  const [error, setError] = useState<string | null>(null);
  const answer = async (cmd: string, args: Record<string, unknown> = {}) => {
    setError(null);
    try {
      await call(cmd, { id: limit.id, ...args });
    } catch (e) {
      setError(describe(e));
    }
    await onDone();
  };
  return (
    <div class="banner danger">
      <strong>{limit.program}</strong>, {STOPPED[limit.limit]} Arg stopped it. If that was not you,
      disconnect the browser.
      <div class="row">
        <button type="button" class="danger" onClick={() => answer('disconnect_browser')}>
          Disconnect
        </button>
        <button type="button" onClick={() => answer('answer_limit', { more: false })}>
          Keep the limit
        </button>
        <button type="button" onClick={() => answer('answer_limit', { more: true })}>
          It was me: {limit.limit === 'changes' ? 'allow 10 more' : 'no limits for one hour'}
        </button>
      </div>
      {error && <p class="error">{error}</p>}
    </div>
  );
}
