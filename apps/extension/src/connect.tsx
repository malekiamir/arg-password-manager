// The extension's own page that connects the browser to Arg (docs/spec/08-extension.md section
// 3.4), and says on which sites Arg asks by itself to save a login (src/sites.ts). No website can
// open or frame it.

import { render } from 'preact';
import { useEffect, useState } from 'preact/hooks';

import { pair, readCode, Session, showArg, Trouble } from './channel';
import { add, ALL, remove, sync } from './sites';
import { forget, load, save } from './store';
import { PROBLEM, WHY } from './texts';
import { mark } from './typed';

type View = 'loading' | 'form' | 'checking' | 'asking' | 'connected';

const NOT_A_CODE = {
  kit:
    'This looks like your Recovery Kit. Never paste it into a browser. ' +
    'Arg needs the short code from Settings, Browsers.',
  typo: 'There is a typing error in this code. Copy it from Arg again.',
  other: 'This is not a code from Arg. It has 28 letters and digits.',
} as const;

function App() {
  const [view, setView] = useState<View>('loading');
  const [problem, setProblem] = useState('');
  const [code, setCode] = useState('');

  // A stored pairing may have ended in Arg. A refusal alone deletes nothing here (08 section 2.4):
  // only a new pairing replaces the old one.
  const check = async (): Promise<void> => {
    const record = await load();
    if (!record) return setView('form');
    try {
      (await Session.open(record)).close();
      setView('connected');
    } catch (e) {
      const why = e instanceof Trouble ? e.why : 'broken';
      setProblem(WHY[why]);
      setView(why === 'not_paired' || why === 'not_allowed' ? 'form' : 'connected');
    }
  };
  useEffect(() => {
    void check().catch(() => setView('form'));
  }, []);

  const back = (text: string): void => {
    setProblem(text);
    setView('form');
  };

  const connect = async (): Promise<void> => {
    setProblem('');
    const kind = await readCode(code);
    if (kind !== 'code') {
      // A Recovery Kit does not stay on the screen.
      if (kind === 'kit') setCode('');
      setProblem(NOT_A_CODE[kind]);
      return;
    }
    setView('checking');
    try {
      const paired = await pair(code, () => setView('asking'));
      // It works once.
      setCode('');
      if ('problem' in paired) return back(PROBLEM[paired.problem]);
      await save(paired.record);
      setView('connected');
      // The first session makes the pairing last (08 section 3.4, step 7). If it fails now, the
      // next press opens one.
      const session = await Session.open(paired.record).catch(() => null);
      session?.close();
    } catch (e) {
      const why = e instanceof Trouble ? e.why : 'broken';
      back(why === 'failed' ? 'Arg did not accept this code. Copy it again.' : WHY[why]);
    }
  };

  const disconnect = async (): Promise<void> => {
    setView('loading');
    setProblem('');
    const record = await load();
    // Whatever Arg answers, this side forgets the pairing (08 section 3.7, `disconnect`).
    let told = false;
    if (record) {
      const session = await Session.open(record).catch(() => null);
      told = !!session && 'done' in (await session.ask({ type: 'disconnect' }).catch(() => ({})));
      session?.close();
    }
    await forget();
    // Without Arg there is no use for any access to a site.
    await remove(await sync()).catch(() => undefined);
    await mark(0);
    back(
      told
        ? 'Disconnected.'
        : 'Disconnected here. Arg could not be told: remove this browser in Arg too, under ' +
            'Settings, Browsers.',
    );
  };

  return (
    <main class="card">
      <h1>Arg</h1>
      {view === 'loading' && <p class="muted">One moment…</p>}
      {view === 'form' && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void connect();
          }}
        >
          <ol>
            <li>Open Arg and unlock it.</li>
            <li>Go to Settings, Browsers, and choose “Connect a browser”.</li>
            <li>Copy the code and paste it here. It works once, for two minutes.</li>
          </ol>
          <label>
            Code from Arg
            <input
              id="code"
              class="mono"
              value={code}
              onInput={(e) => setCode(e.currentTarget.value)}
              autocomplete="off"
              autocapitalize="characters"
              spellcheck={false}
              autofocus
            />
          </label>
          <button type="submit" class="primary" disabled={code.trim() === ''}>
            Connect
          </button>
        </form>
      )}
      {view === 'checking' && <p role="status">Connecting…</p>}
      {view === 'asking' && (
        <p role="status">Look at Arg’s window. It may ask whether you allow this browser.</p>
      )}
      {view === 'connected' && <Connected disconnect={() => void disconnect()} />}
      {problem !== '' && (
        <p class="note" role="alert">
          {problem}
        </p>
      )}
      {problem === WHY.locked && (
        <button type="button" onClick={() => void showArg().catch(() => undefined)}>
          Open Arg
        </button>
      )}
    </main>
  );
}

/** Firefox names a Mac's keys as a manifest does, where `Ctrl` is the Command key. */
function named(keys: string | undefined): string {
  if (!keys) return 'no keys yet';
  if (!FIREFOX || !navigator.platform.startsWith('Mac')) return keys;
  const names: Record<string, string> = { Ctrl: 'Command', MacCtrl: 'Control', Alt: 'Option' };
  return keys.replace(/\w+/g, (key) => names[key] ?? key);
}

/** Appears in one piece, so that the button does not move away from under the mouse. */
function Connected({ disconnect }: { disconnect: () => void }) {
  // The keys that the browser really gave to Arg: another program may have had them first.
  const [keys, setKeys] = useState<Map<string | undefined, string | undefined>>();
  const [sites, setSites] = useState<string[]>();
  useEffect(() => {
    void chrome.commands
      .getAll()
      .catch(() => [])
      .then((all) => setKeys(new Map(all.map((c) => [c.name, c.shortcut]))));
    void sync()
      .catch(() => [])
      .then(setSites);
  }, []);
  if (!keys || !sites) return <p class="muted">One moment…</p>;
  return (
    <>
      <p role="status">
        <b>This browser is connected to Arg.</b>
      </p>
      <p>
        Open a login page and press Arg’s button in the toolbar. Arg does nothing on a page before
        you press it, except on the sites that you choose below.
      </p>
      <p class="muted">
        Shortcuts: {named(keys.get('_execute_action'))} is the same as the button, and{' '}
        {named(keys.get('fill'))} fills at once if exactly one login matches. You can change them
        in the browser’s settings for extensions.
      </p>
      <button type="button" onClick={disconnect}>
        Disconnect
      </button>
      <Sites sites={sites} set={setSites} />
    </>
  );
}

/** Where Arg asks by itself to save a login. Below the buttons, because its length changes. */
function Sites({ sites, set }: { sites: string[]; set: (sites: string[]) => void }) {
  const all = sites.includes(ALL);
  const single = sites.filter((p) => p !== ALL);
  const off = (pattern: string): void => void remove([pattern]).then(set, () => undefined);
  return (
    <section>
      <h2>Ask to save logins</h2>
      <p>
        Arg can ask by itself whether to save a login. To do so, it notices when you send a login form
        on these sites, and marks its button in the toolbar. What you typed goes only to Arg on this
        computer, which forgets it after 5 minutes if you do not answer.
      </p>
      {single.length > 0 && (
        <ul class="sites">
          {single.map((pattern) => (
            <li key={pattern}>
              <span>{new URL(pattern.slice(0, -1)).host}</span>
              <button type="button" class="link" onClick={() => off(pattern)}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      {all ? (
        <p>
          On for <b>all sites</b>.{' '}
          <button type="button" onClick={() => off(ALL)}>
            Switch off for all sites
          </button>
        </p>
      ) : (
        <p>
          <button type="button" onClick={() => void add(ALL, sites).then(set, () => undefined)}>
            Switch on for all sites
          </button>
        </p>
      )}
      <p class="muted">For one site, use Arg’s button on its login page.</p>
    </section>
  );
}

const root = document.getElementById('app');
if (root) render(<App />, root);
