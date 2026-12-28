// src/channel.ts with the real WebAssembly module and a browser that these tests play: the
// recorded connections of docs/spec/vectors/08-extension, and an app that does not keep to the
// protocol (08 sections 2.4, 3.1, 3.3 and 3.11). test/browser runs it against the real app.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, mock, test } from 'node:test';

import { pair, readCode, Session, showArg, Trouble, type Why } from '../src/channel';

declare const ROOT: string;

const vectorsOf = (name: string): any[] =>
  JSON.parse(readFileSync(join(ROOT, `docs/spec/vectors/08-extension/${name}.json`), 'utf8')).vectors;
const unhex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'hex'));
const wrap = (hex: string): unknown => ({ frame: Buffer.from(hex, 'hex').toString('base64') });

const sessions = vectorsOf('session');
const pairings = vectorsOf('pairing');
const [whole] = sessions;
const { extension_id: ID, pairing_id, extension_private } = whole.inputs;
const RECORD = unhex(`0001${pairing_id}${extension_private}${whole.intermediates.app_public}`);

/** The app's side of the next connection: what it says to each frame, or that it hangs up. */
type Answers = (sent: string, n: number) => unknown;
let answers: Answers;
let draws: string[] = [];
let sent: string[] = [];
let ports: { open: boolean; say(message: unknown): void; hangUp(): void }[] = [];
let memories: WebAssembly.Memory[] = [];
const HANG_UP = Symbol('hang up');

/** Gives the recorded frames one after the other. */
const recorded =
  (frames: string[]): Answers =>
  (_, n) =>
    wrap(frames[n] ?? '');

const listeners = new Set<() => void>();
Object.assign(globalThis, {
  addEventListener: (_: string, f: () => void) => listeners.add(f),
  removeEventListener: (_: string, f: () => void) => listeners.delete(f),
  chrome: {
    runtime: {
      id: ID,
      getURL: (path: string) => path,
      connectNative(host: string) {
        assert.equal(host, 'dev.arg.host');
        let hear: (m: unknown) => void = () => undefined;
        let hearEnd = (): void => undefined;
        let n = 0;
        const port = {
          open: true,
          say: (m: unknown) => hear(m),
          hangUp() {
            port.open = false;
            hearEnd();
          },
        };
        ports.push(port);
        return {
          onMessage: { addListener: (f: typeof hear) => (hear = f) },
          onDisconnect: { addListener: (f: typeof hearEnd) => (hearEnd = f) },
          disconnect: () => (port.open = false),
          postMessage(m: { frame: string }) {
            assert.deepEqual(Object.keys(m), ['frame']);
            const frame = Buffer.from(m.frame, 'base64').toString('hex');
            sent.push(frame);
            const a = answers(frame, n++);
            queueMicrotask(() => (a === HANG_UP ? port.hangUp() : a !== undefined && hear(a)));
          },
        };
      },
    },
  },
});
mock.method(globalThis, 'fetch', async (path: string) => {
  assert.equal(path, 'arg_channel.wasm');
  return new Response(readFileSync(join(ROOT, 'target/extension/arg_channel.wasm')));
});
mock.method(crypto, 'getRandomValues', (into: Uint8Array) => {
  const draw = draws.shift();
  if (draw) into.set(unhex(draw));
  else into.fill(7);
  return into;
});
// Remembers the memory of every instance, to look at it afterwards.
const Instance = WebAssembly.Instance;
WebAssembly.Instance = class extends Instance {
  constructor(module: WebAssembly.Module, imports?: WebAssembly.Imports) {
    super(module, imports);
    memories.push(this.exports.memory as WebAssembly.Memory);
  }
};

beforeEach(() => {
  [draws, sent, ports, memories] = [[], [], [], []];
  answers = () => undefined;
});

const wiped = (): boolean =>
  memories.length > 0 && memories.every((m) => new Uint8Array(m.buffer).every((b) => b === 0));

/** The attempt fails for this reason, its port is closed, and its memory is overwritten. */
async function fails(why: Why, attempt: Promise<unknown>, what = ''): Promise<void> {
  const e = await attempt.then(
    () => assert.fail(`${what} worked`),
    (e: unknown) => e,
  );
  assert.ok(e instanceof Trouble, `${what}: ${e}`);
  assert.equal(e.why, why, what);
  assert.ok(ports.every((p) => !p.open) && wiped(), what);
}

const at = { page: 'https://login.example', frame: null };

test('a recorded session runs byte for byte, and leaves nothing in the memory', async () => {
  const frames: string[] = whole.outputs.frames;
  draws = whole.randomness.slice(0, 1);
  answers = recorded(frames.filter((_, n) => n % 2 === 1));
  const session = await Session.open(RECORD);
  const match = await session.ask({ type: 'match', address: at });
  assert.ok('done' in match);
  const [login] = match.done.logins;
  assert.ok(login);
  assert.equal(login.username, 'someone@login.example');
  const fill = await session.ask({ type: 'fill', address: at, login: login.login, fields: [1, 2] });
  assert.ok('done' in fill);
  assert.equal(fill.done.get(2), 'correct horse battery staple');
  assert.deepEqual(
    sent,
    frames.filter((_, n) => n % 2 === 0),
  );
  assert.ok(!wiped());
  session.close();
  assert.ok(wiped() && !ports[0]?.open);
  assert.equal(listeners.size, 0);
  await fails('closed', session.ask({ type: 'match', address: at }));
});

test('a second request waits for the answer to the first', async () => {
  const frames: string[] = whole.outputs.frames;
  draws = whole.randomness.slice(0, 1);
  answers = recorded(frames.filter((_, n) => n % 2 === 1));
  const session = await Session.open(RECORD);
  const login = unhex('3565f1608c3df5c5ce85bea126e96706e928f1be71bb5c2aa805cbbe7a4db20e');
  const [match, fill] = await Promise.all([
    session.ask({ type: 'match', address: at }),
    session.ask({ type: 'fill', address: at, login, fields: [1, 2] }),
  ]);
  assert.ok('done' in match && match.done.logins.length === 1);
  assert.ok('done' in fill && fill.done.get(2) === 'correct horse battery staple');
  session.close();
});

test('altered, replayed and foreign frames end a session', async () => {
  const all = sessions.filter((v) => v.inputs.side === 'extension');
  assert.equal(all.length, 13);
  for (const v of all) {
    draws = v.randomness.slice(0, 1);
    answers = recorded(v.inputs.received);
    const { pairing_id, extension_private, app_public } = v.inputs;
    const run = async (): Promise<void> => {
      const session = await Session.open(unhex(`0001${pairing_id}${extension_private}${app_public}`));
      const login = unhex('3565f1608c3df5c5ce85bea126e96706e928f1be71bb5c2aa805cbbe7a4db20e');
      await session.ask({ type: 'match', address: at });
      await session.ask({ type: 'fill', address: at, login, fields: [1, 2] });
      // The recorded frames are used up, and what follows is none.
      await session.ask({ type: 'match', address: at });
    };
    await fails('broken', run(), v.id);
  }
});

test('a pairing gives the record, or what the app said', async () => {
  for (const v of pairings.filter((v) => v.inputs.side !== 'app')) {
    draws = v.randomness.slice(0, 3);
    [sent, memories] = [[], []];
    const { frames } = v.outputs;
    answers = recorded(v.inputs.received ?? [frames[1], frames[3]]);
    let waited = 0;
    const paired = pair(v.inputs.code, () => (waited += 1));
    if (v.expect === 'reject') {
      await fails('broken', paired, v.id);
      continue;
    }
    const answer = v.intermediates.answer.slice(4);
    const problems: Record<string, string> = { '0006': 'declined', '0008': 'not_saved' };
    if (answer === '0001') assert.deepEqual(await paired, { record: RECORD });
    else assert.deepEqual(await paired, { problem: problems[answer] }, v.id);
    assert.deepEqual(sent, [frames[0], frames[2]]);
    assert.ok(waited === 1 && wiped(), v.id);
  }
});

test('each refusal has its reason', async () => {
  const reasons: [string, Why][] = [
    ['0001', 'update_arg'],
    ['0002', 'not_running'],
    ['0003', 'locked'],
    ['0004', 'not_paired'],
    ['0005', 'no_code'],
    ['0006', 'not_allowed'],
    ['0007', 'busy'],
    ['0008', 'failed'],
  ];
  for (const [code, why] of reasons) {
    answers = () => wrap(`00010005${code}`);
    await fails(why, Session.open(RECORD), why);
    await fails(why, pair(pairings[0].inputs.code, () => assert.fail()), why);
    await fails(why, showArg(), why);
  }
  // A frame of another version says who is behind.
  answers = () => wrap('000200050001');
  await fails('update_extension', Session.open(RECORD));
  answers = () => wrap('000000050001');
  await fails('update_arg', Session.open(RECORD));
});

test('a helper that cannot be started, goes away or says nothing', async () => {
  answers = () => HANG_UP;
  await fails('unreachable', Session.open(RECORD));
  // After the handshake it was there.
  draws = whole.randomness.slice(0, 1);
  answers = (_, n) => (n === 0 ? wrap(whole.outputs.frames[1]) : HANG_UP);
  const session = await Session.open(RECORD);
  await fails('closed', session.ask({ type: 'match', address: at }));
  // Silence.
  mock.timers.enable({ apis: ['setTimeout'] });
  try {
    let asked: () => void;
    const reached = new Promise<void>((r) => (asked = r));
    answers = () => void asked();
    const attempt = fails('timeout', Session.open(RECORD));
    await reached;
    mock.timers.tick(11_999);
    assert.ok(ports.at(-1)?.open);
    mock.timers.tick(1);
    await attempt;
  } finally {
    mock.timers.reset();
  }
  // The popup closes meanwhile.
  answers = () => {
    queueMicrotask(() => [...listeners].forEach((f) => f()));
  };
  await fails('closed', Session.open(RECORD));
});

test('a message that is not one frame ends the connection', async () => {
  // `shown`, with two bytes too many.
  const frame = 'AAEABgAA';
  const bad: unknown[] = [
    null,
    'AAEABg==',
    [],
    {},
    { frame: 1 },
    { frame, more: 1 },
    { Frame: frame },
    { frame: '' },
    { frame: 'AAEABg' },
    { frame: 'AAEABg=\n' },
    { frame: 'AAE_Bg==' },
    { frame: 'A'.repeat(87_396) },
    { frame },
  ];
  for (const message of bad) {
    answers = () => message;
    await fails('broken', showArg(), JSON.stringify(message)?.slice(0, 40));
  }
  answers = () => wrap('00010006');
  await showArg();
  assert.ok(wiped());

  // The app never speaks unasked (08 section 3.3, item 2).
  draws = whole.randomness.slice(0, 1);
  answers = recorded([whole.outputs.frames[1]]);
  const session = await Session.open(RECORD);
  ports.at(-1)?.say(wrap(whole.outputs.frames[3]));
  await fails('closed', session.ask({ type: 'match', address: at }));
  // `shown` is no answer to a handshake.
  answers = () => wrap('00010006');
  await fails('broken', Session.open(RECORD));
});

test('what the user pasted', async () => {
  const { code } = pairings[0].inputs;
  assert.equal(await readCode(` ${code.toLowerCase().replaceAll('-', ' ')} `), 'code');
  assert.equal(await readCode(code.slice(0, -1) + (code.endsWith('0') ? '1' : '0')), 'typo');
  assert.equal(await readCode(`ARGK1-${code}`), 'kit');
  for (const text of ['', 'hello', code.slice(5), 'x'.repeat(100_000)]) {
    assert.equal(await readCode(text), 'other', text.slice(0, 20));
  }
  assert.ok(wiped() && ports.length === 0);
});
