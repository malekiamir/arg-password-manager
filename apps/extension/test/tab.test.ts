// src/tab.ts and src/press.ts with a browser that these tests play: what no test in a real browser
// can time, such as a tab that moves on between two calls (08 section 3.9, E-2 and E-4).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import type { Session } from '../src/channel';
import type { Survey, Typed, Values } from '../src/page';
import { addressOf, create, fill, type Made, renew } from '../src/press';
import { look, type Page, read, still, watch, write } from '../src/tab';
import { heard, loginIn } from '../src/typed';
import { Field, type Login, type Request } from '../src/wire';

interface Injection {
  target: { tabId: number; allFrames?: boolean; documentIds?: string[] };
  injectImmediately?: boolean;
  files?: string[];
  args?: unknown[];
}

let scripts: Injection[] = [];
/** What the browser answers to each script. */
let browser: (i: Injection, n: number) => unknown;
Object.assign(globalThis, {
  chrome: {
    runtime: { id: 'arg' },
    scripting: {
      async executeScript(i: Injection) {
        scripts.push(i);
        return browser(i, scripts.length - 1);
      },
    },
  },
});

const fields = { username: true, password: true, code: false, fresh: false, maxLength: 0 };
const form = { state: 'login', ...fields } as const;
const main: Survey = {
  ...form,
  origin: 'https://bank.test',
  place: 'page',
  rank: 3,
  chosen: false,
  others: ['https://id.test'],
};
/** The page answers with `survey`, and each of `frames` with its own. */
const answers =
  (survey: Partial<Survey>, ...frames: Partial<Survey>[]): typeof browser =>
  (_, n) => {
    if (n === 0) return [{ documentId: 'D1', frameId: 0 }];
    const all = [survey, ...frames.map((f) => ({ place: 'same' as const, others: [], ...f }))];
    return all.map((s, i) => ({ documentId: `D${i + 1}`, frameId: i, result: { ...main, ...s } }));
  };
const lookAt = (url?: string, frame?: string): ReturnType<typeof look> => {
  scripts = [];
  return look({ id: 5, url }, frame);
};
const none = { state: 'none', username: false, password: false, rank: 0 } as const;
const fresh = { ...none, state: 'new', fresh: true } as const;

test('a page is looked at in the pressed tab', async () => {
  browser = answers({});
  assert.deepEqual(await lookAt('https://bank.test/login?next=1'), {
    tabId: 5,
    documentId: 'D1',
    mainId: 'D1',
    origin: 'https://bank.test',
    frame: null,
    form,
    others: ['https://id.test'],
  });
  const everywhere = { tabId: 5, allFrames: true };
  assert.deepEqual(
    scripts.map((s) => s.target),
    [{ tabId: 5 }, everywhere, everywhere],
  );
  // Only the page itself is waited for.
  assert.deepEqual(
    scripts.map((s) => s.injectImmediately),
    [undefined, true, true],
  );
  assert.deepEqual(scripts[0]?.files, ['page.js']);
});

/** Which document was picked, and what Arg found in it. */
async function picked(frame?: string): Promise<[string, string]> {
  const page = await lookAt('https://bank.test/', frame);
  assert.ok(!('cannot' in page));
  return [page.documentId, page.form.state];
}

test('of the documents of one site, the best form counts, then the one the user is in', async () => {
  browser = answers(none, {});
  assert.deepEqual(await picked(), ['D2', 'login']);
  // The first step of a login beside a whole form.
  browser = answers({ rank: 1 }, {});
  assert.deepEqual(await picked(), ['D2', 'login']);
  browser = answers({}, { rank: 1 });
  assert.deepEqual(await picked(), ['D1', 'login']);
  browser = answers({}, {});
  assert.deepEqual(await picked(), ['D1', 'several']);
  browser = answers({}, { chosen: true });
  assert.deepEqual(await picked(), ['D2', 'login']);
  browser = answers({ state: 'several', rank: 0 }, {});
  assert.equal((await picked())[1], 'several');
  browser = answers({ state: 'several', rank: 0 }, { chosen: true });
  assert.deepEqual(await picked(), ['D2', 'login']);
  browser = answers(none, { ...none, state: 'covered' });
  assert.deepEqual(await picked(), ['D2', 'covered']);
  browser = answers(none, none);
  assert.deepEqual(await picked(), ['D1', 'none']);
  // Where it is not certain which form is meant, there is nothing to fill.
  browser = answers({}, {});
  const page = await lookAt('https://bank.test/');
  assert.ok(!('cannot' in page));
  assert.deepEqual(page.form, { ...fields, state: 'several', username: false, password: false });
});

test('a form for a new password counts alone, or if the user is in it', async () => {
  browser = answers(none, fresh);
  assert.deepEqual(await picked(), ['D2', 'new']);
  browser = answers({}, fresh);
  assert.deepEqual(await picked(), ['D1', 'login']);
  browser = answers({}, { ...fresh, chosen: true });
  assert.deepEqual(await picked(), ['D2', 'new']);
  browser = answers(fresh, fresh);
  assert.equal((await picked())[1], 'several');
  browser = answers({ ...none, state: 'covered' }, fresh);
  assert.equal((await picked())[1], 'covered');
});

test('a frame of another site never counts as the page', async () => {
  const id = 'https://id.test';
  for (const survey of [
    { origin: id, place: 'other' },
    // Says that everything around it is of its site, or stands in a frame of another one.
    { origin: id, place: 'same' },
    { origin: 'https://bank.test', place: 'other' },
    { origin: 'https://bank.test', place: 'deeper' },
    { origin: 'null', place: 'same' },
  ] as const) {
    browser = answers(none, survey);
    assert.deepEqual(await picked(), ['D1', 'none'], JSON.stringify(survey));
  }
  // With the user's yes, only that site's frames in the page itself count, and not the page.
  browser = answers({}, { origin: id, place: 'deeper' }, { origin: id, place: 'other' });
  assert.deepEqual(await picked(id), ['D3', 'login']);
  const page = await lookAt('https://bank.test/', id);
  assert.ok(!('cannot' in page));
  assert.deepEqual([page.origin, page.frame, page.mainId], ['https://bank.test', id, 'D1']);
  assert.deepEqual(addressOf(page), { page: 'https://bank.test', frame: id });
  browser = answers({}, { origin: 'https://evil.test', place: 'other' });
  assert.deepEqual(await picked(id), ['D1', 'none']);
});

test('the tab and the document must have the same address', async () => {
  browser = answers({ origin: 'https://bank.test' });
  assert.deepEqual(await lookAt('https://other.test/'), { cannot: 'moving' });
  assert.deepEqual(await lookAt('https://bank.test:8443/'), { cannot: 'moving' });
  browser = answers({ origin: 'null' });
  assert.deepEqual(await lookAt('https://bank.test/'), { cannot: 'closed' });
  // Another page came between the first script and the second.
  const next = answers({});
  browser = (i, n) => (n === 0 ? [{ documentId: 'D0', frameId: 0 }] : next(i, n));
  assert.deepEqual(await lookAt('https://bank.test/'), { cannot: 'moving' });
});

test('no script goes into anything but an https page', async () => {
  browser = answers({});
  const cases: [string | undefined, string][] = [
    [undefined, 'no_web_page'],
    ['', 'no_web_page'],
    ['chrome://version/', 'no_web_page'],
    ['file:///tmp/a.html', 'no_web_page'],
    ['about:blank', 'no_web_page'],
    ['blob:https://bank.test/1', 'no_web_page'],
    ['data:text/html,x', 'no_web_page'],
    ['http://bank.test/', 'not_secure'],
  ];
  for (const [url, cannot] of cases) {
    assert.deepEqual(await lookAt(url), { cannot }, url);
    assert.equal(scripts.length, 0, url);
  }
});

test('a page that the browser protects', async () => {
  browser = () => {
    throw new Error('Cannot access contents of the page');
  };
  assert.deepEqual(await lookAt('https://bank.test/'), { cannot: 'closed' });
  browser = () => [];
  assert.deepEqual(await lookAt('https://bank.test/'), { cannot: 'closed' });
});

const page: Page = {
  tabId: 5,
  documentId: 'D2',
  mainId: 'D1',
  origin: 'https://bank.test',
  frame: null,
  form,
  others: [],
};
const login: Login = {
  login: new Uint8Array(32),
  title: 'Bank',
  username: 'ann',
  hasPassword: true,
  hasCode: false,
  mayCopy: true,
  mayChange: true,
};

test('values go to the document that was looked at, and nowhere else', async () => {
  scripts = [];
  const written = { username: false, password: true, code: false };
  browser = () => [{ result: written }];
  assert.deepEqual(await write(page, { password: 'pw' }), written);
  assert.deepEqual(scripts[0]?.target, { tabId: 5, documentIds: ['D2'] });
  browser = () => {
    throw new Error('No document with id D2');
  };
  assert.equal(await write(page, { password: 'pw' }), null);
  assert.equal(await read(page), null);
  assert.equal(await still(page), false);
  await watch(page);
  assert.deepEqual(new Set(scripts.map((s) => s.target.documentIds?.join())), new Set(['D2']));
});

test('a fill asks only for what the form and the login have', async () => {
  const run = async (
    survey: Partial<Page['form']>,
    of: Partial<Login>,
    written = { username: true, password: true, code: true },
  ): Promise<[number[] | null, unknown]> => {
    let asked: number[] | null = null;
    const session = {
      async ask(r: Request) {
        assert.equal(r.type, 'fill');
        if (r.type === 'fill') asked = r.fields;
        return { done: new Map((asked ?? []).map((f) => [f, `value ${f}`])) };
      },
    } as unknown as Session;
    browser = (i) => {
      const values = i.args?.[0] as object;
      assert.deepEqual(
        Object.keys(values),
        (asked ?? []).map((f) => ['username', 'password', 'code'][f - 1]),
      );
      return [{ result: written }];
    };
    const result = await fill(session, { ...page, form: { ...form, ...survey } }, {
      ...login,
      ...of,
    });
    return [asked, result];
  };
  assert.deepEqual(await run({}, {}), [[1, 2], 'filled']);
  assert.deepEqual(await run({ username: false }, {}), [[2], 'filled']);
  assert.deepEqual(await run({}, { username: '' }), [[2], 'filled']);
  const password = { missing: Field.password };
  assert.deepEqual(await run({}, { hasPassword: false }), [[1], password]);
  assert.deepEqual(await run({}, { username: '', hasPassword: false }), [null, password]);
  const half = { username: true, password: false, code: true };
  assert.deepEqual(await run({}, {}, half), [[1, 2], 'changed']);
  // A code beside the password is not needed by every login.
  const withCode = { hasCode: true };
  assert.deepEqual(await run({ code: true }, withCode), [[1, 2, 3], 'filled']);
  assert.deepEqual(await run({ code: true }, {}), [[1, 2], 'filled']);
  assert.deepEqual(await run({}, withCode), [[1, 2], 'filled']);
  // A form for one step of a login.
  const name = { username: true, password: false };
  assert.deepEqual(await run(name, withCode), [[1], 'filled']);
  assert.deepEqual(await run(name, { username: '' }), [null, { missing: Field.username }]);
  const code = { username: false, password: false, code: true };
  assert.deepEqual(await run(code, withCode), [[3], 'filled']);
  assert.deepEqual(await run(code, {}), [null, { missing: Field.code }]);
  const lost = { username: true, password: true, code: false };
  assert.deepEqual(await run(code, withCode, lost), [[3], 'changed']);
});

const typedNothing: Typed = { username: '', password: '', fresh: '' };

/** Creates or renews a password on a form, and says what was asked, what was written, and the end. */
async function made(
  survey: Partial<Page['form']>,
  typed: Partial<Typed>,
  what: { login?: Partial<Login>; username?: string },
  answers: { problem?: string; gone?: boolean; written?: object } = {},
): Promise<[string[], Values | null, Made]> {
  const asked: string[] = [];
  let values: Values | null = null;
  const now = { ...page, form: { ...form, ...survey } };
  browser = (i) => {
    if (!i.args?.length) return [{ result: answers.gone ? { ...now.form, fresh: false } : now.form }];
    values = i.args[0] as Values;
    return [{ result: { fresh: true, password: true, ...answers.written } }];
  };
  const session = {
    async ask(r: Request) {
      asked.push([r.type, 'username' in r ? r.username : '', 'maxLength' in r ? r.maxLength : ''].join(' ').trim());
      if (r.type === answers.problem) return { problem: 'limit' };
      if (r.type === 'fill') return { done: new Map([[Field.password, 'old']]) };
      if (r.type === 'renew') return { done: 'made' };
      return { done: { login: login.login, password: 'made' } };
    },
  } as unknown as Session;
  const t = { ...typedNothing, ...typed };
  const end = what.login
    ? await renew(session, now, t, { ...login, ...what.login })
    : await create(session, now, t, what.username ?? '');
  return [asked, values, end];
}

test('a new password is saved before it goes into the page', async () => {
  const signUp = { state: 'new', username: false, password: false, fresh: true, maxLength: 16 } as const;
  const saved = { saved: login.login };
  const ann = { username: 'ann' };
  const all = { username: 'ann', fresh: 'made' };
  assert.deepEqual(await made(signUp, {}, ann), [['create ann 16'], all, 'filled']);
  // What stands in the page's field for the user name stays there.
  assert.deepEqual(await made(signUp, ann, ann), [['create ann 16'], { fresh: 'made' }, 'filled']);
  assert.deepEqual(await made(signUp, {}, {}), [['create  16'], { fresh: 'made' }, 'filled']);
  const lost = { written: { fresh: false } };
  assert.deepEqual(await made(signUp, {}, ann, lost), [['create ann 16'], all, saved]);
  // Nothing is created for a form that has gone, and nothing written that was not saved.
  assert.deepEqual(await made(signUp, {}, ann, { gone: true }), [[], null, 'changed']);
  const refused = [['create ann 16'], null, { problem: 'limit' }];
  assert.deepEqual(await made(signUp, {}, ann, { problem: 'create' }), refused);
});

test('a new password for a login that Arg has', async () => {
  const change = { username: false, fresh: true } as const;
  const own = { login: {} };
  const both = { username: 'ann', password: 'old', fresh: 'made' };
  // The current one is asked for while it still is the current one.
  assert.deepEqual(await made(change, {}, own), [['fill', 'renew  0'], both, 'filled']);
  const { password, ...rest } = both;
  assert.deepEqual(await made(change, { password: 'x' }, own), [['renew  0'], rest, 'filled']);
  const none = { login: { hasPassword: false } };
  assert.deepEqual(await made(change, {}, none), [['renew  0'], rest, 'filled']);
  const signUp = { state: 'new', username: false, password: false, fresh: true } as const;
  assert.deepEqual(await made(signUp, {}, own), [['renew  0'], rest, 'filled']);
  assert.deepEqual(await made(change, {}, own, { problem: 'fill' }), [['fill'], null, { problem: 'limit' }]);
  const refused = [['fill', 'renew  0'], null, { problem: 'limit' }];
  assert.deepEqual(await made(change, {}, own, { problem: 'renew' }), refused);
  const half = await made(change, {}, own, { written: { password: false } });
  assert.deepEqual(half[2], { saved: login.login });
  assert.deepEqual(await made(change, {}, own, { gone: true }), [[], null, 'changed']);
});

test('what of a typed login goes to Arg', () => {
  const of = (typed: Partial<Typed>): unknown => loginIn({ ...typedNothing, ...typed });
  assert.equal(of({}), null);
  assert.equal(of({ username: 'ann' }), null);
  const typed = { username: 'ann', password: 'pw' };
  assert.deepEqual(of(typed), { username: 'ann', oldPassword: '', password: 'pw' });
  const next = { username: 'ann', oldPassword: 'pw', password: 'new' };
  assert.deepEqual(of({ ...typed, fresh: 'new' }), next);
  // The longest text that Arg takes, in bytes.
  assert.ok(of({ password: 'é'.repeat(512) }));
  assert.equal(of({ password: 'é'.repeat(513) }), null);
  assert.equal(of({ ...typed, username: 'a'.repeat(1025) }), null);
});

test('only a page, or a frame of its own site, says what was typed', () => {
  const typed = { username: 'ann', password: 'pw', fresh: '' };
  const url = 'https://bank.test/login';
  const sender = { id: 'arg', origin: 'https://bank.test', frameId: 0, tab: { url } };
  const login = { username: 'ann', oldPassword: '', password: 'pw' };
  const bank = { address: { page: 'https://bank.test', frame: null }, login };
  const message = { typed, origin: 'https://bank.test' };
  assert.deepEqual(heard(message, sender), bank);
  // The tab may have moved on since.
  assert.deepEqual(heard(message, { ...sender, tab: { url: 'https://next.test/' } }), bank);
  assert.deepEqual(heard(message, { ...sender, frameId: 3 }), bank);
  // So may the page, and then the browser names the next one, which must not get the login.
  assert.equal(heard(message, { ...sender, origin: 'https://next.test' }), null);
  assert.equal(heard({ typed, origin: 'https://evil.test' }, sender), null);
  assert.equal(heard({ typed }, sender), null);
  assert.equal(heard({ soon: true }, sender), null);
  for (const other of [
    { id: 'another' },
    { id: undefined },
    { origin: undefined },
    { origin: 'null' },
    { origin: 'http://bank.test' },
    { frameId: 3, tab: { url: 'https://shop.test/' } },
    { frameId: 3, tab: {} },
    { frameId: 3, tab: undefined },
    { frameId: undefined, tab: { url: 'https://shop.test/' } },
  ]) {
    assert.equal(heard(message, { ...sender, ...other }), null, JSON.stringify(other));
  }
  for (const m of [null, undefined, 'typed', {}]) assert.equal(heard(m, sender), null, JSON.stringify(m));
  for (const t of [null, 'x', {}, { ...typed, password: 1 }, { ...typed, fresh: null }]) {
    assert.equal(heard({ ...message, typed: t }, sender), null, JSON.stringify(t));
  }
});
