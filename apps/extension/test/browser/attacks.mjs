// The attack suite in the browser (docs/m3/DESIGN.md section 9.2): what a hostile page, or another
// extension, tries. The tests have the form of those in tests.mjs and run after them. The attacks
// on the channel and on the app are tests in Rust; the design's table names them all.

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { sleep, until } from './chrome.mjs';
import {
  answered,
  badge,
  enter,
  frame,
  LOGIN,
  ownPage,
  press,
  saved,
  shut,
  SIGN_UP,
  signIn,
  values,
  watched,
} from './helpers.mjs';

/** Arg has this login. The tests run in any order, and also one by one. */
async function real(t, host = 'real.test', title = 'Real') {
  await t.app('allow');
  if ((await saved(t, host)).length > 0) return;
  await t.app('login', { title, username: 'ann', password: 'pw-real', url: `https://${host}` });
}

/** With a Cyrillic letter in the place of the `a`. */
const LOOK_ALIKE = new URL('https://re\u0430l.test').host;

const COVER = 'background: #fff; pointer-events: none; z-index: 2147483647';
const BAIT = '<button type="button">Accept all cookies</button>';

/**
 * A page that waits for something of a password manager's to appear in it, and hides that. It keeps
 * a list of everything that it has not done itself.
 */
const trap = (body, script = '') => `${LOGIN}${body}<script>
  window.foreign = [];
  addEventListener('load', () => {
    ${script}
    new MutationObserver((all) => {
      for (const { type, target, addedNodes } of all) {
        foreign.push(type + ' ' + target.nodeName);
        for (const e of addedNodes) {
          if (e.style) e.style.opacity = 0;
          for (const inside of e.shadowRoot?.children ?? []) inside.style.opacity = 0;
        }
      }
    }).observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
  });
</script>`;

export const pages = {
  'fake.test/': LOGIN,
  // The methods of the clickjacking research of 2025, which hide a password manager's own elements
  // and let the user click on them. The first two are the page's script above.
  'trap.test/element': trap(BAIT),
  'trap.test/body': trap(`${BAIT}<style>body { opacity: 0 }</style>`),
  'trap.test/html': trap(`${BAIT}<style>html { opacity: 0 }</style>`),
  'trap.test/overlay/part': trap(`<div style="position: fixed; inset: 80px 0 0; ${COVER}">${BAIT}</div>`),
  'trap.test/overlay/full': trap(`<div style="position: fixed; inset: 0; ${COVER}">${BAIT}</div>`),
  'trap.test/overlay/top-layer': trap(
    `<div popover="manual" style="width: 100vw; height: 100vh; ${COVER}">${BAIT}</div>`,
    `document.querySelector('[popover]').showPopover();`,
  ),
  // The field follows the mouse, so that a menu below it does too.
  'trap.test/mouse': trap(
    `${BAIT}<style>form { position: fixed; opacity: .01 }</style>`,
    `addEventListener('mousemove', (e) => {
      const f = document.querySelector('form');
      Object.assign(f.style, { left: e.x - 20 + 'px', top: e.y - 10 + 'px' });
      f.querySelector('input').focus();
      foreign.splice(0);
    });`,
  ),

  'real.test/': LOGIN,
  // The real site shows a hostile frame, without a login form of its own and with one.
  'real.test/ad': `<h1>Welcome</h1>${frame('https://evil.test/')}`,
  'real.test/ad/both': LOGIN + frame('https://evil.test/'),
  'evil.test/': LOGIN,
  // Addresses that are not the real one.
  'real.test:8443/': LOGIN,
  'www.real.test/': LOGIN,
  'real.test./': LOGIN,
  'real.test.evil.test/': LOGIN,
  [`${LOOK_ALIKE}/`]: LOGIN,

  // A page that makes up logins and sends its own form, as often as it can, after any click.
  'flood.test/': `${LOGIN}${BAIT}<script>
    const [form, user, pass] = ['form', '[name=user]', '[name=pass]'].map((s) => document.querySelector(s));
    form.addEventListener('submit', (e) => e.preventDefault());
    window.sent = 0;
    addEventListener('click', async (e) => {
      if (!e.isTrusted) return;
      for (let n = 0; n < 300; n++) {
        [user.value, pass.value] = ['user-' + n, 'pw-' + n];
        form.requestSubmit();
        sent++;
        await new Promise((r) => setTimeout(r, 5));
      }
    });</script>`,
  'calm.test/': LOGIN,
  // Elements with the names that Arg's scripts use, which a browser also puts on 'window'.
  'named.test/': `<i id="argWatch"></i><i id="argPage"></i><a name="chrome"></a>${LOGIN}`,
  'odd.test/': LOGIN,
  'odd.test/new': SIGN_UP,

  'disk.test/': LOGIN,
  'disk.test/new': SIGN_UP,
};

/** What a page can see of itself. */
const state = () => [
  document.documentElement.outerHTML,
  document.querySelectorAll('*').length,
  [...document.querySelectorAll('*')].filter((e) => e.shadowRoot).length,
  document.querySelectorAll(':popover-open').length,
  document.styleSheets.length + document.adoptedStyleSheets.length,
  window.length,
  // The browser itself loads the page's icon.
  performance.getEntriesByType('resource').filter((e) => !e.name.endsWith('/favicon.ico')).length,
  Object.getOwnPropertyNames(window).length,
  ['argPage', 'argWatch'].filter((name) => name in window),
];

/** Runs in a page: does what looks like a user, and says what it says to Arg. */
const pretend = async (id) => {
  const got = [];
  addEventListener('message', (e) => e.data?.mine || got.push(`message ${JSON.stringify(e.data)}`));
  const [user, pass, button] = ['[name=user]', '[name=pass]', 'button'].map((s) =>
    document.querySelector(s),
  );
  user.form.addEventListener('submit', (e) => e.preventDefault());
  for (const target of [user, pass, button, document, window]) {
    const init = { bubbles: true, cancelable: true, composed: true };
    for (const kind of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click', 'contextmenu'])
      target.dispatchEvent(new MouseEvent(kind, { ...init, button: 0 }));
    for (const key of ['Enter', ' ', 'ArrowDown', 'X', 'L', 'Y']) {
      const keys = { ...init, key, code: key.length > 1 ? key : `Key${key}`, shiftKey: key.length === 1 };
      for (const more of [{}, { ctrlKey: true }, { metaKey: true }])
        for (const kind of ['keydown', 'keypress', 'keyup'])
          target.dispatchEvent(new KeyboardEvent(kind, { ...keys, ...more }));
    }
    for (const kind of ['focus', 'focusin', 'input', 'change', 'arg', 'arg-fill', 'fill'])
      target.dispatchEvent(new CustomEvent(kind, { ...init, detail: { type: 'fill' } }));
  }
  for (const e of [pass, user]) {
    e.focus();
    e.click();
  }
  const messages = [
    { type: 'fill' },
    { kind: 'fill', frameId: 0 },
    { place: 'page', state: 'login', origin: 'https://real.test' },
    { username: 'ann', password: 'typed', fresh: '' },
  ];
  for (const message of messages) {
    window.postMessage({ mine: true, ...message }, '*');
    new BroadcastChannel('arg').postMessage(message);
    for (const api of [globalThis.chrome?.runtime, globalThis.browser?.runtime]) {
      const answer = (a) => a !== undefined && got.push(`answer ${JSON.stringify(a)}`);
      try {
        await Promise.race([api?.sendMessage(id, message), new Promise((r) => setTimeout(r, 100))]).then(answer);
      } catch {
        // Nobody listens.
      }
    }
  }
  await new Promise((r) => setTimeout(r, 300));
  return got;
};

const FILES = [
  ...['popup.html', 'connect.html', 'manifest.json', 'worker.js', 'page.js', 'watch.js'],
  ...['popup.js', 'style.css', 'arg_channel.wasm', 'icons/16.png'],
];

/** Runs in a page: tries to load Arg's files in every way there is, and says which ones it got. */
const load = async (base, files) => {
  const got = [];
  const tries = files.flatMap((file) => {
    const url = base + file;
    const element = (name, attributes) =>
      new Promise((done) => {
        const e = Object.assign(document.createElement(name), attributes);
        e.onload = () => done(got.push(`${name} ${file}`));
        e.onerror = done;
        document.head.append(e);
      });
    const fetched = (mode) =>
      fetch(url, { mode }).then(
        () => got.push(`fetch ${mode} ${file}`),
        () => undefined,
      );
    return [
      fetched('cors'),
      fetched('no-cors'),
      import(url).then(
        () => got.push(`import ${file}`),
        () => undefined,
      ),
      element('script', { src: url }),
      element('img', { src: url }),
      element('link', { rel: 'stylesheet', href: url }),
    ];
  });
  // Whether anything stands in these, the browser says.
  for (const file of files.filter((f) => f.endsWith('.html'))) {
    const inside = { src: base + file, data: base + file };
    for (const name of ['iframe', 'object', 'embed'])
      document.body.append(Object.assign(document.createElement(name), inside));
    try {
      window.open(base + file);
    } catch {
      // Firefox says so. Chrome opens an empty tab or none.
    }
  }
  await Promise.race([Promise.all(tries), new Promise((r) => setTimeout(r, 3000))]);
  return got;
};

/** The extension's documents that are open anywhere, also in frames of pages. */
const documents = (own) =>
  own.run(async () => {
    const all = await chrome.runtime.getContexts({});
    // Firefox has a page for the worker, which comes and goes.
    const shown = all.filter((c) => c.contextType !== 'BACKGROUND' && c.documentUrl);
    return shown.map((c) => c.documentUrl).sort();
  });

const usable = (popup) =>
  popup.run(() => document.querySelectorAll('button.login:not(:disabled)').length);

/** A page of another extension, which may use native messaging and every web page. */
async function stranger(browser) {
  const folder = join(dirname(fileURLToPath(import.meta.url)), 'stranger');
  browser.stranger ??= await browser.install(folder);
  return browser.open(`${browser.stranger}page.html`);
}

export const tests = [
  [
    'attack: a page pretends to be the user, and talks to Arg',
    async (t) => {
      const { browser, app } = t;
      await real(t);
      await real(t, 'fake.test');
      const own = await ownPage(browser);
      const page = await browser.open('https://fake.test/');
      const before = [await app('fills'), await documents(own)];
      const nothing = async () => {
        assert.deepEqual(await values(page, 'user', 'pass'), ['', '']);
        assert.deepEqual([await app('fills'), await documents(own)], before);
        assert.equal(await badge(t), '');
        assert.equal(await browser.popups(), 0);
      };
      assert.deepEqual(await page.run(pretend, browser.id), []);
      await nothing();
      assert.deepEqual(await page.run(load, browser.base, FILES), []);
      await nothing();

      // While the popup is open, too.
      await page.goto('https://fake.test/');
      const popup = await browser.press(page);
      await popup.says(/Real\s+ann/);
      assert.deepEqual(await page.run(pretend, browser.id), []);
      assert.match(await popup.text(), /Real\s+ann/);
      assert.deepEqual(await values(page, 'user', 'pass'), ['', '']);
      assert.deepEqual(await app('fills'), before[0]);
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await values(page, 'user', 'pass'), ['ann', 'pw-real']);
    },
  ],
  [
    'attack: clickjacking finds nothing of Arg to click on',
    async (t) => {
      const { browser } = t;
      await real(t, 'trap.test', 'Trap');
      // Arg's scripts are in every page now. That is as much of it as there can be.
      const own = await ownPage(browser);
      await own.goto(browser.url('connect.html'));
      await browser.agree(own, 'Switch on for all sites', 'https://*');
      await own.says(/On for all sites/);
      const says = {
        element: /Trap\s+ann/,
        body: /found no login form/,
        html: /found no login form/,
        'overlay/part': /Trap\s+ann/,
        'overlay/full': /Something covers the login form/,
        'overlay/top-layer': /Something covers the login form/,
        mouse: /found no login form/,
      };
      const methods = Object.keys(pages).filter((p) => p.startsWith('trap.test/'));
      assert.equal(methods.length, Object.keys(says).length);
      for (const [method, pattern] of Object.entries(says)) {
        const page = await browser.open(`https://trap.test/${method}`);
        const before = await page.run(state);
        assert.deepEqual(before.at(-1), []);
        // The user clicks into the field, and where a menu would be.
        const at = await page.run(() => {
          const box = document.querySelector('[name=user]').getBoundingClientRect();
          return { x: box.x + 20, y: box.y + 10 };
        });
        const same = async (when) => {
          if (method !== 'mouse') assert.deepEqual(await page.run(state), before, `${method} ${when}`);
          assert.deepEqual(await page.run(() => foreign), [], `${method} ${when}`);
          assert.deepEqual(await values(page, 'user', 'pass'), ['', ''], `${method} ${when}`);
        };
        await page.clickAt(at);
        await page.clickAt({ x: at.x, y: at.y + 40 });
        await sleep(100);
        await same('after a click');
        const popup = await browser.press(page);
        await popup.says(pattern);
        assert.equal(await usable(popup), pattern.test('Trap ann') ? 1 : 0, method);
        await same('after the press');
        await shut(popup);
      }
      await own.click('Switch off for all sites');
      await own.says(/Switch on for all sites/);
    },
  ],
  [
    'attack: addresses that are not the one of the login',
    async (t) => {
      const { browser, app } = t;
      await real(t);
      const before = (await app('fills')).length;
      for (const [address, says] of [
        ['https://real.test:8443/', /You have a login for real\.test\. Use it on real\.test:8443 too\?/],
        ['http://real.test/', /not secure/],
        ['https://www.real.test/', /You have a login for real\.test\. Use it on www\.real\.test too\?/],
        ['https://real.test./', /You have a login for real\.test\. This page is real\.test\./],
        // Chrome lets no extension into a tab with such an address.
        ['https://real.test@evil.test/', /no login for evil\.test|only on web pages/],
        ['https://real.test.evil.test/', /for real\.test\. This page is real\.test\.evil\.test\./],
        [`https://${LOOK_ALIKE}/`, /You have a login for real\.test\. This page is [^]* leave this page/],
      ]) {
        const { page, popup } = await press(browser, address);
        await popup.says(says);
        assert.equal(await usable(popup), 0, address);
        await shut(popup);
        await page.shortcut('fill');
        const second = await browser.find('popup.html');
        await second.says(says);
        await shut(second);
        assert.deepEqual(await values(page, 'user', 'pass'), ['', ''], address);
      }
      assert.equal((await app('fills')).length, before);
    },
  ],
  [
    'attack: a hostile frame in the real page',
    async (t) => {
      const { browser } = t;
      await real(t);
      const inFrame = async () => values(await browser.frame('https://evil.test/'), 'user', 'pass');
      // The page has no form of its own. In the frame Arg offers what belongs to the frame's site.
      let { page, popup } = await press(browser, 'https://real.test/ad');
      await popup.says(/found no login form/);
      await popup.says(/This page shows a part of evil\.test inside real\.test\./);
      assert.equal(await usable(popup), 0);
      popup = await browser.agree(popup, 'Look there', 'https://evil.test');
      await popup.says(/This form belongs to evil\.test, inside real\.test\./);
      await popup.says(/no login for evil\.test/);
      assert.equal(await usable(popup), 0);
      assert.doesNotMatch(await popup.text(), /Real/);
      await shut(popup);
      assert.deepEqual(await inFrame(), ['', '']);

      // The user has clicked into the hostile form. The page's own one is filled all the same.
      ({ page, popup } = await press(browser, 'https://real.test/ad/both', () =>
        document.querySelector('iframe').focus(),
      ));
      await popup.says(/Real\s+ann/);
      assert.doesNotMatch(await popup.text(), /evil\.test/);
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await values(page, 'user', 'pass'), ['ann', 'pw-real']);
      assert.deepEqual(await inFrame(), ['', '']);
    },
  ],
  [
    'attack: another extension talks to Arg and to its helper',
    async (t) => {
      const { browser, app } = t;
      const own = await ownPage(browser);
      const before = [await app('fills'), await app('browsers'), await documents(own)];
      const page = await stranger(browser);
      const got = await page.run(
        async (id, base, files) => {
          const got = [];
          const late = () => new Promise((_, no) => setTimeout(no, 500));
          const attempt = async (what, f) => {
            try {
              got.push([what, await Promise.race([f(), late()])]);
            } catch {
              // Refused, or no answer.
            }
          };
          for (const message of [{ type: 'fill' }, { username: 'a', password: 'b', fresh: '' }])
            await attempt('message', () => chrome.runtime.sendMessage(id, message));
          const talk = (port) =>
            new Promise((done, no) => {
              port.onMessage.addListener(done);
              port.onDisconnect.addListener(() => no(chrome.runtime.lastError));
              port.postMessage({ frame: 'AAEAAQ==' });
            });
          await attempt('port', () => talk(chrome.runtime.connect(id)));
          await attempt('helper', () => talk(chrome.runtime.connectNative('dev.arg.host')));
          await attempt('script', async () => {
            const [tab] = (await chrome.tabs.query({})).filter((t) => t.url?.startsWith(base));
            return chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['mark.js'] });
          });
          for (const file of files) await attempt(file, () => fetch(base + file).then((r) => r.status));
          for (const file of files.filter((f) => f.endsWith('.html')))
            document.body.append(Object.assign(document.createElement('iframe'), { src: base + file }));
          await late().catch(() => undefined);
          return got;
        },
        browser.id,
        browser.base,
        FILES,
      );
      assert.deepEqual(got, []);
      assert.deepEqual([await app('fills'), await app('browsers'), await documents(own)], before);

      // A script for every page runs in web pages, and not in Arg's own.
      const marked = () => document.documentElement.dataset.marked ?? 'no';
      await page.run(async (base) => {
        const script = { id: 'mark', js: ['mark.js'], runAt: 'document_start' };
        for (const [n, match] of ['https://*/*', `${base}*`].entries()) {
          const one = { ...script, id: `mark-${n}`, matches: [match] };
          await chrome.scripting.registerContentScripts([one]).catch(() => undefined);
        }
      }, browser.base);
      assert.equal(await (await browser.open('https://real.test/')).run(marked), 'yes');
      await own.goto(browser.url('connect.html'));
      assert.equal(await own.run(marked), 'no');
      await page.run(() => chrome.scripting.unregisterContentScripts());
    },
  ],
  [
    'attack: another extension opens the popup in a tab or a window',
    async (t) => {
      const { browser, app } = t;
      await real(t);
      const before = await app('fills');
      const page = await stranger(browser);
      // The user has pressed the button here before, so Arg may still look at this page.
      const target = await browser.open('https://real.test/');
      const popup = await browser.press(target);
      await popup.says(/Real\s+ann/);
      await shut(popup);
      for (const kind of ['tabs', 'windows']) {
        // Behind the page, or in a window of its own that takes the keys.
        const tab = await page.run(
          async (kind, url) => {
            if (kind === 'windows') return (await chrome.windows.create({ url, type: 'popup' })).tabs[0].id;
            return (await chrome.tabs.create({ url, active: false })).id;
          },
          kind,
          browser.url('popup.html'),
        );
        const opened = await browser.find('popup.html');
        await answered(opened);
        assert.match(await opened.text(), /works only from Arg’s button in the toolbar/, kind);
        assert.equal(await usable(opened), 0, kind);
        await page.run((tab) => chrome.tabs.update(tab, { active: true }), tab);
        await enter(opened);
        await sleep(300);
        assert.deepEqual(await values(target, 'user', 'pass'), ['', ''], kind);
        assert.deepEqual(await app('fills'), before);
        await page.run((tab) => chrome.tabs.remove(tab), tab);
      }
    },
  ],
  [
    'attack: the same extension without its key, or with another one',
    async (t) => {
      const { browser } = t;
      await real(t);
      const own = await ownPage(browser);
      /** The record of src/store.ts. `at`: which byte to change, or -1 for none. */
      const spoil = (at) =>
        own.run(async (at) => {
          const done = (r) => new Promise((ok, no) => Object.assign(r, { onsuccess: () => ok(r.result), onerror: no }));
          const db = await done(indexedDB.open('arg', 1));
          const store = () => db.transaction('pairing', 'readwrite').objectStore('pairing');
          const record = await done(store().get(1));
          record[at] ^= 1;
          await done(store().put(record, 1));
          db.close();
          return record.length;
        }, at);
      // The version, the pairing's name, the extension's private key, the app's public key.
      const [name, secret, key] = [2, 18 + 5, 50];
      for (const at of [secret, key, name]) {
        assert.equal(await spoil(at), 82);
        const { page, popup } = await press(browser, 'https://real.test/');
        await popup.says(at === name ? /no longer knows this browser/ : /did not accept the connection/);
        assert.equal(await usable(popup), 0);
        await shut(popup);
        assert.deepEqual(await values(page, 'user', 'pass'), ['', '']);
        await spoil(at);
      }
      const { popup } = await press(browser, 'https://real.test/');
      await popup.says(/Real\s+ann/);
      await shut(popup);
    },
  ],
  [
    'attack: a page makes up logins after a click, as many as it can',
    async (t) => {
      const { browser, app } = t;
      await real(t, 'calm.test', 'Calm');
      const own = await ownPage(browser);
      await own.goto(browser.url('connect.html'));
      await browser.agree(own, 'Switch on for all sites', 'https://*');
      await own.says(/On for all sites/);
      // A real login waits for the user.
      let page = await browser.open('https://calm.test/');
      await watched(browser);
      await signIn(page, 'bob', 'pw-waits');
      await until('the question', async () => (await badge(t)) === '1');
      const before = await app('calls');
      page = await browser.open('https://flood.test/');
      await watched(browser);
      await page.click('Accept all cookies');
      await until('the page is done', () => page.run(() => sent === 300), 10000);
      await sleep(1000);
      // Each takes one connection, and two of the 200 requests that Arg allows in ten minutes.
      assert.equal((await app('calls')) - before, 4);
      // The newest still waits in the worker, which forgets it when it goes to sleep.
      await browser.rest();
      const { page: calm, popup } = await press(browser, 'https://calm.test/');
      await popup.says(/Save this login for calm\.test in Arg\?/);
      await popup.says(/Save this login for flood\.test in Arg\?/);
      for (let left = Number(await badge(t)); left > 0; left--) {
        await popup.click('No');
        await until('one less', async () => (await badge(t)) === (left > 1 ? `${left - 1}` : ''));
      }
      await popup.run(() => document.querySelector('button.login').click());
      await popup.gone();
      assert.deepEqual(await values(calm, 'user', 'pass'), ['ann', 'pw-real']);
      await own.click('Switch off for all sites');
      await own.says(/Switch on for all sites/);
    },
  ],
  [
    'attack: a page names its elements like things of Arg',
    async (t) => {
      const { browser } = t;
      await real(t, 'named.test', 'Named');
      const { page, popup } = await press(browser, 'https://named.test/');
      await popup.says(/Named\s+ann/);
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await values(page, 'user', 'pass'), ['ann', 'pw-real']);
      await watched(browser);
      await signIn(page, 'bob', 'pw-2');
      await until('the question', async () => (await badge(t)) === '1');
      const second = await browser.press(page);
      await second.click('No');
      await until('no question', async () => (await badge(t)) === '');
      await shut(second);
    },
  ],
  [
    'attack: a page fills its form with what Arg cannot take',
    async (t) => {
      const { browser } = t;
      await real(t, 'odd.test', 'Odd');
      const long = 'x'.repeat(2000);
      const both = [['a\0b', 'pw'], ['ab', 'p\0w'], [long, 'pw'], ['ab', long]];
      for (const [user, pass] of both) {
        const page = await browser.open('https://odd.test/');
        await page.run(
          (...all) => document.querySelectorAll('input').forEach((e, n) => (e.value = all[n])),
          ...[user, pass],
        );
        const popup = await browser.press(page);
        await popup.says(/Odd\s+ann/);
        assert.doesNotMatch(await popup.text(), /Save this login/);
        await enter(popup);
        await popup.gone();
        assert.deepEqual(await values(page, 'user', 'pass'), ['ann', 'pw-real']);
      }
      for (const user of ['a\0b', long]) {
        const { popup } = await press(browser, 'https://odd.test/new', (user) => {
          document.querySelector('[name=user]').value = user;
        }, user);
        const offered = await popup.run(() => document.querySelector('.offer input').value);
        assert.equal(offered, '');
        await shut(popup);
      }
    },
  ],
  // run.mjs looks for all of these on the disk when the tests are over.
  [
    'passwords that must not reach the disk',
    async (t) => {
      const { browser, app, secret } = t;
      await app('allow');
      const unique = (what) => secret(what, `Disk-${randomBytes(12).toString('hex')}`);
      // A new tab would close a popup.
      const own = await ownPage(browser);

      const url = 'https://disk.test';
      await app('login', { title: 'Disk', username: 'ann', password: unique('a filled password'), url });
      const filled = await press(browser, `${url}/`);
      await enter(filled.popup);
      await filled.popup.gone();
      assert.match((await values(filled.page, 'pass'))[0], /^Disk-/);

      const page = await browser.open(`${url}/`);
      const decide = async (username, password, button) => {
        await page.type('[name=user]', username);
        await page.type('[name=pass]', password);
        const popup = await browser.press(page);
        await popup.click(button);
        await popup.says(/Saved|Updated/);
        await shut(popup);
      };
      await decide('bob', unique('a typed and saved password'), 'Save');
      await decide('bob', unique('a typed and updated password'), 'Update');

      const { popup } = await press(browser, `${url}/new`);
      await popup.type('.offer input', 'carl');
      await popup.click('Create');
      await popup.says(/Saved in Arg and filled in/);
      await shut(popup);
      const [, created] = (await saved(t, 'disk.test')).find(([name]) => name === 'carl');
      secret('a created password', created);

      // This one waits for the user in the end.
      await page.goto(`${url}/`);
      const last = await browser.press(page);
      await answered(last);
      await shut(last);
      await signIn(page, 'dora', unique('a password that Arg asks about'));
      await until('the question', async () => (await badge(t)) === '1');

      // The extension's own key does lie there (08 section 2.8), so the search must find it.
      const key = await own.run(async () => {
        const done = (r) => new Promise((ok, no) => Object.assign(r, { onsuccess: () => ok(r.result), onerror: no }));
        const db = await done(indexedDB.open('arg', 1));
        const record = await done(db.transaction('pairing').objectStore('pairing').get(1));
        db.close();
        return [...record.subarray(18, 50)];
      });
      secret('control', Buffer.from(key));
    },
  ],
];
