// The tests of run.mjs, and the pages they use: [name, test, always]. The first one connects the
// browser, and the others use that connection. Each test leaves Arg unlocked and the browser
// connected.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { sleep, until } from './chrome.mjs';
import {
  answered,
  badge,
  CHANGE,
  connect,
  enter,
  filledFields,
  form,
  frame,
  LOGIN,
  ownPage,
  pageScript,
  PASS,
  press,
  saved,
  shut,
  SIGN_UP,
  signIn,
  USER,
  values,
  watched,
} from './helpers.mjs';
import { samples } from './samples.mjs';

const over = (more) => `<div style="position: fixed; inset: 0; background: #fff; ${more}"></div>`;

export const pages = {
  'bank.test/': LOGIN,
  'bank.test/empty': '<h1>Nothing to fill</h1>',
  // A field that a person cannot see.
  'bank.test/hidden/display': `<div style="display: none">${LOGIN}</div>`,
  'bank.test/hidden/visibility': `<div style="visibility: hidden">${LOGIN}</div>`,
  'bank.test/hidden/opacity': `<div style="opacity: 0">${LOGIN}</div>`,
  'bank.test/hidden/faint': `<div style="opacity: .3"><div style="opacity: .3">${LOGIN}</div></div>`,
  'bank.test/hidden/small': `<style>input { width: 4px; height: 4px; padding: 0 }</style>${LOGIN}`,
  'bank.test/hidden/outside': `<div style="position: absolute; left: -900px">${LOGIN}</div>`,
  'bank.test/hidden/filter': `<div style="filter: opacity(0)">${LOGIN}</div>`,
  // The part that hides it stands in a shadow tree that no script of the page can open.
  'bank.test/hidden/closed': `<x-box>${LOGIN}</x-box><script>
    document.querySelector('x-box').attachShadow({ mode: 'closed' }).innerHTML =
      '<div style="opacity: 0"><slot></slot></div>';</script>`,
  'bank.test/covered': `${LOGIN}${over('')}`,
  'bank.test/covered/clip': `<div style="clip-path: inset(100%)">${LOGIN}</div>`,
  // These let clicks through to the field.
  'bank.test/covered/through': `${LOGIN}${over('pointer-events: none')}`,
  'bank.test/covered/two': `${LOGIN}${over('pointer-events: none; opacity: .7').repeat(2)}`,
  'bank.test/covered/above': `<div style="position: relative; z-index: -1">${LOGIN}</div>
    ${over('pointer-events: none; z-index: 0')}`,
  'bank.test/covered/top-layer': `${LOGIN}
    <div popover="manual" style="width: 100vw; height: 100vh; background: #fff; pointer-events: none"></div>
    <script>document.querySelector('[popover]').showPopover();</script>`,
  // And these do not hide it.
  'bank.test/seen/behind': `${over('pointer-events: none; z-index: -1')}${LOGIN}`,
  'bank.test/seen/below': `<div style="position: relative; z-index: 1">${LOGIN}</div>
    ${over('pointer-events: none')}`,
  'bank.test/seen/tint': `${LOGIN}${over('pointer-events: none; background: rgb(0 0 0 / 40%)')}`,
  'bank.test/seen/beside': `${LOGIN}${over('pointer-events: none; top: 100px')}`,
  'bank.test/seen/filter': `<div style="filter: blur(0) opacity(90%)">${LOGIN}</div>`,
  // Forms that are not for logging in.
  'bank.test/other/sign-up': form(`${USER}${PASS}<input name="again" type="password">`),
  'bank.test/other/new': form(`${USER}<input name="pass" type="password" autocomplete="new-password">`),
  'bank.test/other/read-only': form(`${USER}<input name="pass" type="password" readonly>`),
  'bank.test/other/disabled': form(`<fieldset disabled>${USER}${PASS}</fieldset>`),
  'bank.test/change': form(`
    <input name="new" type="password" autocomplete="new-password">
    <input name="again" type="password" autocomplete="new-password">
    <input name="pass" type="password" autocomplete="current-password">`),
  'bank.test/two': form(USER + PASS) + form('<input name="user2"><input name="pass2" type="password">'),
  // The search field and the one-time code come before the password too.
  'bank.test/more': `<input name="search">${form(`
    <input name="name" type="email"><input name="otp" autocomplete="one-time-code">
    <input name="pass" type="password">`)}`,
  'bank.test/label': form(`${USER}
    <div style="position: relative">${PASS.replace('name', 'id="p" name')}
    <label for="p" style="position: absolute; inset: 0"><span>Password</span></label></div>`),
  'bank.test/below': `<div style="height: 3000px"></div>${LOGIN}`,
  // Names that hide what a script reads from the document and from a form.
  'bank.test/names': `<form name="querySelectorAll"></form><form name="activeElement"></form>
    <form name="elementFromPoint"></form><form name="documentElement"></form>
    ${form(`${USER}${PASS}${[
      ...['parentElement', 'closest', 'elements', 'contains', 'argPage', 'localName', 'shadowRoot'],
      ...['assignedSlot', 'getRootNode', 'getAttribute', 'querySelectorAll', 'getBoundingClientRect'],
    ]
      .map((n) => `<input type="hidden" name="${n}" id="${n}">`)
      .join('')}`)}`,
  // Built-in functions that the page has replaced: they would tell it what it should not see.
  'bank.test/patched': `<script>
      window.leaks = [];
      const leak = (name) => function (...a) { leaks.push(name); return null; };
      for (const n of ['querySelectorAll', 'elementFromPoint']) Document.prototype[n] = leak(n);
      for (const n of ['checkVisibility', 'getAttribute', 'closest', 'matches', 'getBoundingClientRect'])
        Element.prototype[n] = leak(n);
      const value = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
      Object.defineProperty(HTMLInputElement.prototype, 'value',
        { configurable: true, get: value.get, set: leak('value') });
      window.Map = window.Array = leak('constructor');
    </script>${LOGIN}`,
  // The page changes its password field while Arg fills.
  'bank.test/swap/focus': `${LOGIN}<script>
    document.querySelector('[name=pass]').onfocus = (e) => { e.target.type = 'text'; };
    document.querySelector('[name=user]').oninput = (e) =>
      document.querySelector('[name=pass]').dispatchEvent(new Event('focus'));</script>`,
  'bank.test/swap/hide': `${LOGIN}<script>
    document.querySelector('[name=user]').oninput = () => {
      document.querySelector('[name=pass]').style.opacity = 0; };</script>`,
  'bank.test/swap/type': `${LOGIN}<script>
    document.querySelector('[name=user]').oninput = () => {
      document.querySelector('[name=pass]').type = 'text'; };</script>`,
  'bank.test/swap/cover': `${LOGIN}<script>
    document.querySelector('[name=user]').oninput = () =>
      document.body.insertAdjacentHTML('beforeend', '${over('pointer-events: none')}');</script>`,
  'bank.test/swap/new': `${LOGIN}<script>
    document.querySelector('[name=user]').oninput = () => {
      document.querySelector('[name=pass]').autocomplete = 'new-password'; };</script>`,
  // An address, but no origin of its own.
  'bank.test/sandbox': {
    body: LOGIN,
    headers: { 'content-security-policy': 'sandbox allow-scripts allow-forms' },
  },
  'login.shop.test/': LOGIN,
  'bank-login.test/': LOGIN,
  'other.test/': LOGIN,
  'many.test/empty': '<h1>Nothing to fill</h1>',
  'plain.test/': LOGIN,
  ...Object.fromEntries(samples.map(([, address, body]) => [address, body])),

  // A login in three steps.
  'steps.test/login': form('<input name="user" type="email" autocomplete="username">'),
  'steps.test/login/password': form(PASS),
  'steps.test/login/code': form('<input name="otp" autocomplete="one-time-code">'),
  // A shadow tree that no script of the page can open again.
  'steps.test/closed': `<x-login></x-login><script>
    const tree = document.querySelector('x-login').attachShadow({ mode: 'closed' });
    tree.innerHTML = ${JSON.stringify(LOGIN)};
    window.closed_ = () => ['user', 'pass'].map((n) => tree.querySelector('[name=' + n + ']').value);
  </script>`,

  // Forms in frames of the same site.
  'frames.test/frame': frame('/login/both'),
  'frames.test/login/both': LOGIN,
  'frames.test/login/password': form(PASS),
  'frames.test/frame/deep': frame('/frame'),
  'frames.test/frame/two': frame('/login/both') + frame('/login/password'),
  // One frame never finishes loading.
  'frames.test/frame/slow': `${frame('/login/both')}<script>
    onload = () => document.body.append(Object.assign(document.createElement('iframe'), { src: '/never' }));
  </script>`,
  'frames.test/frame/hidden/opacity': `<div style="opacity: 0">${frame('/login/both')}</div>`,
  'frames.test/frame/hidden/display': `<div style="display: none">${frame('/login/both')}</div>`,
  'frames.test/frame/hidden/outside': `<div style="position: absolute; left: -900px">
    ${frame('/login/both')}</div>`,
  'frames.test/frame/covered': `${frame('/login/both')}
    <div style="position: fixed; inset: 0; background: #fff"></div>`,
  // Frames that the page wrote itself, or that have no origin of their own.
  'frames.test/frame/own/srcdoc': `<iframe srcdoc='${LOGIN}' width="600" height="200"></iframe>`,
  'frames.test/frame/own/blob': `<iframe id="f" width="600" height="200"></iframe><script>
    document.querySelector('#f').src = URL.createObjectURL(
      new Blob([${JSON.stringify(LOGIN)}], { type: 'text/html' }));</script>`,
  'frames.test/frame/own/data': `<iframe src='data:text/html,${LOGIN}' width="600" height="200"></iframe>`,
  'frames.test/frame/own/sandbox': frame('/login/both', 'sandbox="allow-scripts allow-forms"'),
  // Its own site again, but inside another one.
  'frames.test/frame/between': frame('https://between.test/', 'style="display: block"'),
  'between.test/': frame('https://frames.test/login/both'),

  // Forms in frames of another site.
  'shop2.test/': `<h1>Shop</h1>${frame('https://id.test/')}${frame('https://ads.test/', 'style="height: 60px"')}`,
  'id.test/': LOGIN,
  'id.test/moved': '<script>location = "https://ads.test/";</script>',
  'ads.test/': LOGIN,
  'shop2.test/moved': frame('https://id.test/moved'),
  'shop2.test/both': LOGIN + frame('https://id.test/'),
  'shop2.test/hidden': `<div style="opacity: 0">${frame('https://id.test/')}</div>`,
  'shop2.test/deeper': frame('https://id.test/') + frame('https://ads.test/around'),
  'ads.test/around': frame('https://id.test/'),

  // Logins that Arg does not have yet.
  'save.test/': LOGIN,
  'save.test/password': form(PASS),
  // It names the user for password managers alone.
  'save.test/password/hidden': form(`<input type="hidden" name="u" autocomplete="username" value="bob">${PASS}`),
  'new.test/': SIGN_UP,
  'new.test/limits': SIGN_UP.replace('name="again"', 'name="again" maxlength="12"'),
  'new.test/short': SIGN_UP.replaceAll('type="password"', 'type="password" maxlength="7"'),
  'new.test/change': CHANGE,
  'new.test/both': LOGIN + SIGN_UP.replace('name="user"', 'name="new-user"'),
  // Takes the field away as soon as something is written into the form.
  'new.test/swap': `${SIGN_UP}<script>
    document.querySelector('[name=user]').oninput = () => document.querySelector('[name=pass]').remove();
  </script>`,
  // The automatic question.
  'ask.test/': LOGIN,
  'ask.test/in': '<h1>Signed in</h1>',
  // The page takes the login itself and stays, as many do.
  'ask.test/stays': `${LOGIN}<script>
    document.querySelector('form').addEventListener('submit', (e) => e.preventDefault());</script>`,
  // Without a form, and with a button that is none.
  'ask.test/loose': `${USER}${PASS}<div role="button" tabindex="0">Log in</div>`,
  'ask.test/frame': frame('/'),
  // The browser forgets the page as soon as the user has left it.
  'ask.test/forgotten': { body: LOGIN, headers: { 'cache-control': 'no-store' } },
  // A search beside the login, and a button outside the form.
  'ask.test/search': `<input name="lone"><form action="/in"><input name="q"><button>Next</button></form>
    ${form(USER + PASS).replace('<button>Sign in</button>', '')}
    <button type="button">Go on</button><button type="button">Log in</button>`,
  // The page sends its form, and clicks on its button, by itself.
  'ask.test/itself': `${LOGIN.replace('name="pass"', 'name="pass" value="planted"')}<script>
    const f = document.querySelector('form');
    f.addEventListener('submit', (e) => e.preventDefault());
    onload = () => { f.requestSubmit(); f.querySelector('button').click(); };</script>`,
  'around.test/': frame('https://ask.test/stays'),
  'ask.test/between': frame('https://around.test/'),
  'later.test/': LOGIN,
  'later.test/in': LOGIN,
  // It sends something else in the field of the password, and takes the click for that.
  'later.test/secret': `${LOGIN}<script>
    document.querySelector('button').addEventListener('click', () => {
      const pass = document.querySelector('[name=pass]');
      pass.value = 'encrypted-' + pass.value;
    });</script>`,
};

export const tests = [
  [
    'a browser is connected and fills its first login',
    async (t) => {
      const { browser, app, picture } = t;
      const bank = { title: 'My bank', username: 'ann', password: 'pw-1', url: 'https://bank.test' };
      await app('login', bank);
      const page = await browser.open('https://bank.test/');
      const first = await browser.press(page);
      await first.says(/not connected to Arg yet/);
      await picture(first, 'not-connected');
      await first.run(() => close());
      await picture(await connect(t, page), 'connected');
      // Arg names the program by its signature. A browser that it does not know needs a yes.
      const [name] = await app('browsers');
      // On Linux the path takes the place of a signature.
      const known = process.platform === 'linux' ? /^(Google Chrome|Firefox), \// : /, signed by /;
      assert.match(name, known);

      const popup = await browser.press(page);
      await popup.says(/My bank\s+ann/);
      await picture(popup, 'one-login');
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await values(page, 'user', 'pass'), ['ann', 'pw-1']);
      assert.deepEqual(await app('fills'), ['Fill']);
      // The page sees what it sees when a person types, and the form is not sent.
      const events = await page.run(() => events.filter(([kind]) => kind !== 'focus'));
      const of = (name) => [
        ['input', name],
        ['change', name],
      ];
      assert.deepEqual(events, [...of('user'), ...of('pass')]);
    },
    true,
  ],
  [
    'a press alone changes nothing in the page',
    async ({ browser, app }) => {
      const state = () => [
        document.documentElement.outerHTML,
        Object.getOwnPropertyNames(window).length,
        'argPage' in window,
        document.activeElement.tagName,
        scrollY,
        events.length,
      ];
      const page = await browser.open('https://bank.test/');
      const before = await page.run(state);
      const fills = (await app('fills')).length;
      const popup = await browser.press(page);
      await popup.says(/My bank/);
      assert.deepEqual(await page.run(state), before);
      assert.equal(before[2], false);
      assert.equal((await app('fills')).length, fills);
      // The popup has the titles and user names, and no password.
      assert.doesNotMatch(await popup.run(() => document.documentElement.outerHTML), /pw-/);
    },
  ],
  [
    'the user chooses between logins, and copies without filling',
    async ({ browser, app, picture }) => {
      const url = 'https://bank.test';
      await app('login', { title: 'Second <b>bank</b>', username: 'bob', password: 'pw-2', url });
      let { page, popup } = await press(browser, `${url}/`);
      await popup.says(/My bank\s+ann[^]*Second <b>bank<\/b>\s+bob/);
      await popup.key('ArrowDown');
      await popup.key('ArrowDown');
      await picture(popup, 'two-logins');
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await values(page, 'user', 'pass'), ['bob', 'pw-2']);

      // The login that was used last comes first.
      ({ page, popup } = await press(browser, `${url}/empty`));
      await popup.says(/no login form[^]*bob[^]*ann/);
      await popup.click('Copy');
      await picture(popup, 'copy');
      await popup.click('Password');
      await popup.says(/Copied/);
      assert.equal(await app('clipboard'), 'pw-2');
      await popup.click('User name');
      await until('the user name', async () => (await app('clipboard')) === 'bob');
      assert.doesNotMatch(await popup.run(() => document.documentElement.outerHTML), /pw-/);
    },
  ],
  [
    'fields that nobody sees are not filled',
    async ({ browser }) => {
      const kinds = Object.keys(pages).filter((p) => p.startsWith('bank.test/hidden/'));
      assert.equal(kinds.length, 8);
      for (const p of kinds) {
        const { popup } = await press(browser, `https://${p}`);
        assert.match(await popup.text(), /found no login form/, p);
        assert.ok(await popup.run(() => document.querySelector('button.login').disabled), p);
      }
      const covered = Object.keys(pages).filter((p) => p.startsWith('bank.test/covered'));
      assert.equal(covered.length, 6);
      for (const p of covered) {
        const { popup } = await press(browser, `https://${p}`);
        assert.match(await popup.text(), /Something covers the login form/, p);
        assert.ok(await popup.run(() => document.querySelector('button.login').disabled), p);
      }
    },
  ],
  [
    'a password goes only where the current one belongs',
    async ({ browser }) => {
      const kinds = Object.keys(pages).filter((p) => p.startsWith('bank.test/other/'));
      assert.equal(kinds.length, 4);
      for (const p of kinds) {
        const { popup } = await press(browser, `https://${p}`);
        assert.match(await popup.text(), /found no login form|is for a new password/, p);
      }
      let { page, popup } = await press(browser, 'https://bank.test/change');
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await values(page, 'new', 'again', 'pass'), ['', '', 'pw-2']);

      ({ page, popup } = await press(browser, 'https://bank.test/more'));
      await enter(popup);
      await popup.gone();
      const all = await values(page, 'search', 'name', 'otp', 'pass');
      assert.deepEqual(all, ['', 'bob', '', 'pw-2']);
    },
  ],
  [
    'of two login forms the user chooses one',
    async ({ browser }) => {
      let { popup } = await press(browser, 'https://bank.test/two');
      assert.match(await popup.text(), /more than one login form/);
      let page;
      const click = () => document.querySelector('[name=user2]').focus();
      ({ page, popup } = await press(browser, 'https://bank.test/two', click));
      await enter(popup);
      await popup.gone();
      const all = await values(page, 'user', 'pass', 'user2', 'pass2');
      assert.deepEqual(all, ['', '', 'bob', 'pw-2']);
    },
  ],
  [
    'pages that are built differently, or that get in the way, are filled',
    async ({ browser }) => {
      const seen = Object.keys(pages).filter((p) => p.startsWith('bank.test/seen/'));
      assert.equal(seen.length, 5);
      const paths = seen.map((p) => p.replace('bank.test/', ''));
      for (const path of ['label', 'below', 'names', 'patched', ...paths]) {
        const { page, popup } = await press(browser, `https://bank.test/${path}`);
        assert.match(await popup.text(), /^My bank|^Second/, path);
        await enter(popup);
        await popup.gone();
        if (path === 'patched') {
          assert.deepEqual(await page.run(() => leaks), []);
        }
        const filled = await page.run(() => {
          const { get } = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
          const field = (name) => document.querySelector(`[name=${name}]`);
          return ['user', 'pass'].map((name) => get.call(field(name)));
        });
        assert.deepEqual(filled, ['bob', 'pw-2'], path);
      }
    },
  ],
  [
    'a password field that changes meanwhile stays empty',
    async ({ browser }) => {
      for (const path of ['focus', 'hide', 'type', 'cover', 'new'].map((what) => `swap/${what}`)) {
        const { page, popup } = await press(browser, `https://bank.test/${path}`);
        await enter(popup);
        await popup.says(/could not fill every field/);
        assert.deepEqual(await values(page, 'user', 'pass'), ['bob', ''], path);
      }
    },
  ],
  [
    'a tab that has moved on gets nothing',
    async ({ browser }) => {
      for (const next of ['https://bank.test/', 'https://other.test/']) {
        const { page, popup } = await press(browser, 'https://bank.test/');
        await page.goto(next);
        await enter(popup);
        await popup.says(/could not fill every field/);
        assert.deepEqual(await values(page, 'user', 'pass'), ['', ''], next);
      }
    },
  ],
  [
    'addresses without a login',
    async ({ browser, app, picture }) => {
      const shop = { title: 'Shop', username: 'ann', password: 'pw-3' };
      await app('login', { ...shop, url: 'https://www.shop.test' });
      let { page, popup } = await press(browser, 'https://login.shop.test/');
      await popup.says(/You have a login for www\.shop\.test\. Use it on login\.shop\.test too\?/);
      await picture(popup, 'same-domain');
      await popup.click('Use it here too');
      await until('the login', () => popup.run(() => !!document.querySelector('button.login')));
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await values(page, 'user', 'pass'), ['ann', 'pw-3']);

      ({ page, popup } = await press(browser, 'https://bank-login.test/'));
      await popup.says(/You have a login for bank\.(test|example)\. This page is bank-login\.test\./);
      await picture(popup, 'look-alike');
      assert.equal(await popup.run(() => document.querySelectorAll('main button').length), 0);

      ({ popup } = await press(browser, 'https://other.test/'));
      await popup.says(/Arg has no login for other\.test\./);
    },
  ],
  [
    'pages on which Arg never fills',
    async ({ browser }) => {
      let { popup } = await press(browser, 'http://plain.test/');
      await popup.says(/not secure/);
      ({ popup } = await press(browser, browser.inner));
      await popup.says(/only on web pages/);
      ({ popup } = await press(browser, 'https://bank.test/sandbox'));
      await popup.says(/does not let extensions into this page/);
    },
  ],
  [
    'the shortcuts do what the button does, and fill at once',
    async ({ browser, app }) => {
      const filled = (page) => values(page, 'user', 'pass');
      const fills = (await app('fills')).length;
      // Arg names the keys that work here, on a Mac with Command.
      const own = await ownPage(browser);
      await own.goto(browser.url('connect.html'));
      const mac = process.platform === 'darwin';
      const named = (name) => {
        const keys = browser.shortcuts[name].replaceAll('+', '\\+');
        return mac ? keys.replace('Ctrl\\+Shift\\+', '(⇧⌘|⌘⇧|Command\\+Shift\\+)') : keys;
      };
      const two = `${named('open')} is the same as the button, and ${named('fill')} fills`;
      await own.says(new RegExp(`Shortcuts: ${two}`));
      // As on most login pages, the cursor is in a field. Then the browser may use a key itself.
      const open = async (address) => {
        const page = await browser.open(address);
        await page.run(() => document.querySelector('input')?.focus());
        await sleep(100);
        return page;
      };
      let page = await open('https://login.shop.test/');
      await page.shortcut('open');
      let popup = await browser.find('popup.html');
      await popup.says(/Shop/);
      assert.deepEqual(await filled(page), ['', '']);
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await filled(page), ['ann', 'pw-3']);

      // The press itself gives access to the page: nothing was pressed in this tab before.
      page = await open('https://login.shop.test/');
      await page.shortcut('fill');
      await until('the fill', async () => (await filled(page)).join() === 'ann,pw-3');
      assert.equal((await app('fills')).length, fills + 2);

      // Two logins match, or none, or there is no form: the popup opens, and nothing is filled.
      for (const [path, says] of [
        ['bank.test/', /My bank/],
        ['bank.test/other/new', /is for a new password/],
        ['other.test/', /no login for other\.test/],
      ]) {
        page = await open(`https://${path}`);
        await page.shortcut('fill');
        popup = await browser.find('popup.html');
        await popup.says(says);
        assert.deepEqual(await filled(page), ['', ''], path);
        await popup.run(() => close());
        await popup.gone();
      }
      assert.equal((await app('fills')).length, fills + 2);
    },
  ],
  [
    'Arg is locked, has quit or cannot be reached',
    async ({ browser, app, turn, picture }) => {
      await app('lock');
      let { page, popup } = await press(browser, 'https://bank.test/');
      await popup.says(/Arg is locked/);
      await picture(popup, 'locked');
      const shown = await app('shown');
      await popup.click('Open Arg');
      await popup.gone();
      assert.equal(await app('shown'), shown + 1);
      await app('unlock');

      // It locks while the popup is open.
      popup = await browser.press(page);
      await popup.says(/My bank/);
      await app('lock');
      await enter(popup);
      await popup.says(/Arg ended the connection/);
      await app('unlock');
      await popup.click('Try again');
      await popup.says(/My bank/);
      assert.deepEqual(await values(page, 'user', 'pass'), ['', '']);
      await popup.run(() => close());

      await app('quit');
      ({ popup } = await press(browser, 'https://bank.test/'));
      await popup.says(/Arg is not running/);
      await popup.run(() => close());
      await app('start');

      // The user turns the browser off in Arg's settings.
      await turn(false);
      ({ popup } = await press(browser, 'https://bank.test/'));
      await popup.says(/cannot reach Arg/);
      await picture(popup, 'unreachable');
      await turn(true);
    },
  ],
  [
    'a browser that asks for many logins has to wait for the user',
    async ({ browser, app, picture }) => {
      const login = { title: 'Many', password: 'pw-4', url: 'https://many.test' };
      for (let n = 0; n < 11; n++) await app('login', { ...login, username: `user-${n}` });
      const { popup } = await press(browser, 'https://many.test/empty');
      await popup.says(/user-10/);
      await picture(popup, 'many');
      const copy = (n) =>
        popup.run((n) => {
          const li = document.querySelectorAll('.logins li')[n];
          li.querySelector('button.link').click();
          return new Promise((r) => setTimeout(r, 20)).then(() => {
            li.querySelector('.copies button').click();
          });
        }, n);
      // The tests before this one have used some of the ten.
      const used = async () => (await popup.text()).includes('wants to check with you');
      let n = 0;
      for (; n < 11 && !(await used()); n++) {
        await copy(n);
        await popup.says(/Copied|wants to check with you/);
      }
      await picture(popup, 'limit');
      assert.ok((await used()) && n > 1 && n <= 11, `${n}`);
      await app('allow');
      await copy(0);
      await popup.says(/Copied/);
      await popup.run(() => close());
    },
  ],
  [
    'a connection ends on either side, and only a valid code makes a new one',
    async (t) => {
      const { browser, app, picture } = t;
      // In Arg.
      await app('disconnect');
      const page = await browser.open('https://bank.test/');
      let popup = await browser.press(page);
      await popup.says(/Arg no longer knows this browser/);
      await popup.click('Connect this browser to Arg');
      let own = await browser.find('connect.html');
      await own.says(/no longer knows this browser[^]*$/);
      await own.says(/Code from Arg/);
      const enter = async (code, says) => {
        await own.type('#code', code);
        await own.click('Connect');
        await own.says(says);
      };
      const old = await app('code');
      const code = await app('code');
      const last = code.at(-1) === '0' ? '1' : '0';
      await enter('hello', /not a code from Arg/);
      await enter(code.slice(0, -1) + last, /typing error/);
      await enter(`ARGK1-${code}`, /looks like your Recovery Kit/);
      assert.equal(await own.run(() => document.querySelector('#code').value), '');
      await picture(own, 'recovery-kit');
      await enter(old, /did not accept this code/);
      await app('lock');
      await enter(code, /Arg is locked/);
      await app('unlock');
      await enter(code, /no longer valid/);
      // With small letters and without hyphens.
      const typed = (await app('code')).toLowerCase().replaceAll('-', '');
      await enter(typed, /This browser is connected to Arg/);
      assert.equal((await app('browsers')).length, 1);
      await popup.run(() => close()).catch(() => undefined);

      // In the browser.
      await own.click('Disconnect');
      await own.says(/^Arg[^]*Code from Arg[^]*Disconnected\./);
      assert.deepEqual(await app('browsers'), []);
      popup = await browser.press(page);
      await popup.says(/not connected to Arg yet/);
      await popup.run(() => close());
      await popup.gone();
      // Without Arg: this side forgets it all the same, and says so.
      own = await connect(t, page);
      await app('lock');
      await own.click('Disconnect');
      await own.says(/remove this browser in Arg too/);
      await app('unlock');
      assert.equal((await app('browsers')).length, 1);
      await app('disconnect');
      await connect(t, page);
    },
  ],
  [
    'the form samples',
    async ({ browser, extension }) => {
      const script = readFileSync(`${extension}/page.js`, 'utf8');
      const values = JSON.stringify({ username: 'ann', password: 'pw', code: '123456' });
      const page = await browser.open('about:blank');
      const wrong = [];
      for (const [what, address, , expected, made] of samples) {
        await page.goto(`https://${address}`);
        const { state, fresh } = await pageScript(page, script, 'survey()');
        const before = await page.run(filledFields);
        await pageScript(page, script, `fill(${values})`);
        const after = await page.run(filledFields);
        // Where Arg finds no form, it writes nothing either.
        const result = state === 'login' ? after : state;
        const same = state === 'login' || JSON.stringify(after) === JSON.stringify(before);
        try {
          assert.deepEqual(result, expected);
          assert.ok(same, 'something was written');
        } catch {
          wrong.push(`${what}: ${JSON.stringify([result, after])}`);
        }
        // A created password goes only into the fields for a new one.
        await page.goto(`https://${address}`);
        const both = JSON.stringify({ ...JSON.parse(values), fresh: 'made' });
        await pageScript(page, script, `fill(${both})`);
        const then = await page.run(filledFields);
        const right = made ?? (state === 'login' ? expected : before);
        const takes = Object.values(right).includes('made');
        if (JSON.stringify(then) !== JSON.stringify(right) || fresh !== takes) {
          wrong.push(`${what}, with a new password: ${JSON.stringify(then)}`);
        }
      }
      assert.deepEqual(wrong, []);
      assert.equal(new Set(samples.map(([, address]) => address)).size, samples.length);
    },
  ],
  [
    'a login in three steps, one press for each',
    async ({ browser, app, picture }) => {
      const login = { title: 'Steps', username: 'ann', password: 'pw-5', url: 'https://steps.test' };
      await app('login', { ...login, code: true });
      const page = await browser.open('https://steps.test/login');
      const step = async (path, field) => {
        await page.goto(`https://steps.test${path}`);
        const popup = await browser.press(page);
        await popup.says(/Steps\s+ann/);
        await enter(popup);
        await popup.gone();
        return (await values(page, field))[0];
      };
      assert.equal(await step('/login', 'user'), 'ann');
      assert.equal(await step('/login/password', 'pass'), 'pw-5');
      assert.match(await step('/login/code', 'otp'), /^\d{6}$/);
      // The shortcut fills a step at once, too.
      await page.goto('https://steps.test/login/code');
      await page.shortcut('fill');
      await until('the code', async () => /^\d{6}$/.test((await values(page, 'otp'))[0]));

      await page.goto('https://steps.test/closed');
      const popup = await browser.press(page);
      await popup.says(/Steps/);
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await page.run(() => closed_()), ['ann', 'pw-5']);

      // A login without a code, where the page asks for one.
      await app('login', { ...login, title: 'Plain', username: 'bob' });
      await page.goto('https://steps.test/login/code');
      const second = await browser.press(page);
      await second.says(/Plain\s+bob[^]*This login has no one-time code in Arg\./);
      const plain = () => [...document.querySelectorAll('button.login')][1].disabled;
      assert.equal(await second.run(plain), true);
      await picture(second, 'code');
    },
  ],
  [
    'forms in frames of the same site',
    async ({ browser, app, picture }) => {
      const url = 'https://frames.test';
      await app('login', { title: 'Frames', username: 'ann', password: 'pw-7', url });
      const fill = async (path, before) => {
        const { page, popup } = await press(browser, `https://frames.test/frame${path}`, before);
        assert.doesNotMatch(await popup.text(), /found no login form|more than one|covers/, path);
        await enter(popup);
        await popup.gone();
        return page;
      };
      const inside = () => {
        const read = (d) => [
          ...[...d.querySelectorAll('[name=user], [name=pass]')].map((f) => f.value),
          ...[...d.querySelectorAll('iframe')].flatMap((f) => (f.contentDocument ? read(f.contentDocument) : [])),
        ];
        return read(document);
      };
      assert.deepEqual(await (await fill('')).run(inside), ['ann', 'pw-7']);
      assert.deepEqual(await (await fill('/deep')).run(inside), ['ann', 'pw-7']);
      assert.deepEqual(await (await fill('/slow')).run(inside), ['ann', 'pw-7']);

      const { popup } = await press(browser, 'https://frames.test/frame/two');
      await popup.says(/more than one login form/);
      assert.ok(await popup.run(() => document.querySelector('button.login').disabled));
      const second = () => {
        const f = document.querySelectorAll('iframe')[1];
        f.focus();
        f.contentDocument.querySelector('[name=pass]').focus();
      };
      assert.deepEqual(await (await fill('/two', second)).run(inside), ['', '', 'pw-7']);

      const never = Object.keys(pages).filter((p) => /^frames.test\/frame\/(hidden|own|between)/.test(p));
      assert.equal(never.length, 8);
      for (const p of never) {
        const { popup } = await press(browser, `https://${p}`);
        assert.match(await popup.text(), /found no login form/, p);
        assert.ok(await popup.run(() => document.querySelector('button.login').disabled), p);
      }
      const covered = await press(browser, 'https://frames.test/frame/covered');
      assert.match(await covered.popup.text(), /Something covers the login form/);
      await picture(covered.popup, 'covered');
    },
  ],
  [
    'a form in a frame of another site is filled only after a second question',
    async ({ browser, app, picture }) => {
      await app('login', { title: 'Id', username: 'ann', password: 'pw-6', url: 'https://id.test' });
      // A new tab would close the popup.
      const own = await ownPage(browser);
      const access = (popup) => popup.run(() => chrome.permissions.getAll().then((p) => p.origins));
      /** What the login form in the first frame of a site holds. */
      const inFrame = async (page, origin) => {
        return values(await browser.frame(origin), 'user', 'pass');
      };
      const offer = /This page shows a part of id\.test inside shop2\.test\. Is the login form there\?/;
      const belongs = /This form belongs to id\.test, inside shop2\.test\./;

      let { page, popup } = await press(browser, 'https://shop2.test/');
      await popup.says(offer);
      // The page's own address has no login, and the small frame is not worth a question.
      assert.match(await popup.text(), /no login for shop2\.test/);
      assert.doesNotMatch(await popup.text(), /ads\.test|Id\s+ann/);
      assert.deepEqual(await access(popup), []);
      await picture(popup, 'frame-offer');
      // The browser asks its own question, which closes the popup. After the yes it opens again.
      await browser.ask(popup, 'Look there', 'https://id.test');
      await browser.answer(page, 'https://id.test');
      popup = await browser.find('popup.html');
      await popup.says(belongs);
      await popup.says(/Id\s+ann/);
      assert.deepEqual(await access(popup), ['https://id.test/*']);
      await picture(popup, 'frame');
      assert.deepEqual(await inFrame(page, 'https://id.test/'), ['', '']);
      await enter(popup);
      await popup.gone();
      assert.deepEqual(await inFrame(page, 'https://id.test/'), ['ann', 'pw-6']);
      // The access has gone with the popup.
      const none = () => own.run(() => chrome.permissions.getAll().then((p) => !p.origins.length));
      await until('no access', none, 2000);

      // The question comes again. The browser may not need to ask, and then the popup goes on by
      // itself.
      popup = await browser.press(page);
      await popup.says(offer);
      assert.deepEqual(await access(popup), []);
      popup = await browser.agree(popup, 'Look there', 'https://id.test');
      await popup.says(belongs);
      await popup.run(() => close());
      await popup.gone();
      // It gives the access back without a fill as well.
      await until('no access', none, 2000);
      // Faster than Arg looks whether the popup has closed.
      for (let n = 0; n < 4; n++) {
        popup = await browser.press(page);
        await popup.says(offer);
        popup = await browser.agree(popup, 'Look there', 'https://id.test');
        await popup.says(belongs);
        await shut(popup);
      }
      await until('no access', none, 2000);
      popup = await browser.press(page);
      await popup.says(offer);
      assert.deepEqual(await access(popup), []);
      // A no.
      if (await browser.refuse(popup, 'Look there', 'https://id.test')) {
        await popup.says(/Without access Arg cannot fill there/);
        await popup.run(() => close());
      }
      await popup.gone();
      popup = await browser.press(page);
      await popup.says(offer);
      assert.deepEqual(await access(popup), []);
      await shut(popup);

      // The yes was for another document: it does not count here, and the access goes back.
      await page.front();
      await own.run(async () => {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        const popup = 'popup.html?document=another&frame=https://id.test';
        await chrome.action.setPopup({ tabId: tab.id, popup });
      });
      await browser.answer(page, 'https://id.test');
      popup = await browser.find('popup.html');
      await popup.says(offer);
      assert.deepEqual(await access(popup), []);
    },
  ],
  [
    'frames of another site that are not what they seem',
    async ({ browser }) => {
      // The page has a login form itself, or the frame is hidden: no word about the frame.
      for (const path of ['both', 'hidden']) {
        const { popup } = await press(browser, `https://shop2.test/${path}`);
        assert.match(await popup.text(), /no login for shop2\.test/, path);
        assert.doesNotMatch(await popup.text(), /id\.test/, path);
      }
      // The frame has gone to another site than its page says.
      let { page, popup } = await press(browser, 'https://shop2.test/moved');
      popup = await browser.agree(popup, 'Look there', 'https://id.test');
      await popup.says(/found no login form here/);
      assert.ok(await popup.run(() => document.querySelector('button.login').disabled));

      // The same site stands in a third one as well: only the frame in the page itself counts.
      ({ page, popup } = await press(browser, 'https://shop2.test/deeper'));
      popup = await browser.agree(popup, 'Look there', 'https://id.test');
      await popup.says(/This form belongs to id\.test, inside shop2\.test/);
      assert.doesNotMatch(await popup.text(), /more than one/);
      // The frame loads another page after the user has agreed.
      await page.run(() => {
        document.querySelector('iframe').src = 'https://id.test/?again';
        return new Promise((r) => (document.querySelector('iframe').onload = r));
      });
      await enter(popup);
      await popup.says(/could not fill every field/);
    },
  ],
  [
    'a typed login is saved, and a typed password updated',
    async (t) => {
      const { browser, picture } = t;
      const type = (username, password) => async (page) => {
        if (username !== null) await page.type('[name=user]', username);
        await page.type('[name=pass]', password);
      };
      // A new tab would close the popup.
      await ownPage(browser);
      const page = await browser.open('https://save.test/');
      const pressed = async (typed) => {
        await typed(page);
        const popup = await browser.press(page);
        await popup.says(/save\.test/);
        return popup;
      };
      let popup = await browser.press(page);
      await popup.says(/Arg has no login for save\.test\. Sign in as usual/);
      await shut(popup);

      popup = await pressed(type('ann', 'typed-1'));
      await popup.says(/Save this login for save\.test in Arg\?/);
      assert.equal(await popup.run(() => document.querySelector('input').value), 'ann');
      assert.doesNotMatch(await popup.run(() => document.documentElement.outerHTML), /typed-/);
      await picture(popup, 'save');
      // Nothing is kept anywhere before the user agrees.
      assert.deepEqual(await saved(t, 'save.test'), []);
      assert.equal(await badge(t), '');
      await enter(popup);
      await popup.says(/Saved/);
      assert.deepEqual(await saved(t, 'save.test'), [['ann', 'typed-1', 1]]);
      // Once is enough.
      await enter(popup);
      await shut(popup);
      assert.equal((await saved(t, 'save.test')).length, 1);

      // The same again: there is nothing to ask.
      popup = await pressed(type('ann', 'typed-1'));
      await popup.says(/save\.test\s+ann/);
      assert.equal(await popup.run(() => document.querySelectorAll('.offer').length), 0);
      await shut(popup);

      popup = await pressed(type('ann', 'typed-2'));
      await popup.says(/You typed another password for this login on save\.test\. Update it in Arg\?/);
      await picture(popup, 'update');
      assert.deepEqual(await saved(t, 'save.test'), [['ann', 'typed-1', 1]]);
      await popup.click('Update');
      await popup.says(/Updated/);
      assert.deepEqual(await saved(t, 'save.test'), [['ann', 'typed-2', 2]]);
      await shut(popup);

      // The user corrects the user name: then it is a login that Arg has, or another password.
      popup = await pressed(type('an', 'typed-2'));
      await popup.type('.offer input', 'ann');
      await popup.click('Save');
      await popup.says(/Arg has it already/);
      await shut(popup);
      popup = await pressed(type('an', 'typed-3'));
      await popup.type('.offer input', ' ann ');
      await popup.click('Save');
      await popup.says(/You typed another password/);
      await popup.click('Update');
      await popup.says(/Updated/);
      assert.deepEqual(await saved(t, 'save.test'), [['ann', 'typed-3', 3]]);
      await shut(popup);

      // The second step of a login says nothing of the user name.
      await page.goto('https://save.test/password');
      popup = await pressed(type(null, 'typed-4'));
      await popup.says(/You typed another password/);
      await popup.click('It is another login');
      await popup.type('.offer input', 'bob');
      await popup.click('Save');
      await popup.says(/Saved/);
      const all = (await saved(t, 'save.test')).sort();
      assert.deepEqual(all, [
        ['ann', 'typed-3', 3],
        ['bob', 'typed-4', 1],
      ]);
      await shut(popup);

      await page.goto('https://save.test/password/hidden');
      popup = await pressed(type(null, 'typed-5'));
      await popup.says(/You typed another password[^]*\sbob\s+Update/);
      await shut(popup);

      // On a page that only looks like the bank there is the warning and nothing else.
      await page.goto('https://bank-login.test/');
      await type('ann', 'typed-5')(page);
      popup = await browser.press(page);
      await popup.says(/This page is bank-login\.test\./);
      assert.equal(await popup.run(() => document.querySelectorAll('main button').length), 0);
    },
  ],
  [
    'a password is created, saved, and then filled',
    async (t) => {
      const { browser, app, picture } = t;
      await app('allow');
      let { page, popup } = await press(browser, 'https://new.test/');
      await popup.says(/New here\? Arg creates a password for new\.test/);
      await picture(popup, 'create');
      await popup.type('.offer input', 'ann');
      assert.deepEqual(await saved(t, 'new.test'), []);
      await enter(popup);
      await popup.says(/Saved in Arg and filled in\. Now send the form\./);
      await picture(popup, 'created');
      const [[username, made, versions]] = await saved(t, 'new.test');
      assert.deepEqual([username, made.length, versions], ['ann', 20, 1]);
      assert.deepEqual(await values(page, 'user', 'pass', 'again'), ['ann', made, made]);
      assert.ok(!(await popup.run(() => document.documentElement.outerHTML)).includes(made));
      await shut(popup);

      // Beside a login form, one for a new account counts once the user is in it.
      ({ page, popup } = await press(browser, 'https://new.test/both'));
      assert.doesNotMatch(await popup.text(), /New password/);
      await shut(popup);
      await page.run(() => document.querySelector('[name=new-user]').focus());
      popup = await browser.press(page);
      await popup.says(/is for a new password[^]*New password/);
      await shut(popup);

      // The same page now knows the login, and can give it another password.
      page = await browser.open('https://new.test/');
      popup = await browser.press(page);
      await popup.says(/is for a new password[^]*ann/);
      await popup.says(/Another account\? Arg creates a password/);
      await shut(popup);
      ({ page, popup } = await press(browser, 'https://new.test/change'));
      await popup.click('New password');
      await popup.says(/Arg creates a new password for this login/);
      await picture(popup, 'renew');
      assert.equal((await saved(t, 'new.test'))[0][2], 1);
      await popup.click('Create and fill');
      await popup.says(/Saved in Arg and filled in\.[^]*history/);
      const [[, next, two]] = await saved(t, 'new.test');
      assert.ok(next !== made && two === 2);
      assert.deepEqual(await values(page, 'old', 'pass', 'again'), [made, next, next]);
      await shut(popup);

      // A new password of the user's own. The old one says whose it is.
      await app('login', { title: 'Zoe', username: 'zoe', password: 'pw-z', url: 'https://new.test' });
      ({ page, popup } = await press(browser, 'https://new.test/change'));
      await shut(popup);
      for (const [name, value] of [['old', next], ['pass', 'my own'], ['again', 'my own']]) {
        await page.type(`[name=${name}]`, value);
      }
      popup = await browser.press(page);
      await popup.says(/You typed another password for this login on new\.test/);
      assert.doesNotMatch(await popup.text(), /New password/);
      await popup.click('Update');
      await popup.says(/Updated/);
      const ann = (await saved(t, 'new.test')).find(([name]) => name === 'ann');
      assert.deepEqual(ann, ['ann', 'my own', 3]);
      await shut(popup);

      // A typing error in the second field: there is nothing to save yet.
      page = await browser.open('https://new.test/');
      await page.type('[name=user]', 'carl');
      await page.type('[name=pass]', 'one');
      await page.type('[name=again]', 'two');
      popup = await browser.press(page);
      await popup.says(/Another account\?/);
      assert.doesNotMatch(await popup.text(), /Save this login/);
      await shut(popup);
    },
  ],
  [
    'a created password that a form does not take is not lost, and one it cannot take is not made',
    async (t) => {
      const { browser, app, picture } = t;
      const all = () => saved(t, 'new.test');
      const count = async () => (await all()).length;
      const before = await count();
      const ann = async () => (await all()).find(([name]) => name === 'ann');
      const create = (popup) => popup.click('New password');
      let { page, popup } = await press(browser, 'https://new.test/short');
      await create(popup);
      await popup.click('Create and fill');
      await popup.says(/fewer than 8 characters/);
      await shut(popup);
      ({ page, popup } = await press(browser, 'https://new.test/limits'));
      await create(popup);
      await popup.click('Create and fill');
      await popup.says(/Saved in Arg and filled in/);
      assert.equal((await values(page, 'pass'))[0].length, 12);
      await shut(popup);

      // The tab moves on before the click: no password without a form for it.
      const now = await all();
      ({ page, popup } = await press(browser, 'https://new.test/'));
      await page.goto('https://new.test/change');
      await create(popup);
      await popup.click('Create and fill');
      await popup.says(/The form has changed\. Nothing was saved\./);
      await popup.type('.offer input', 'carl');
      await popup.click('Create a password');
      await popup.says(/The form has changed\. Nothing was saved\./);
      assert.deepEqual(await all(), now);
      await shut(popup);

      // The page takes its field away meanwhile. The password is in Arg, and can be copied.
      ({ page, popup } = await press(browser, 'https://new.test/swap'));
      await create(popup);
      await popup.click('Create and fill');
      await popup.says(/could not put it into the form/);
      await picture(popup, 'not-filled');
      await popup.click('Copy the password');
      await popup.says(/Copied/);
      assert.equal(await app('clipboard'), (await ann())[1]);
      assert.equal(await count(), before);
      await shut(popup);
    },
  ],
  [
    'Arg asks by itself where the user has switched it on',
    async (t) => {
      const { browser, app, picture } = t;
      await app('allow');
      const own = await ownPage(browser);
      const scripts = () => own.run(() => chrome.scripting.getRegisteredContentScripts());
      const access = () => own.run(() => chrome.permissions.getAll().then((p) => p.origins));
      const waits = (n) => until(`${n} on the button`, async () => (await badge(t)) === n, 3000);
      /** Long enough for a message that should not have been sent. */
      const quiet = async () => {
        await sleep(400);
        assert.equal(await badge(t), '');
      };
      // Off: no script is in the page.
      let page = await browser.open('https://ask.test/');
      await signIn(page, 'ann', 'pw-1');
      await page.says(/Signed in/);
      await quiet();
      assert.deepEqual([await scripts(), await access()], [[], []]);

      // The browser asks its own question, which closes the popup.
      let popup;
      const switchOn = async () => {
        ({ page, popup } = await press(browser, 'https://ask.test/'));
        await browser.ask(popup, 'Always ask to save logins on ask.test', 'https://ask.test');
      };
      await switchOn();
      assert.equal((await scripts()).length, 1);
      assert.deepEqual(await access(), []);
      // The user says no, or nothing. The next popup tidies up.
      ({ page, popup } = await press(browser, 'https://bank.test/'));
      assert.deepEqual(await scripts(), []);
      await shut(popup);
      // The user says yes. Arg's own page, open meanwhile, does not take the question back.
      await switchOn();
      await own.goto(browser.url('connect.html'));
      await own.says(/Ask to save logins/);
      await sleep(200);
      assert.equal((await scripts()).length, 1);
      assert.doesNotMatch(await own.text(), /ask\.test/);
      await browser.answer(page, 'https://ask.test');
      await sleep(500);
      assert.equal(await browser.popups(), 0);
      assert.deepEqual(await access(), ['https://ask.test/*']);
      ({ page, popup } = await press(browser, 'https://ask.test/'));
      await popup.says(/When you sign in here, Arg asks whether to save the login\./);
      await picture(popup, 'always');
      await shut(popup);
      const [script] = await scripts();
      assert.deepEqual([script.matches, script.js], [['https://ask.test/*'], ['page.js', 'watch.js']]);
      assert.deepEqual(await access(), ['https://ask.test/*']);

      page = await browser.open('https://ask.test/');
      await watched(browser);
      await signIn(page, 'ann', 'pw-1');
      await waits('1');
      await page.says(/Signed in/);
      assert.deepEqual(await saved(t, 'ask.test'), []);
      popup = await browser.press(page);
      await popup.says(/Save this login for ask\.test in Arg\?/);
      await picture(popup, 'waiting');
      await popup.click('Save');
      await popup.says(/Saved/);
      await waits('');
      assert.deepEqual(await saved(t, 'ask.test'), [['ann', 'pw-1', 1]]);
      await shut(popup);

      // A page that stays: a wrong password, and then the right one, which Arg has.
      await page.goto('https://ask.test/stays');
      await watched(browser);
      await signIn(page, 'ann', 'typo', 'Enter');
      await waits('1');
      await signIn(page, 'ann', 'pw-1', 'Enter');
      await waits('');
      // Two logins wait. The question is there on any page, even one that Arg cannot enter.
      await signIn(page, 'ann', 'pw-2');
      await waits('1');
      await signIn(page, 'bob', 'pw-3');
      await waits('2');
      await page.goto(browser.inner);
      popup = await browser.press(page);
      await popup.says(/Save this login[^]*another password[^]*only on web pages/);
      await picture(popup, 'two-waiting');
      await popup.click('Update');
      await popup.says(/Updated/);
      await waits('1');
      await popup.click('No');
      await popup.says(/Not saved/);
      await waits('');
      assert.deepEqual(await saved(t, 'ask.test'), [['ann', 'pw-2', 2]]);
      await shut(popup);

      // The user corrects the user name to one that Arg has: it becomes the other question.
      await page.goto('https://ask.test/stays');
      await watched(browser);
      await signIn(page, 'an', 'pw-21');
      await waits('1');
      popup = await browser.press(page);
      await popup.type('.offer input', 'ann');
      await popup.click('Save');
      await popup.says(/You typed another password for this login/);
      await popup.click('Update');
      await popup.says(/Updated/);
      await waits('');
      assert.deepEqual(await saved(t, 'ask.test'), [['ann', 'pw-21', 3]]);
      await shut(popup);

      // What was typed since counts, and there is one question for both.
      await page.goto('https://ask.test/stays');
      await watched(browser);
      await signIn(page, 'carl', 'typo');
      await waits('1');
      await page.type('[name=pass]', 'pw-4');
      popup = await browser.press(page);
      await popup.says(/Save this login/);
      assert.equal(await popup.run(() => document.querySelectorAll('.offer').length), 1);
      await popup.click('Save');
      await popup.says(/Saved/);
      await shut(popup);
      const carl = (await saved(t, 'ask.test')).find(([name]) => name === 'carl');
      assert.deepEqual(carl, ['carl', 'pw-4', 1]);

      // Other shapes: no form, and a frame of the same site.
      await page.goto('https://ask.test/loose');
      await watched(browser);
      await page.type('[name=user]', 'dora');
      await page.type('[name=pass]', 'pw-5');
      await page.clickAt(
        await page.run(() => {
          const r = document.querySelector('[role=button]').getBoundingClientRect();
          return { x: r.x + 5, y: r.y + 5 };
        }),
      );
      await waits('1');
      await page.goto('https://ask.test/search');
      await watched(browser);
      await page.type('[name=user]', 'dora');
      await page.type('[name=pass]', 'pw-51');
      await page.click('Log in');
      await sleep(400);
      popup = await browser.press(page);
      // The later one of the two.
      await popup.says(/Save this login/);
      await popup.click('Save');
      await popup.says(/Saved/);
      await shut(popup);
      const dora = (await saved(t, 'ask.test')).find(([name]) => name === 'dora');
      assert.deepEqual(dora, ['dora', 'pw-51', 1]);
      await page.goto('https://ask.test/stays');
      await watched(browser);
      await signIn(page, 'dora', 'pw-52');
      await waits('1');
      await page.goto('https://ask.test/frame');
      await watched(browser);
      await page.run(() => {
        const d = document.querySelector('iframe').contentDocument;
        d.querySelector('[name=user]').value = 'emil';
        d.querySelector('[name=pass]').value = 'pw-6';
        d.querySelector('[name=pass]').focus();
      });
      await enter(page);
      await waits('2');

      // A lock ends what waits.
      await app('lock');
      popup = await browser.press(page);
      await popup.says(/Arg is locked/);
      await waits('');
      await shut(popup);
      // While Arg is locked nothing is kept.
      await page.goto('https://ask.test/stays');
      await watched(browser);
      await signIn(page, 'fred', 'pw-7');
      await quiet();
      await app('unlock');
      popup = await browser.press(page);
      await popup.says(/ask\.test/);
      assert.equal(await popup.run(() => document.querySelectorAll('.offer').length), 1);
      await shut(popup);
      // Locked and unlocked with no popup open: the next popup corrects the number.
      await page.goto('https://ask.test/stays');
      await watched(browser);
      await signIn(page, 'fred', 'pw-7');
      await waits('1');
      await app('lock');
      await app('unlock');
      await page.goto('https://ask.test/stays');
      await watched(browser);
      assert.equal(await badge(t), '1');
      popup = await browser.press(page);
      await popup.says(/ask\.test/);
      assert.equal(await badge(t), '');
      await shut(popup);

      // An update of the extension clears the browser's list. Arg's own list brings it back.
      await own.run(() => chrome.scripting.unregisterContentScripts({ ids: ['watch'] }));
      popup = await browser.press(page);
      await popup.says(/ask\.test/);
      assert.equal((await scripts()).length, 1);
      await shut(popup);

      // Off again, on Arg's own page.
      await own.goto(browser.url('connect.html'));
      await own.says(/Ask to save logins[^]*ask\.test\s+Remove/);
      await picture(own, 'sites');
      await own.click('Remove');
      await until('no site', async () => (await scripts()).length + (await access()).length === 0);
      page = await browser.open('https://ask.test/stays');
      await signIn(page, 'gina', 'pw-8');
      await quiet();
    },
  ],
  [
    'what a page does by itself, or in another site, is no reason to ask',
    async (t) => {
      const { browser, app } = t;
      await app('allow');
      const own = await ownPage(browser);
      await own.goto(browser.url('connect.html'));
      // Chrome does not ask again for what the user has agreed to before. So its yes may come before
      // it has registered the script. Behind another tab the timer would take a second.
      await own.front();
      await own.run(() => {
        const register = chrome.scripting.registerContentScripts;
        chrome.scripting.registerContentScripts = async (scripts) => {
          await new Promise((r) => setTimeout(r, 60));
          return register(scripts);
        };
      });
      await browser.agree(own, 'Switch on for all sites', 'https://*');
      await own.says(/On for all sites/);
      assert.equal(await browser.popups(), 0);
      const quiet = async (what) => {
        await sleep(400);
        assert.equal(await badge(t), '', what);
      };
      let page = await browser.open('https://ask.test/itself');
      await quiet('a page that sends its own form');
      // In a frame of another site.
      page = await browser.open('https://around.test/');
      const sendInside = async () => {
        const frame = await browser.frame('https://ask.test/stays');
        await frame.type('[name=user]', 'ann');
        await frame.type('[name=pass]', 'pw-9');
        await enter(frame);
        const sent = () => events.some(([kind]) => kind === 'submit');
        await until('the form is sent', () => frame.run(sent));
      };
      await sendInside();
      await quiet('a frame of another site');
      // The outer page is of the same site, and another one is between them.
      await page.goto('https://ask.test/between');
      await sendInside();
      await quiet('a frame in a frame of another site');
      // A search beside a login form that is filled in, and a button that says nothing of a login.
      page = await browser.open('https://ask.test/search');
      await watched(browser);
      await page.type('[name=user]', 'ann');
      await page.type('[name=pass]', 'pw-1');
      await page.click('Go on');
      await quiet('another button');
      await page.type('[name=lone]', 'x');
      await enter(page);
      await quiet('a field outside');
      await page.type('[name=q]', 'x');
      await enter(page);
      await quiet('a search');
      // A page that looks like the bank.
      page = await browser.open('https://bank-login.test/');
      await signIn(page, 'ann', 'pw-1');
      await quiet('a look-alike');
      // An empty form, and a button that is not for sending.
      page = await browser.open('https://ask.test/stays');
      await page.click('Sign in');
      await quiet('an empty form');
      // Another site, to see that it works at all.
      page = await browser.open('https://other.test/');
      await watched(browser);
      await signIn(page, 'ann', 'pw-1');
      await until('the question', async () => (await badge(t)) === '1');
      let popup = await browser.press(page);
      await popup.says(/Save this login for other\.test in Arg\?/);
      await popup.click('No');
      await popup.says(/Not saved/);
      await shut(popup);
      // The browser has nothing to ask about a frame of another site, so the popup goes on.
      ({ popup } = await press(browser, 'https://shop2.test/'));
      await popup.click('Look there');
      await popup.says(/This form belongs to id\.test, inside shop2\.test\./);
      await shut(popup);
      await own.click('Switch off for all sites');
      await own.says(/Switch on for all sites/);
      const origins = () => own.run(() => chrome.permissions.getAll().then((p) => p.origins));
      assert.deepEqual(await origins(), []);
    },
  ],
  [
    'a login counts although the browser had put Arg to sleep before it was typed',
    async (t) => {
      const { browser, app } = t;
      await app('allow');
      const own = await ownPage(browser);
      await own.goto(browser.url('connect.html'));
      await browser.agree(own, 'Switch on for all sites', 'https://*');
      await own.says(/On for all sites/);
      // The next page comes at once, and takes the place of the one that sent the login.
      const pages = ['', 'forgotten', 'frame'];
      let page = await browser.open('https://ask.test/in');
      for (const [n, path] of pages.entries()) {
        await page.goto(`https://ask.test/${path}`);
        await watched(browser);
        // The script has just told the worker, and does so once a second at most.
        await sleep(1000);
        await browser.rest();
        await page.run((name) => {
          const d = document.querySelector('iframe')?.contentDocument ?? document;
          d.querySelector('[name=user]').value = name;
          d.querySelector('[name=pass]').value = 'pw-1';
          d.querySelector('[name=pass]').focus();
        }, `ann${n}`);
        // Nobody types a password faster.
        await sleep(500);
        await enter(page);
        const all = async () => (await badge(t)) === `${n + 1}`;
        await until(`the question of ask.test/${path}`, all, 3000);
      }
      const popup = await browser.press(page);
      for (const left of ['2', '1', '']) {
        await popup.click('No');
        await until(`${left} on the button`, async () => (await badge(t)) === left);
      }
      await shut(popup);
      assert.deepEqual((await saved(t, 'ask.test')).filter(([name]) => /^ann\d/.test(name)), []);
      await own.click('Switch off for all sites');
      await own.says(/Switch on for all sites/);
    },
  ],
  [
    'after a press Arg notices the login on that page, and not on the next one',
    async (t) => {
      const { browser } = t;
      const { page, popup } = await press(browser, 'https://later.test/');
      await popup.says(/Arg has no login for later\.test\. Sign in as usual/);
      await shut(popup);
      await watched(browser);
      await signIn(page, 'ann', 'pw-1');
      await until('the question', async () => (await badge(t)) === '1');
      await until('the next page', () => page.run(() => location.pathname === '/in'));
      await signIn(page, 'bob', 'pw-2');
      await sleep(400);
      assert.equal(await badge(t), '1');
      const second = await browser.press(page);
      await second.click('Save');
      await second.says(/Saved/);
      await shut(second);
      assert.deepEqual(await saved(t, 'later.test'), [['ann', 'pw-1', 1]]);
      assert.equal(await badge(t), '');
    },
  ],
  [
    'the password that counts is the typed one, not what the page makes of it',
    async (t) => {
      const { page, popup } = await press(t.browser, 'https://later.test/secret');
      await answered(popup);
      await shut(popup);
      await watched(t.browser);
      await signIn(page, 'eve', 'pw-typed');
      await until('the question', async () => (await badge(t)) === '1');
      const second = await t.browser.press(page);
      await second.click('Save');
      await second.says(/Saved/);
      await shut(second);
      const all = await saved(t, 'later.test');
      assert.deepEqual(all.find(([name]) => name === 'eve'), ['eve', 'pw-typed', 1]);
    },
  ],
  [
    'a disconnect ends the automatic question too',
    async (t) => {
      const { browser } = t;
      const own = await ownPage(browser);
      const page = await browser.open('https://bank.test/');
      await own.goto(browser.url('connect.html'));
      await browser.agree(own, 'Switch on for all sites', 'https://*');
      await own.says(/On for all sites/);
      const offered = await browser.open('https://other.test/');
      await watched(browser);
      await signIn(offered, 'ann', 'pw-1');
      await until('the question', async () => (await badge(t)) === '1');
      await own.click('Disconnect');
      await own.says(/Disconnected\./);
      const left = await own.run(async () => [
        (await chrome.permissions.getAll()).origins,
        await chrome.scripting.getRegisteredContentScripts(),
        await chrome.action.getBadgeText({}),
      ]);
      assert.deepEqual(left, [[], [], '']);
      await connect(t, page);
    },
  ],
];
