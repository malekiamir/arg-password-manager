// Drives Firefox over Marionette, the remote control that is built into it, without any package.
// The interface is that of chrome.mjs, so both browsers run the same tests. Firefox lets a test
// work in its own window too, if it is told so at the start. So the tests press the real toolbar
// button and answer the browser's real questions.
//
// Firefox gets a profile and a home folder of its own among the temporary files.

import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import { sleep, until } from './chrome.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '../../../..');
const EXECUTABLES = {
  // scripts/get-firefox.sh puts it there.
  darwin: join(root, 'target/firefox/Firefox.app/Contents/MacOS/firefox'),
  // `firefox` may be a script that ends in this.
  linux: '/usr/lib/firefox/firefox',
  win32: 'C:\\Program Files\\Mozilla Firefox\\firefox.exe',
};

/** What the browser must not do by itself during a test. */
const PREFERENCES = {
  'app.normandy.enabled': false,
  'app.update.disabledForTesting': true,
  'browser.aboutwelcome.enabled': false,
  'browser.safebrowsing.downloads.enabled': false,
  // It keeps the open tabs, with what is in their forms, more often: run.mjs searches its files.
  'browser.sessionstore.interval': 1000,
  'browser.shell.checkDefaultBrowser': false,
  'browser.startup.homepage_override.mstone': 'ignore',
  'browser.startup.page': 0,
  'datareporting.policy.dataSubmissionEnabled': false,
  // Tests ask for http pages, which the browser would try as https first.
  'dom.security.https_first': false,
  'extensions.autoDisableScopes': 0,
  // The button of a question would not take a press right after the question came.
  'security.notification_enable_delay': 0,
  // The extension's background page ends after two idle seconds instead of 30. So the tests find
  // out whether something relies on it. src/watch.ts wakes it once a second at most.
  'extensions.background.idle.timeout': 2000,
  'network.captive-portal-service.enabled': false,
  'network.connectivity-service.enabled': false,
  // Firefox's own password manager would ask and fill as well.
  'signon.autofillForms': false,
  'signon.rememberSignons': false,
  'toolkit.telemetry.reportingpolicy.firstRun': false,
  'marionette.port': 0,
};

export class Firefox {
  #next = 0;
  #waiting = new Map();
  #buffer = Buffer.alloc(0);
  #seen = new Set();

  /** The browser's own page, which no extension may enter. */
  inner = 'about:support';
  /** See chrome.mjs. */
  shortcuts = {
    open: 'Ctrl+Shift+L',
    fill: process.platform === 'linux' ? 'Alt+Shift+Y' : 'Ctrl+Shift+Y',
  };

  /** See chrome.mjs. */
  static async start({ dir, home, extension, id, registration, env, sites }) {
    const profile = join(dir, 'profile');
    mkdirSync(profile);
    const firefox = new Firefox();
    firefox.id = id;
    firefox.home = home;
    const preferences = {
      ...PREFERENCES,
      // Every name is this computer, so nothing leaves it.
      'network.dns.forceResolve': '127.0.0.1',
      'network.socket.forcePort': [
        `80=${sites.ports.http}`,
        ...[443, 8443].map((port) => `${port}=${sites.ports.https}`),
      ].join(';'),
    };
    const lines = Object.entries(preferences).map(
      ([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});\n`,
    );
    writeFileSync(join(profile, 'user.js'), lines.join(''));
    const program = process.env.ARG_TEST_FIREFOX ?? EXECUTABLES[process.platform];
    if (process.platform === 'darwin' && !existsSync(program)) {
      throw new Error(`no ${program}: run scripts/get-firefox.sh`);
    }
    firefox.process = spawn(
      program,
      [
        ...(process.env.ARG_TEST_WINDOW ? [] : ['--headless']),
        '--no-remote',
        '--profile',
        profile,
        '--marionette',
        // Newer versions take it from the environment instead.
        '--remote-allow-system-access',
        // On Windows a first process starts the browser. So it ends together with it.
        ...(process.platform === 'win32' ? ['--wait-for-browser'] : []),
        '--width=1000',
        '--height=800',
        'about:blank',
      ],
      {
        stdio: 'ignore',
        env: {
          ...process.env,
          ...env,
          HOME: home,
          XDG_CONFIG_HOME: join(home, '.config'),
          CFFIXED_USER_HOME: home,
          MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1',
          MOZ_CRASHREPORTER_DISABLE: '1',
          MOZ_HEADLESS_WIDTH: '1000',
          MOZ_HEADLESS_HEIGHT: '800',
        },
      },
    );
    const port = join(profile, 'MarionetteActivePort');
    await until('Firefox', () => existsSync(port) && readFileSync(port, 'utf8'), 30_000);
    await firefox.#connect(Number(readFileSync(port, 'utf8')));
    const { capabilities } = await firefox.send('WebDriver:NewSession', {
      acceptInsecureCerts: true,
    });
    firefox.version = `Firefox/${capabilities.browserVersion}`;
    await firefox.send('Marionette:SetContext', { value: 'chrome' });
    await firefox.send('WebDriver:SetTimeouts', { script: 20_000 });
    // On Windows Firefox looks in the user's registry, where Arg has made the entry.
    if (process.platform !== 'win32') await firefox.#lookIn(dirname(dirname(registration)), home);
    const { value } = await firefox.send('Addon:Install', { path: extension, temporary: true });
    if (value !== id) throw new Error(`the extension's id is ${value}, not ${id}`);
    firefox.base = await firefox.inside((id) => WebExtensionPolicy.getByID(id).getURL(''), id);
    return firefox;
  }

  /** Makes sure that Firefox looks for helpers in this folder. */
  async #lookIn(helpers, home) {
    const folder = () => Services.dirsvc.get('XREUserNativeManifests', Ci.nsIFile).path;
    const its = await this.inside(folder);
    // So Arg writes to the folder that Firefox would look at.
    if (!its.endsWith(`/${relative(home, helpers)}`)) {
      throw new Error(`Firefox looks for helpers in ${its}, and Arg writes to ${helpers}`);
    }
    // On macOS that is in the user's real home folder, whatever `HOME` says.
    if (process.platform === 'linux' && its === helpers) return;
    await this.inside((folder) => {
      const file = Cc['@mozilla.org/file/local;1'].createInstance(Ci.nsIFile);
      file.initWithPath(folder);
      for (const place of ['XREUserNativeManifests', 'XRESysNativeManifests']) {
        try {
          Services.dirsvc.undefine(place);
        } catch {
          // Nobody has asked for it yet.
        }
        Services.dirsvc.set(place, file);
      }
    }, helpers);
  }

  /** Installs another extension. Returns the address of its files. */
  async install(folder) {
    const { value } = await this.send('Addon:Install', { path: folder, temporary: true });
    return this.inside((id) => WebExtensionPolicy.getByID(id).getURL(''), value);
  }

  #connect(port) {
    this.socket = connect(port, '127.0.0.1');
    this.socket.on('error', () => undefined);
    return new Promise((ready) => {
      this.socket.on('data', (d) => {
        this.#buffer = Buffer.concat([this.#buffer, d]);
        for (;;) {
          const colon = this.#buffer.indexOf(':');
          const end = colon + 1 + Number(this.#buffer.subarray(0, Math.max(colon, 0)).toString());
          if (colon < 0 || this.#buffer.length < end) return;
          const m = JSON.parse(this.#buffer.subarray(colon + 1, end).toString());
          this.#buffer = this.#buffer.subarray(end);
          if (!Array.isArray(m)) {
            ready();
            continue;
          }
          const [, id, error, result] = m;
          this.#waiting.get(id)?.(error, result);
          this.#waiting.delete(id);
        }
      });
    });
  }

  send(name, params = {}) {
    const id = ++this.#next;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no answer to ${name}`)), 30_000);
      this.#waiting.set(id, (error, result) => {
        clearTimeout(timer);
        if (error) reject(new Error(`${error.error}: ${error.message}`));
        else resolve(result);
      });
      const body = Buffer.from(JSON.stringify([0, id, name, params]));
      this.socket.write(Buffer.concat([Buffer.from(`${body.length}:`), body]));
    });
  }

  /** Runs a function in the browser's own window, with all rights. */
  async inside(f, ...args) {
    const script = `return (async () => JSON.stringify(await (${f})(...arguments[0])))();`;
    const params = { script, args: [args], sandbox: 'system', newSandbox: false };
    const { value } = await this.send('WebDriver:ExecuteScript', params);
    return value === null ? undefined : JSON.parse(value);
  }

  url(file) {
    return this.base + file;
  }

  /** Opens a page in a new tab, in front, and waits until it has loaded. */
  async open(url) {
    const id = await this.inside(() => {
      const triggeringPrincipal = Services.scriptSecurityManager.getSystemPrincipal();
      const tab = gBrowser.addTab('about:blank', { triggeringPrincipal });
      gBrowser.selectedTab = tab;
      return tab.linkedBrowser.browserId;
    });
    this.#seen.add(id);
    const page = new Page(this, { browserId: id });
    await page.goto(url);
    return page;
  }

  /** The extension's own pages that are open: in the tabs of any window, and in the button's popup. */
  async #own() {
    return this.inside(() => {
      const popups = document.querySelectorAll('browser[webextension-view-type="popup"]');
      // One that Firefox prepares while the mouse is over the button does not count.
      const shown = [...popups].filter((b) => b.closest('panel')?.state === 'open');
      const windows = [...Services.wm.getEnumerator('navigator:browser')];
      return [...shown, ...windows.flatMap((w) => w.gBrowser.browsers)].map((b) => ({
        browserId: b.browserId,
        url: b.currentURI.spec,
        popup: shown.includes(b),
      }));
    });
  }

  find(file) {
    return until(this.url(file), async () => {
      const found = (await this.#own()).find(
        (t) => t.url.split('?')[0] === this.url(file) && !this.#seen.has(t.browserId),
      );
      if (!found) return null;
      this.#seen.add(found.browserId);
      return new Page(this, { browserId: found.browserId });
    });
  }

  /** Presses the extension's button in the toolbar, with the mouse, while `page` is in front. */
  async press(page) {
    await page.front();
    await this.closePopup();
    await this.inside((id) => {
      const { makeWidgetId } = ChromeUtils.importESModule(
        'resource://gre/modules/ExtensionCommon.sys.mjs',
      ).ExtensionCommon;
      const item = document.getElementById(`${makeWidgetId(id)}-BAP`);
      const { event } = ChromeUtils.importESModule(
        'chrome://remote/content/shared/webdriver/Event.sys.mjs',
      );
      const { x, y, width, height } = item.getBoundingClientRect();
      for (const type of ['mousedown', 'mouseup'])
        event.synthesizeMouseAtPoint(x + width / 2, y + height / 2, { type }, window);
    }, this.id);
    return this.find('popup.html');
  }

  /** Puts the extension's background part to sleep, as the browser does after half a minute. */
  async rest() {
    await this.inside((id) => {
      const { extension } = WebExtensionPolicy.getByID(id);
      return extension.terminateBackground({ disableResetIdleForTest: true });
    }, this.id);
  }

  async popups() {
    return (await this.#own()).filter((t) => t.popup).length;
  }

  async closePopup() {
    await this.inside(() => {
      for (const b of document.querySelectorAll('browser[webextension-view-type="popup"]'))
        b.closest('panel')?.hidePopup();
    });
    await until('no popup', async () => (await this.popups()) === 0);
  }

  /** The newest document in a frame whose address begins like this. */
  frame(start) {
    return until(start, async () => {
      const id = await this.inside((start) => {
        const all = gBrowser.selectedBrowser.browsingContext.getAllBrowsingContextsInSubtree();
        const at = (bc) => bc.parent && bc.currentWindowGlobal?.documentURI?.spec.startsWith(start);
        return all.findLast(at)?.id;
      }, start);
      return id && new Page(this, { id });
    });
  }

  /**
   * Presses "Allow" or "Deny" in the browser's question about access, with the mouse. Returns false
   * if there is no such question. `origin` may be `https://*`, for all sites.
   */
  async #press(yes, origin) {
    const about = origin === 'https://*' ? 'all websites' : new URL(origin).host;
    const pressed = await this.inside(
      async (yes, about) => {
        const { event } = ChromeUtils.importESModule(
          'chrome://remote/content/shared/webdriver/Event.sys.mjs',
        );
        const panel = document.getElementById('notification-popup');
        const question = panel.querySelector('#addon-webext-permissions-notification');
        if (panel.state !== 'open' || !question?.textContent.includes(about)) return false;
        const button = yes ? question.button : question.secondaryButton;
        const { x, y, width, height } = button.getBoundingClientRect();
        // Nothing may lie over it.
        const others = [...document.querySelectorAll('panel')].filter((p) => p !== panel);
        if (others.some((p) => p.state === 'open')) throw new Error('something covers the question');
        for (const type of ['mousedown', 'mouseup'])
          event.synthesizeMouseAtPoint(x + width / 2, y + height / 2, { type }, window);
        return true;
      },
      yes,
      about,
    );
    const open = () => document.getElementById('notification-popup').state !== 'closed';
    if (pressed) await until('the question closes', async () => !(await this.inside(open)));
    return pressed;
  }

  /** See chrome.mjs. */
  async answer(page, origin) {
    await page.front();
    if (await until('the question', () => this.#press(true, origin), 1000).catch(() => false)) return;
    // Nobody has asked in this tab.
    await this.inside(
      async (id, origins) => {
        const { ExtensionPermissions } = ChromeUtils.importESModule(
          'resource://gre/modules/ExtensionPermissions.sys.mjs',
        );
        const { extension } = WebExtensionPolicy.getByID(id);
        const more = { permissions: [], origins, data_collection: [] };
        await ExtensionPermissions.add(id, more, extension);
      },
      this.id,
      [`${origin}/*`],
    );
  }

  /** See chrome.mjs. Here the browser really asks. */
  async ask(popup, button) {
    await this.#asked(popup, button);
  }

  /** See chrome.mjs. Here the question always comes, and it closes the popup. */
  async agree(page, button, origin) {
    const popup = await this.#asked(page, button);
    await until('the question', () => this.#press(true, origin));
    return popup ? this.find('popup.html') : page;
  }

  /** See chrome.mjs. */
  async refuse(page, button, origin) {
    const popup = await this.#asked(page, button);
    await until('the question', () => this.#press(false, origin));
    return !popup;
  }

  async #asked(page, button) {
    const popup = (await page.run(() => location.pathname)) === '/popup.html';
    if (!popup) await page.front();
    await page.click(button);
    if (popup) await page.gone();
    return popup;
  }

  async close() {
    const gone = new Promise((r) => this.process.once('exit', r));
    if (this.socket) await this.send('Marionette:Quit', { flags: ['eForceQuit'] }).catch(() => 0);
    await Promise.race([gone, sleep(5000)]);
    this.process.kill('SIGKILL');
    // macOS protects some folders in a home folder against removal.
    if (process.platform === 'darwin') execFileSync('/bin/chmod', ['-RN', this.home]);
  }
}

/** Runs in the browser's window: the document that a page stands for, if it is still there. */
const HERE = `const here = (at) =>
  at.id ? BrowsingContext.get(at.id) : BrowsingContext.getCurrentTopByBrowserId(at.browserId);`;

/** A page, a popup or a frame. */
export class Page {
  /** `at`: a tab or a popup by `browserId`, a frame by `id`. */
  constructor(browser, at) {
    Object.assign(this, { browser, at });
  }

  /** Runs a script in the document. `sandbox`: '' for the page's own world. */
  async #script(script, sandbox) {
    const answer = await this.browser.inside(
      `async (at, script, sandboxName) => {
        ${HERE}
        const actor = here(at)?.currentWindowGlobal?.getActor('MarionetteCommands');
        if (!actor) return { gone: true };
        try {
          const done = await actor.executeScript(script, [], { sandboxName, timeout: 20_000 });
          return { json: done?.serializedValue ?? done };
        } catch (e) {
          return { error: String(e?.message ?? e) };
        }
      }`,
      this.at,
      script,
      sandbox,
    );
    if (answer.gone) throw new Error('the page is gone');
    if (answer.error) throw new Error(answer.error);
    return typeof answer.json === 'string' ? JSON.parse(answer.json) : undefined;
  }

  /** Runs a function in the page, with the arguments, and returns what it returns. */
  run(f, ...args) {
    const call = `(${f})(...${JSON.stringify(args)})`;
    return this.#script(`return (async () => JSON.stringify(await ${call}))();`, '');
  }

  /** The same with the browser's rights, to make input like a person's. */
  #input(f, ...args) {
    const script = `const { event } = ChromeUtils.importESModule(
        'chrome://remote/content/shared/webdriver/Event.sys.mjs');
      return (async () => JSON.stringify(await (${f})(event, ...${JSON.stringify(args)})))();`;
    return this.#script(script, 'system');
  }

  /** Runs an expression apart from the page's own scripts, as an extension's script does. */
  isolated(expression) {
    return this.#script(`return JSON.stringify(eval(${JSON.stringify(expression)}));`, 'isolated');
  }

  async goto(url) {
    const before = await this.browser.inside(
      `(at, url) => {
        ${HERE}
        const bc = here(at);
        const id = bc.currentWindowGlobal?.innerWindowId;
        const triggeringPrincipal = Services.scriptSecurityManager.getSystemPrincipal();
        bc.top.embedderElement.loadURI(Services.io.newURI(url), { triggeringPrincipal });
        return id;
      }`,
      this.at,
      url,
    );
    const now = `(at) => { ${HERE} return here(at)?.currentWindowGlobal?.innerWindowId; }`;
    await until(url, async () => {
      if ((await this.browser.inside(now, this.at)) === before) return false;
      return this.run(() => performance.getEntriesByType('navigation')[0]?.loadEventEnd > 0);
    });
  }

  /** Brings the page's tab to the front. */
  front() {
    return this.browser.inside(
      `(at) => {
        ${HERE}
        const tab = gBrowser.getTabForBrowser(here(at).top.embedderElement);
        if (tab) gBrowser.selectedTab = tab;
      }`,
      this.at,
    );
  }

  text() {
    return this.run(() => document.body.innerText);
  }

  /** Waits until the page's text matches. */
  async says(pattern) {
    let text = '';
    const found = async () => pattern.test((text = await this.text()));
    await until(`${pattern}`, found).catch((e) => {
      throw new Error(`${e.message}. The text is: ${JSON.stringify(text)}`, { cause: e });
    });
  }

  /** Presses a button with this text, with the mouse. */
  async click(text) {
    for (let n = 0; n < 5; n++) {
      const at = await until(`the button ${text}`, () =>
        this.run((text) => {
          const all = [...document.querySelectorAll('button')];
          const b = all.find((b) => b.innerText.includes(text) && !b.disabled);
          if (!b) return null;
          b.scrollIntoView({ block: 'center' });
          const r = b.getBoundingClientRect();
          return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
        }, text),
      );
      const hit = await this.clickAt(at);
      if (hit?.includes(text)) return;
      if (hit !== null) throw new Error(`the click on ${text} hit: ${JSON.stringify(hit)}`);
      // Firefox drops a click on a part of a popup that has only just grown.
      console.error(`firefox: note    a click on "${text}" did not arrive`);
    }
    throw new Error(`no click on ${text} arrives`);
  }

  /** Returns the text of what the click hit, or `null` if it did not arrive. */
  clickAt({ x, y }) {
    return this.#input(
      async (event, x, y) => {
        let hit = null;
        const note = (e) => {
          hit = (e.composedPath().find((at) => at.nodeName === 'BUTTON') ?? e.target).innerText ?? '';
        };
        window.addEventListener('mousedown', note, { capture: true });
        for (const type of ['mousedown', 'mouseup'])
          await event.synthesizeMouseAtPoint(x, y, { type }, window);
        for (let n = 0; hit === null && n < 10; n++) await new Promise((r) => setTimeout(r, 25));
        window.removeEventListener('mousedown', note, { capture: true });
        return hit;
      },
      x,
      y,
    );
  }

  key(key) {
    return this.#input((event, key) => {
      event.sendSingleKey({ key, code: key, printable: false }, window);
    }, key);
  }

  /** See chrome.mjs. */
  async shortcut(name) {
    await this.front();
    await this.browser.inside((keys) => {
      const { event } = ChromeUtils.importESModule(
        'chrome://remote/content/shared/webdriver/Event.sys.mjs',
      );
      const mac = Services.appinfo.OS === 'Darwin';
      const letter = keys.at(-1);
      const key = { key: letter, code: `Key${letter}`, printable: true, shiftKey: true };
      const first = keys.startsWith('Alt') ? 'altKey' : mac ? 'metaKey' : 'ctrlKey';
      event.sendSingleKey({ ...key, [first]: true }, window);
    }, this.browser.shortcuts[name]);
  }

  /** Types into the field, or pastes: what it held is replaced. */
  async type(selector, text) {
    await until(selector, () =>
      this.run((selector) => {
        const field = document.querySelector(selector);
        field?.focus();
        field?.select();
        return !!field;
      }, selector),
    );
    await this.#input((_, text) => {
      document.execCommand(text === '' ? 'delete' : 'insertText', false, text);
    }, text);
  }

  /** Waits until the browser has closed it. */
  async gone() {
    const there = `(at) => { ${HERE} const bc = here(at); return !!bc && !bc.isDiscarded; }`;
    const closed = async () => !(await this.browser.inside(there, this.at));
    await until('it closes', closed).catch(async (e) => {
      throw new Error(`${e.message}. The text is: ${JSON.stringify(await this.text())}`);
    });
  }

  async screenshot() {
    const data = await this.browser.inside(
      `async (at) => {
        ${HERE}
        const bitmap = await here(at).currentWindowGlobal.drawSnapshot(null, 1, 'white');
        const canvas = document.createElementNS('http://www.w3.org/1999/xhtml', 'canvas');
        canvas.width = bitmap.width;
        canvas.height = bitmap.height;
        canvas.getContext('2d').drawImage(bitmap, 0, 0);
        return canvas.toDataURL('image/png').split(',')[1];
      }`,
      this.at,
    );
    return Buffer.from(data, 'base64');
  }
}
