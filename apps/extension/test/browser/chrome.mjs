// Drives a Chromium browser over its DevTools pipe, without any package. firefox.mjs has the same
// interface. The browser gets a profile of its own in a temporary folder, so it sees nothing of the
// user's. On macOS and Linux it looks for the helper's registration in the folder of its profiles,
// so that folder is the one that Arg writes to for a user with this temporary home. On Windows it
// looks in the user's registry, wherever its profiles are.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Calls `f` until it returns something other than `undefined`, `null` or `false`. */
export async function until(what, f, ms = 10_000) {
  const end = Date.now() + ms;
  let last;
  for (;;) {
    try {
      const value = await f();
      if (value !== undefined && value !== null && value !== false) return value;
      last = undefined;
    } catch (e) {
      last = e;
    }
    if (Date.now() > end) throw new Error(`timed out: ${what}`, { cause: last });
    await sleep(25);
  }
}

const EXECUTABLES = {
  darwin: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  // `google-chrome` is a script that ends in this.
  linux: '/opt/google/chrome/chrome',
  win32: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
};

export class Chrome {
  /** The browser's own page, which no extension may enter. */
  inner = 'chrome://version/';
  /** The extension's shortcuts, with Ctrl for the Mac's Command as in a manifest. */
  shortcuts = { open: 'Ctrl+Shift+X', fill: 'Ctrl+Shift+Y' };
  #next = 0;
  #waiting = new Map();
  #buffer = '';
  #listeners = new Map();
  #seen = new Set();

  /**
   * `dir`: a folder for the browser's files, with `home` in it. `extension`: the built extension's
   * folder, and `id` what the browser must call it. `registration`: the file that names the helper.
   * `env`: what the helper needs. `sites`: what serve() of sites.mjs returned, or `real` in it for
   * the sites of the internet.
   */
  static async start({ dir, extension, id, registration, env, sites }) {
    const windows = process.platform === 'win32';
    const profiles = windows ? join(dir, 'profiles') : dirname(dirname(registration));
    const chrome = new Chrome();
    chrome.id = id;
    chrome.base = `chrome-extension://${id}/`;
    const program = process.env.ARG_TEST_CHROME ?? EXECUTABLES[process.platform];
    chrome.process = spawn(
      program,
      [
        ...(process.env.ARG_TEST_WINDOW ? [] : ['--headless=new']),
        `--user-data-dir=${profiles}`,
        '--remote-debugging-pipe',
        '--enable-unsafe-extension-debugging',
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-sync',
        '--disable-component-update',
        '--disable-background-networking',
        // Tests ask for http pages, which the browser would try as https first.
        '--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable',
        '--use-mock-keychain',
        '--password-store=basic',
        ...(sites.real
          ? []
          : [
              `--host-resolver-rules=${sites.rules}`,
              `--ignore-certificate-errors-spki-list=${sites.spki}`,
            ]),
        '--window-size=1000,800',
        'about:blank',
      ],
      { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'], env: { ...process.env, ...env } },
    );
    chrome.process.stdio[4].on('data', (d) => chrome.#data(d));
    chrome.version = (await chrome.send('Browser.getVersion')).product;
    const loaded = await chrome.send('Extensions.loadUnpacked', { path: extension });
    if (loaded.id !== id) throw new Error(`the extension's id is ${loaded.id}, not ${id}`);
    // Open from the start, since a new tab would close a popup.
    chrome.settings = await chrome.open('chrome://extensions/');
    return chrome;
  }

  /** Installs another extension. Returns the address of its files. */
  async install(folder) {
    const { id } = await this.send('Extensions.loadUnpacked', { path: folder });
    return `chrome-extension://${id}/`;
  }

  #data(d) {
    this.#buffer += d;
    for (let i = this.#buffer.indexOf('\0'); i >= 0; i = this.#buffer.indexOf('\0')) {
      const m = JSON.parse(this.#buffer.slice(0, i));
      this.#buffer = this.#buffer.slice(i + 1);
      const waiting = this.#waiting.get(m.id);
      if (waiting) {
        this.#waiting.delete(m.id);
        waiting(m);
      } else {
        this.#listeners.get(`${m.sessionId ?? ''} ${m.method}`)?.(m.params);
      }
    }
  }

  send(method, params = {}, sessionId = undefined) {
    const id = ++this.#next;
    return new Promise((resolve, reject) => {
      const lost = () => reject(new Error(`no answer to ${method}`));
      const timer = setTimeout(lost, 20_000);
      this.#waiting.set(id, (m) => {
        clearTimeout(timer);
        if (m.error) reject(new Error(`${method}: ${m.error.message}`));
        else resolve(m.result);
      });
      const message = JSON.stringify({ id, method, params, sessionId });
      this.process.stdio[3].write(`${message}\0`);
    });
  }

  on(sessionId, method, f) {
    this.#listeners.set(`${sessionId} ${method}`, f);
  }

  async targets(type = undefined) {
    const params = type ? { filter: [{ type }] } : {};
    return (await this.send('Target.getTargets', params)).targetInfos;
  }

  async attach(targetId) {
    const { sessionId } = await this.send('Target.attachToTarget', { targetId, flatten: true });
    return new Page(this, targetId, sessionId);
  }

  url(file) {
    return this.base + file;
  }

  /** Opens a page in a new tab and waits until it has loaded. */
  async open(url) {
    const { targetId } = await this.send('Target.createTarget', { url: 'about:blank' });
    this.#seen.add(targetId);
    const page = await this.attach(targetId);
    await page.send('Page.enable');
    await page.goto(url);
    return page;
  }

  /** The extension's own page with this file name, once it has opened by itself. */
  find(file) {
    const url = this.url(file);
    return until(url, async () => {
      // The newest, if a test has left another one open.
      const t = (await this.targets()).find(
        (t) => t.url.split('?')[0] === url && !this.#seen.has(t.targetId),
      );
      if (!t) return null;
      this.#seen.add(t.targetId);
      return this.attach(t.targetId);
    }).catch(async (e) => {
      // In the browser's own words, why it opens no popup.
      const open = () => chrome.action.openPopup().then(() => 'It opens now', (e) => e.message);
      throw new Error(`${e.message}. ${await this.own?.run(open)}`, { cause: e });
    });
  }

  /** Presses the extension's button in the toolbar while `page` is in front. */
  async press(page) {
    await page.front();
    const tab = await this.#tabOf(page);
    await this.send('Extensions.triggerAction', { id: this.id, targetId: tab });
    return this.find('popup.html');
  }

  /** A tab is a target of its own, and the page in it another. */
  async #tabOf(page) {
    for (const t of await this.targets('tab')) {
      // A popup that is closing may be gone by now.
      const to = { targetId: t.targetId, flatten: true };
      const { sessionId } = await this.send('Target.attachToTarget', to).catch(() => ({}));
      if (!sessionId) continue;
      const inside = [];
      this.on(sessionId, 'Target.attachedToTarget', (p) => inside.push(p.targetInfo.targetId));
      const auto = { autoAttach: true, waitForDebuggerOnStart: false, flatten: true };
      try {
        await this.send('Target.setAutoAttach', auto, sessionId);
        await this.send('Target.detachFromTarget', { sessionId });
      } catch (e) {
        if (!/Session with given id not found/.test(e.message)) throw e;
        continue;
      }
      if (inside.includes(page.targetId)) return t.targetId;
    }
    throw new Error('the page has no tab');
  }

  async #popups() {
    return (await this.targets()).filter((t) => t.url.split('?')[0] === this.url('popup.html'));
  }

  async popups() {
    return (await this.#popups()).length;
  }

  /** The newest document in a frame of another site whose address begins like this. */
  frame(start) {
    return until(start, async () => {
      const all = await this.targets('iframe');
      return this.attach(all.findLast((t) => t.url.startsWith(start)).targetId);
    });
  }

  /**
   * Runs an expression in the frame of `page` whose address begins like this, apart from its own
   * scripts. A frame of the same site, such as of another subdomain, is no target of its own.
   */
  async inFrame(page, start, expression) {
    const walk = ({ frame, childFrames = [] }) => [frame, ...childFrames.flatMap(walk)];
    const all = walk((await page.send('Page.getFrameTree')).frameTree);
    const near = all.find((f) => f.url.startsWith(start));
    if (!near) return (await this.frame(start)).run(`() => ${expression}`);
    const world = await page.send('Page.createIsolatedWorld', { frameId: near.id });
    const params = { expression, contextId: world.executionContextId, returnByValue: true };
    return (await page.send('Runtime.evaluate', params)).result.value;
  }

  async closePopup() {
    const [popup] = await this.#popups();
    if (!popup) return;
    // It may be on its way out already.
    const page = await this.attach(popup.targetId).catch(() => null);
    await page?.run(() => close()).catch(() => undefined);
    await page?.gone();
  }

  /**
   * From now on the browser gives the extension access to a site without asking: the user has
   * agreed on the browser's page for extensions. Nothing here can press the button in the
   * browser's own question.
   */
  async #allow(origin) {
    const give = (id, site) => chrome.developerPrivate.addHostPermission(id, site);
    await this.settings.run(give, this.id, `${origin}/*`);
  }

  /**
   * Presses the popup's button, after which the browser asks for access. Its question closes the
   * popup, and stays without an answer until answer(). Here it is only played: nothing could close
   * the real one again, and while it is open on Linux, the browser opens no popup.
   */
  async ask(popup, button, origin) {
    await popup.run(() => {
      chrome.permissions.request = ({ origins }) => {
        globalThis.asked = { origins, press: navigator.userActivation.isActive };
        return new Promise(() => undefined);
      };
    });
    await popup.click(button);
    const asked = await until('the question', () => popup.run(() => globalThis.asked));
    assert.deepEqual(asked, { origins: [`${origin}/*`], press: true });
    await popup.run(() => close()).catch(() => undefined);
    await popup.gone();
  }

  /** As if the user had just answered the browser's question with yes, with no popup open. */
  async answer(page, origin) {
    this.own ??= await this.open(this.url('connect.html'));
    await this.#allow(origin);
    await page.front();
    const given = await this.own.send('Runtime.evaluate', {
      expression: `chrome.permissions.request({ origins: ['${origin}/*'] })`,
      awaitPromise: true,
      userGesture: true,
    });
    if (given.result.value !== true) throw new Error(JSON.stringify(given));
  }

  /**
   * Presses the page's button, after which the browser asks for access, and the user says yes.
   * Returns the page, or the popup, that shows what comes of it.
   */
  async agree(page, button, origin) {
    await this.#allow(origin);
    await page.click(button);
    return page;
  }

  /** The same with a no. Returns whether the page is still open. */
  async refuse(page, button) {
    await page.run(() => {
      chrome.permissions.request = () => Promise.resolve(false);
    });
    await page.click(button);
    return true;
  }

  /** Puts the extension's background part to sleep, as the browser does after half a minute. */
  async rest() {
    const seen = [];
    const began = Date.now();
    const asleep = async () => {
      const all = await this.targets('service_worker');
      const running = all.filter(({ url }) => url.startsWith(this.base));
      // Something may wake it again meanwhile, such as another tab.
      for (const { targetId } of running) {
        const { success } = await this.send('Target.closeTarget', { targetId });
        seen.push(`${Date.now() - began} ms ${targetId.slice(0, 6)} ${success}`);
      }
      return running.length === 0;
    };
    await until('it sleeps', asleep).catch((e) => {
      throw new Error(`${e.message}. Tried ${seen.length} times: ${[...seen.slice(0, 8), ...seen.slice(-4)].join(', ')}`);
    });
    if (seen.length > 1) console.error(`chromium: note    it slept after ${seen.length} tries: ${seen.slice(0, 8).join(', ')}`);
  }

  async close() {
    await this.send('Browser.close').catch(() => undefined);
    const gone = new Promise((r) => this.process.once('exit', r));
    await Promise.race([gone, sleep(3000)]);
    this.process.kill('SIGKILL');
  }
}

/** A page, a popup or a worker. */
export class Page {
  constructor(chrome, targetId, sessionId) {
    Object.assign(this, { chrome, targetId, sessionId });
  }

  send(method, params) {
    return this.chrome.send(method, params, this.sessionId);
  }

  async goto(url) {
    const loaded = new Promise((r) => this.chrome.on(this.sessionId, 'Page.loadEventFired', r));
    const { errorText } = await this.send('Page.navigate', { url });
    if (errorText) throw new Error(`${url}: ${errorText}`);
    await loaded;
  }

  /** Brings the page's tab to the front. */
  front() {
    return this.chrome.send('Target.activateTarget', { targetId: this.targetId });
  }

  /** Runs an expression apart from the page's own scripts, as an extension's script does. */
  async isolated(expression) {
    const world = await this.send('Page.createIsolatedWorld', { frameId: this.targetId });
    const contextId = world.executionContextId;
    const params = { expression, contextId, returnByValue: true };
    const { result, exceptionDetails: e } = await this.send('Runtime.evaluate', params);
    if (e) throw new Error(e.exception?.description ?? e.text);
    return result.value;
  }

  /** Runs a function in the page, with the arguments, and returns what it returns. */
  async run(f, ...args) {
    const expression = `(${f})(...${JSON.stringify(args)})`;
    const params = { expression, awaitPromise: true, returnByValue: true };
    const { result, exceptionDetails: e } = await this.send('Runtime.evaluate', params);
    if (e) throw new Error(e.exception?.description ?? e.text);
    return result.value;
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
    await this.clickAt(at);
  }

  async clickAt({ x, y }) {
    const mouse = { x, y, button: 'left', clickCount: 1 };
    await this.send('Input.dispatchMouseEvent', { type: 'mousePressed', ...mouse });
    await this.send('Input.dispatchMouseEvent', { type: 'mouseReleased', ...mouse });
  }

  async key(key, code = key, text = undefined) {
    const which = { Enter: 13, ArrowDown: 40, ArrowUp: 38 }[key];
    const params = { key, code, windowsVirtualKeyCode: which, text };
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', ...params });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', ...params });
  }

  /** Presses one of the extension's shortcuts. */
  async shortcut(name) {
    const letter = this.chrome.shortcuts[name].at(-1);
    await this.front();
    const modifiers = 8 + (process.platform === 'darwin' ? 4 : 2);
    const params = {
      key: letter,
      code: `Key${letter}`,
      windowsVirtualKeyCode: letter.charCodeAt(0),
      // Without the system's own number of the key Chrome does not look for shortcuts. Only on a
      // Mac does it matter which: these are the Mac's.
      nativeVirtualKeyCode: { X: 7, Y: 16 }[letter],
      modifiers,
    };
    await this.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', ...params });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', ...params });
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
    await this.send('Input.insertText', { text });
  }

  /** Waits until the browser has closed it. */
  async gone() {
    const closed = async () => {
      const all = await this.chrome.targets();
      return !all.some((t) => t.targetId === this.targetId);
    };
    await until('it closes', closed).catch(async (e) => {
      throw new Error(`${e.message}. The text is: ${JSON.stringify(await this.text())}`);
    });
  }

  async screenshot() {
    const { data } = await this.send('Page.captureScreenshot', { format: 'png' });
    return Buffer.from(data, 'base64');
  }
}
