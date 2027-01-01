// What the tests of tests.mjs and attacks.mjs share: pieces of pages, and what a person does.

import { until } from './chrome.mjs';

export const USER = '<input name="user" autocomplete="username">';
export const PASS = '<input name="pass" type="password">';
export const form = (inside, name = '') =>
  `<form name="${name}" action="/in" method="post">${inside}<button>Sign in</button></form>`;
export const LOGIN = form(USER + PASS);
export const NEW = '<input name="pass" type="password" autocomplete="new-password">';
export const AGAIN = '<input name="again" type="password" autocomplete="new-password">';
export const SIGN_UP = form(USER + NEW + AGAIN);
export const CHANGE = form(`<input name="old" type="password" autocomplete="current-password">${NEW}${AGAIN}`);
export const frame = (src, more = '') => `<iframe src="${src}" width="600" height="200" ${more}></iframe>`;

export const values = (page, ...names) =>
  page.run((names) => names.map((n) => document.querySelector(`[name="${n}"]`).value), names);

export const enter = (popup) => popup.key('Enter', 'Enter', '\r');

/** Waits until the popup shows something. */
export const answered = (popup) =>
  until('an answer', () =>
    popup.run(() => {
      const text = document.querySelector('main')?.innerText.trim();
      return !!text && !text.startsWith('Asking Arg');
    }),
  );

/** Presses the button on a page and waits until the popup has an answer. */
export async function press(browser, url, before = undefined, ...args) {
  const page = await browser.open(url);
  if (before) await page.run(before, ...args);
  const popup = await browser.press(page);
  await answered(popup);
  return { page, popup };
}

export async function connect({ browser, app }, page) {
  const popup = await browser.press(page);
  await popup.click('Connect this browser to Arg');
  const own = await browser.find('connect.html');
  await own.type('#code', await app('code'));
  await own.click('Connect');
  // A program that Arg does not know by its signature needs the user's yes.
  await until('the connection', async () => {
    if ((await app('pairing')).startsWith('Asking')) await app('answer', { allow: true });
    return /This browser is connected to Arg/.test(await own.text());
  });
  return own;
}

/** Runs the page script on a page, as the extension does, but without the extension. */
export const pageScript = (page, script, call) => page.isolated(`${script}\n;argPage.${call}`);

/** Everything that the fields of a page hold, in its open shadow trees too, by name or id. */
export const filledFields = () => {
  const found = {};
  const walk = (root) => {
    for (const e of root.querySelectorAll('*')) {
      if (e.matches('input:not([type=checkbox])') && e.value) found[e.name || e.id] = e.value;
      if (e.shadowRoot) walk(e.shadowRoot);
    }
  };
  walk(document);
  return found;
};

/** Arg's own page in a tab, where a test can use the extension's rights. */
export async function ownPage(browser) {
  browser.own ??= await browser.open(browser.url('connect.html'));
  return browser.own;
}

/**
 * As if half a minute had passed: the browser has put Arg's worker to sleep, and the user is at a
 * form again. In less time Arg takes only four typed logins, and no person types more.
 */
async function later(browser) {
  const own = await ownPage(browser);
  await browser.rest();
  await own.run(() => chrome.runtime.sendMessage({ soon: true }).catch(() => undefined));
}

/**
 * Waits until the script that notices logins is in the tab in front and in its frames. The browser
 * puts it there right after the page has loaded, which a person's hands never beat, but a test may.
 * From then on, Arg takes four typed logins.
 */
export async function watched(browser) {
  const own = await ownPage(browser);
  const everywhere = async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const target = { tabId: tab.id, allFrames: true };
    const all = await chrome.scripting.executeScript({ target, func: () => globalThis.argWatch === true });
    return all.every(({ result }) => result);
  };
  await until('the script that notices logins', () => own.run(everywhere));
  await later(browser);
}

export const badge = async (t) => (await ownPage(t.browser)).run(() => chrome.action.getBadgeText({}));
export const saved = ({ app }, host) => app('saved', { host });

/** Types a login like a person, and sends the form with a click, or with Enter. */
export async function signIn(page, username, password, send = 'Sign in') {
  await page.type('[name=user]', username);
  await page.type('[name=pass]', password);
  if (send === 'Enter') await enter(page);
  else await page.click(send);
}

/** Closes the popup and waits until it has gone. */
export async function shut(popup) {
  await popup.run(() => close()).catch(() => undefined);
  await popup.gone();
}
