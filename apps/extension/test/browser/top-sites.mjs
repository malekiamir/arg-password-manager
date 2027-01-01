// The login pages of 30 real sites (docs/m3/DESIGN.md section 9.3). Run by hand, never in CI:
// scripts/top-sites.sh. Arg fills a made-up login, and the check reads which fields hold it. No form
// is ever sent, and no account is used. The browser says what it is, and no check for robots is
// answered: a site that asks for one is done by hand.

import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { sleep, until } from './chrome.mjs';
import { answered, connect, enter } from './helpers.mjs';

/**
 * `steps`: the texts to click on, one after the other, before there is a form. `settle`: how long
 * the page takes until it shows one. `login`: for a site whose fields only take a login of its own
 * kind. Such a password is too short to look for on the disk: any five digits are there somewhere.
 * `window`: turns away a browser without a window. `robots`: also asks the one with a window whether
 * it is a robot.
 */
export const sites = {
  Google: { url: 'https://accounts.google.com/signin' },
  Microsoft: { url: 'https://login.live.com/' },
  Apple: { url: 'https://account.apple.com/sign-in' },
  Amazon: { url: 'https://www.amazon.it/gp/sign-in.html' },
  Facebook: { url: 'https://www.facebook.com/login' },
  Instagram: { url: 'https://www.instagram.com/accounts/login/' },
  X: { url: 'https://x.com/i/flow/login', window: true },
  LinkedIn: { url: 'https://www.linkedin.com/login' },
  GitHub: { url: 'https://github.com/login' },
  Netflix: { url: 'https://www.netflix.com/login' },
  Spotify: { url: 'https://accounts.spotify.com/login' },
  'Disney+': { url: 'https://www.disneyplus.com/login' },
  PayPal: { url: 'https://www.paypal.com/signin', robots: true },
  eBay: { url: 'https://signin.ebay.com/ws/eBayISAPI.dll?SignIn', robots: true },
  'Booking.com': { url: 'https://account.booking.com/sign-in' },
  Airbnb: { url: 'https://www.airbnb.com/login' },
  Dropbox: { url: 'https://www.dropbox.com/login' },
  Adobe: { url: 'https://account.adobe.com/', settle: 12_000, window: true },
  Reddit: { url: 'https://www.reddit.com/login/', robots: true },
  Wikipedia: { url: 'https://en.wikipedia.org/wiki/Special:UserLogin' },
  Steam: { url: 'https://store.steampowered.com/login/' },
  Discord: { url: 'https://discord.com/login' },
  OpenAI: { url: 'https://chatgpt.com/auth/login', window: true },
  Zoom: { url: 'https://zoom.us/signin' },
  'WordPress.com': { url: 'https://wordpress.com/log-in', window: true },
  IKEA: { url: 'https://www.ikea.com/it/it/profile/login/' },
  Zalando: { url: 'https://www.zalando.it/login/', window: true },
  'Poste Italiane': { url: 'https://www.poste.it/', steps: ['area personale'] },
  'Intesa Sanpaolo': {
    url: 'https://www.intesasanpaolo.com/',
    steps: ['accesso clienti'],
    settle: 12_000,
    login: { user: '30817264', password: '59274' },
  },
  // Where the link "Area riservata" on www.trenitalia.com leads.
  Trenitalia: { url: 'https://www.lefrecce.it/Channels.Website.WEB/#/user-area/' },
};

const USER = 'arg.test@example.org';

/** A no to cookies, or a yes where there is no other answer. */
const NO =
  '^(reject( all| cookies)?|decline( all| cookies| optional cookies)?|only (allow )?(necessary|essential)( cookies)?|use necessary cookies only|refuse( all)?|(rifiuta|rifiuto)( tutt[oi]| i cookie)?( cookie)?( facoltativi)?|continua senza accettare|solo (i )?(cookie )?necessari|rifiuta cookie facoltativi|necessary only|non accetto|don.t enable)$';
const YES = '^(accept( all| cookies| all cookies)?|accetta( tutt[oi]| i cookie)?( cookie)?|allow all( cookies)?|accetto|acconsento|ok)$';

/** Runs in the page: where to click for the first visible thing whose text is like this. */
function placeOf(pattern) {
  const like = new RegExp(pattern, 'i');
  const found = [];
  const walk = (root) => {
    for (const e of root.querySelectorAll('button, a, input[type=submit], input[type=button], [role=button], [role=link]')) {
      const text = (e.innerText || e.value || e.getAttribute('aria-label') || '').trim().replace(/\s+/g, ' ');
      if (like.test(text) && e.checkVisibility({ opacityProperty: true, visibilityProperty: true })) found.push(e);
    }
    for (const e of root.querySelectorAll('*')) if (e.shadowRoot) walk(e.shadowRoot);
  };
  walk(document);
  const e = found.find((e) => e.getBoundingClientRect().width > 0);
  if (!e) return null;
  e.scrollIntoView({ block: 'center' });
  const r = e.getBoundingClientRect();
  return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
}

/** Runs in a document: its visible fields, and every field that holds a part of the login. */
function fieldsOf(user, password) {
  const out = [];
  const walk = (root, where) => {
    for (const e of root.querySelectorAll('*')) {
      if (e.shadowRoot) walk(e.shadowRoot, `${where}${e.localName} > `);
      if (e.localName === 'iframe') {
        try {
          if (e.contentDocument) walk(e.contentDocument, `${where}frame > `);
        } catch {
          // Of another site.
        }
      }
      const typed = e.localName === 'input' || e.localName === 'textarea';
      if (!typed && !e.isContentEditable) continue;
      if (['hidden', 'submit', 'button', 'checkbox', 'radio', 'image', 'file'].includes(e.type)) continue;
      const value = typed ? e.value : e.textContent;
      const part = [password, user].some((v) => value.includes(v)) || (value.length > 2 && [password, user].some((v) => v.startsWith(value)));
      const holds = value === password ? 'password' : value === user ? 'user name' : part ? 'PART' : null;
      const r = e.getBoundingClientRect();
      const seen = e.checkVisibility({ opacityProperty: true, visibilityProperty: true }) && r.width > 8 && r.height > 8;
      if (!seen && !holds) continue;
      const says = [e.getAttribute('aria-label'), e.placeholder, ...[...(e.labels ?? [])].map((l) => l.innerText)];
      out.push({
        holds,
        seen,
        type: e.type,
        name: e.name || e.id || undefined,
        hint: e.autocomplete || undefined,
        says: [...new Set(says.filter(Boolean).map((s) => s.trim().slice(0, 40)))].join(' / ') || undefined,
        where: where || undefined,
      });
    }
  };
  walk(document, '');
  return out;
}

const host = (url) => new URL(url).host;

async function visit(t, name) {
  const { browser, app, secret } = t;
  const { url, steps = [], settle = 4000, login: own } = sites[name];
  const some = () => Math.random().toString(36).slice(2);
  const user = own?.user ?? USER;
  const password = own?.password ?? secret(`the password for ${name}`, `Arg-${some()}-${some()}!7`);
  const result = { name, steps: [] };
  const click = async (page, pattern) => {
    const at = await page.run(placeOf, pattern).catch(() => null);
    if (at) await page.clickAt(at);
    return !!at;
  };
  const page = await browser.open('about:blank');
  try {
    await Promise.race([page.goto(url), sleep(20_000)]);
    const fields = () => page.run(fieldsOf, user, password).catch(() => []);
    await until('a field', async () => (await fields()).length > 0, 8000).catch(() => undefined);
    await sleep(settle);
    for (const pattern of [NO, YES]) {
      if (!(await click(page, pattern))) continue;
      result.steps.push(pattern === NO ? 'no to cookies' : 'yes to cookies');
      await sleep(1500);
      break;
    }
    for (const step of steps) {
      await until(`"${step}"`, () => click(page, `^(${step})$`), 8000);
      result.steps.push(step);
      await sleep(settle);
    }
    result.url = await page.run(() => location.origin + location.pathname);
    result.title = await page.run(() => document.title);
    const login = (origin) => app('login', { title: `${name} ${host(origin)}`, username: user, password, url: origin });
    await login(new URL(result.url).origin);
    let popup = await browser.press(page);
    await answered(popup);
    let text = await popup.text();
    const inside = [...text.matchAll(/shows a part of (\S+) inside/g)].map((m) => m[1]);
    const other = inside.find((h) => h === sites[name].frame) ?? inside[0];
    if (other) {
      result.frames = inside;
      await login(`https://${other}`);
      popup = await browser.agree(popup, 'Look there', `https://${other}`);
      await popup.says(/This form belongs to|no login form|could not|cannot/i).catch(() => undefined);
      text = await popup.text();
    }
    result.popup = text.replace(/\s+/g, ' ').slice(0, 300);
    await t.picture(popup, `popup-${name}`);
    await enter(popup);
    const closed = await popup.gone().then(() => true, () => false);
    if (!closed) {
      result.after = (await popup.text()).replace(/\s+/g, ' ').slice(0, 300);
      await browser.closePopup();
    }
    await sleep(500);
    result.fields = await fields();
    if (other) {
      const call = `(${fieldsOf})(${JSON.stringify(user)}, ${JSON.stringify(password)})`;
      result.inFrame = await browser.inFrame(page, `https://${other}/`, call);
    }
    result.still = (await page.run(() => location.origin + location.pathname)) === result.url;
  } catch (e) {
    result.error = e.message.slice(0, 400);
    await browser.closePopup().catch(() => undefined);
  }
  await t.picture(page, `page-${name}`).catch(() => undefined);
  // So nothing that Arg typed stays there.
  await Promise.race([page.goto('about:blank'), sleep(5000)]).catch(() => undefined);
  return result;
}

export const first = [
  'a browser is connected',
  async (t) => {
    await connect(t, await t.browser.open('https://example.com/'));
  },
  true,
];

/** `which`: names of sites with commas between them, or `1/3` for the first of three parts of all. */
function chosen(which) {
  const [, part, parts] = which.match(/^(\d)\/(\d)$/) ?? [];
  if (!part) return which.split(',');
  const window = !!process.env.ARG_TEST_WINDOW;
  return Object.keys(sites)
    .filter((name) => !sites[name].robots && !!sites[name].window === window)
    .filter((_, n) => n % Number(parts) === Number(part) - 1);
}

export const tests = (which, file) =>
  chosen(which).map((name) => {
    if (!sites[name]) throw new Error(`no site is called ${name}`);
    return [
      `top site: ${name}`,
      async (t) => {
        const result = await visit(t, name);
        writeFileSync(file, `${JSON.stringify(result)}\n`, { flag: 'a' });
        const all = [...(result.fields ?? []), ...(Array.isArray(result.inFrame) ? result.inFrame : [])];
        if (all.some((f) => f.holds === 'PART' || (f.holds === 'password' && f.type !== 'password'))) {
          throw new Error(`the login is in a wrong field, or cut: ${JSON.stringify(all)}`);
        }
        if (!all.some((f) => f.holds)) throw new Error(`nothing was filled: ${JSON.stringify(result)}`);
      },
    ];
  });
