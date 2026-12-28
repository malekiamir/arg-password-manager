// The page in the user's tab, and Arg's script in it (docs/spec/08-extension.md section 3.9, E-2
// and E-4). The browser gives access to this one tab, and only after the user's press.

import type { ArgPage, Survey, Typed, Values, Written } from './page';

/** One document, not a tab: once the tab has moved on, nothing reaches it any more. */
export interface Page {
  tabId: number;
  /** The document that holds the form: the tab's page, or one in a frame. */
  documentId: string;
  /** The document of the tab's page itself. */
  mainId: string;
  /** Of the tab's page. */
  origin: string;
  /** Of the frame that holds the form, if it is another site's. */
  frame: string | null;
  form: Pick<Survey, 'state' | 'username' | 'password' | 'code' | 'fresh' | 'maxLength'>;
  /** Other sites that the page shows, where the login form may be. */
  others: string[];
}

/** Why Arg does not fill here. */
export type Cannot =
  /** The browser's own pages, its store, files. */
  | 'no_web_page'
  | 'not_secure'
  /** The browser does not let the extension in, or the page has no origin of its own. */
  | 'closed'
  /** The tab was on its way to another page. */
  | 'moving'
  /** This is not the button's popup, but the same page opened in some other way. */
  | 'no_popup';

type World = { argPage: ArgPage };

function address(tab: chrome.tabs.Tab): URL | null {
  return URL.canParse(tab.url ?? '') ? new URL(tab.url ?? '') : null;
}

type Seen = Survey & { documentId: string };

/** Nothing that could be filled. */
const NOTHING = { username: false, password: false, code: false, fresh: false, maxLength: 0 };

/**
 * The document with the form that counts. One on the page itself and one in a frame of the same
 * site count alike: the better one, then the one that the user is in. A form for a new password
 * counts beside a login form only if the user is in it.
 */
function pick(seen: Seen[]): Seen | undefined {
  const inside = seen.filter((s) => s.chosen);
  if (inside.length === 1 && inside[0]?.state === 'new') return inside[0];
  const rank = Math.max(...seen.map((s) => s.rank));
  const best = seen.filter((s) => s.state === 'login' && s.rank === rank);
  const several = seen.find((s) => s.state === 'several');
  if (best.length === 1 && !several) return best[0];
  const [here, second] = best.filter((s) => s.chosen);
  if (here && !second) return here;
  const [first] = best;
  if (first) return { ...first, ...NOTHING, state: 'several' };
  for (const state of ['several', 'covered', 'unsure'] as const) {
    const found = seen.find((s) => s.state === state);
    if (found) return found;
  }
  const [only, more] = seen.filter((s) => s.state === 'new');
  if (only && more) return { ...only, ...NOTHING, state: 'several' };
  return only ?? seen[0];
}

/**
 * Looks at the tab's page and at its frames of the same site. Changes nothing in them. With
 * `frame`, it looks into that other site's frames instead, for which the user and the browser have
 * given access (08 section 3.9, E-3).
 */
export async function look(
  tab: chrome.tabs.Tab,
  frame: string | null = null,
): Promise<Page | { cannot: Cannot }> {
  const url = address(tab);
  if (tab.id === undefined || !url) return { cannot: 'no_web_page' };
  if (url.protocol === 'http:') return { cannot: 'not_secure' };
  if (url.protocol !== 'https:') return { cannot: 'no_web_page' };
  const tabId = tab.id;
  try {
    const [put] = await chrome.scripting.executeScript({ target: { tabId }, files: ['page.js'] });
    if (!put) return { cannot: 'closed' };
    // Every frame that the browser lets Arg into. A frame that never finishes loading must not
    // hold up the others.
    const everywhere = { target: { tabId, allFrames: true }, injectImmediately: true };
    await chrome.scripting.executeScript({ ...everywhere, files: ['page.js'] });
    const answers = await chrome.scripting.executeScript({
      ...everywhere,
      func: () => (globalThis as unknown as Partial<World>).argPage?.survey(),
    });
    const seen = answers.flatMap(({ documentId, result }) =>
      result ? [{ ...result, documentId }] : [],
    );
    const main = seen.find((s) => s.place === 'page');
    if (!main || main.origin === 'null') return { cannot: 'closed' };
    // The address of the tab and that of the document that answered must be the same.
    if (main.documentId !== put.documentId || main.origin !== url.origin) {
      return { cannot: 'moving' };
    }
    const { origin, others } = main;
    const inside = seen.filter((s) =>
      frame === null
        ? s.place === 'same' && s.origin === origin
        : s.place === 'other' && s.origin === frame,
    );
    const found = pick(frame === null ? [main, ...inside] : inside);
    // The frame has gone, or it is not where its page says.
    const form = found ?? { state: 'none' as const, ...NOTHING };
    const { state, username, password, code, fresh, maxLength } = form;
    return {
      tabId,
      documentId: found?.documentId ?? main.documentId,
      mainId: main.documentId,
      origin,
      frame,
      form: { state, username, password, code, fresh, maxLength },
      others,
    };
  } catch {
    return { cannot: 'closed' };
  }
}

/** Runs a function in the document that [`look`] saw. `null` if it is gone. */
async function run<A extends unknown[], T>(
  page: Page,
  func: (...args: A) => T,
  ...args: A
): Promise<T | null> {
  try {
    const target = { tabId: page.tabId, documentIds: [page.documentId] };
    const [done] = await chrome.scripting.executeScript({ target, func, args });
    return done?.result ?? null;
  } catch {
    return null;
  }
}

export function write(page: Page, values: Values): Promise<Written | null> {
  return run(page, (v: Values) => (globalThis as unknown as World).argPage.fill(v), values);
}

/** What the form holds now. Only for the user's press on Arg's button (08 section 3.9, E-9). */
export function read(page: Page): Promise<Typed | null> {
  return run(page, () => (globalThis as unknown as World).argPage.typed());
}

/** Whether the document and its form are still there, before Arg creates a password for it. */
export async function still(page: Page): Promise<boolean> {
  const now = await run(page, () => (globalThis as unknown as World).argPage.survey());
  return now !== null && now.state === page.form.state && now.fresh === page.form.fresh;
}

/**
 * From now on Arg notices when the user sends a login form in this document, until the page is
 * left (src/watch.ts).
 */
export async function watch(page: Page): Promise<void> {
  const target = { tabId: page.tabId, documentIds: [page.documentId] };
  // The page may be gone. Nothing depends on it.
  await chrome.scripting.executeScript({ target, files: ['watch.js'] }).catch(() => undefined);
}
