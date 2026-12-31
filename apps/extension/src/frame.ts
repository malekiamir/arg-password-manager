// A login form in a frame of another site (docs/m3/DESIGN.md section 4.4). The browser gives access
// to that one site after its own question, and Arg gives it back when the popup closes.
//
// That question closes the popup in a browser with a window. So the popup leaves its next address
// with the button: which document the user was asked about, and which site. The worker opens it
// again once the browser has given access. The worker also gives the access back: what a popup
// asks for while it closes may never reach the browser.

import { request } from './access';
import { sync } from './sites';
import type { Page } from './tab';

const POPUP = 'popup.html';

const access = (frame: string): string[] => [`${frame}/*`];

/** Asks for access to `frame`. Only right after the user's click, and before anything else. */
export function ask(page: Page, frame: string): Promise<boolean> {
  const next = new URLSearchParams({ document: page.mainId, frame });
  void chrome.action.setPopup({ tabId: page.tabId, popup: `${POPUP}?${next}` });
  return request(access(frame)).then((given) => {
    void chrome.action.setPopup({ tabId: page.tabId, popup: POPUP });
    return given;
  });
}

/** The frame that the user agreed to for this very document, right before the popup opened. */
export async function agreed(page: Page): Promise<string | null> {
  const next = new URLSearchParams(location.search);
  const frame = next.get('frame');
  if (frame !== null) {
    void chrome.action.setPopup({ tabId: page.tabId, popup: POPUP });
    const here = next.get('document') === page.mainId;
    if (here && (await chrome.permissions.contains({ origins: access(frame) }))) return frame;
  }
  // Access that is left over is of no use to anything else.
  await giveBack();
  return null;
}

/** In the worker: for how many answers of the browser it still waits until the popup closes. */
let busy = 0;

/** Keeps only the sites on which the user wants Arg to ask by itself (src/sites.ts). */
async function giveBack(): Promise<void> {
  const [{ origins = [] }, sites] = await Promise.all([chrome.permissions.getAll(), sync()]);
  const over = origins.filter((o) => !sites.includes(o));
  if (over.length > 0 && busy === 0) await chrome.permissions.remove({ origins: over });
}

const wait = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

async function popupIsOpen(): Promise<boolean> {
  return (await chrome.runtime.getContexts({ contextTypes: ['POPUP'] })).length > 0;
}

/**
 * In the worker: the browser has given access. Opens the popup again if the browser's question
 * closed it, and gives the access back once the popup is closed.
 */
export async function given({ origins = [] }: chrome.permissions.Permissions): Promise<void> {
  busy += 1;
  await reopen(origins).catch(() => undefined);
  busy -= 1;
  // The user may have closed the popup and agreed again meanwhile. Then the last one does it.
  if (busy === 0) await giveBack();
}

/** Whether the popup has left its next address with the button of the tab in front: see `ask`. */
async function askedAboutFrame(): Promise<boolean> {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (tab?.id === undefined) return false;
  return new URL(await chrome.action.getPopup({ tabId: tab.id })).searchParams.has('frame');
}

/** Returns when the popup is closed. */
async function reopen(origins: string[]): Promise<void> {
  const frame = await askedAboutFrame();
  // A site where Arg asks by itself is registered with the browser (src/sites.ts). If the browser
  // did not have to ask the user, that may be done only a moment after its yes.
  for (let n = 0; n < 20; n++) {
    const sites = await sync();
    if (origins.every((o) => sites.includes(o))) return;
    if (frame || (await popupIsOpen())) break;
    await wait(50);
  }
  // The browser opens a popup only while its window is in front, and that may take a moment after
  // the user's answer.
  let opened = false;
  for (let n = 0; frame && n < 20 && !opened && !(await popupIsOpen()); n++) {
    if (n > 0) await wait(100);
    opened = await chrome.action.openPopup().then(
      () => true,
      () => false,
    );
  }
  // Firefox says that it has opened a popup a moment before the popup counts as open.
  for (let n = 0; n < 10 && opened && !(await popupIsOpen()); n++) await wait(100);
  while (await popupIsOpen()) await wait(300);
}
