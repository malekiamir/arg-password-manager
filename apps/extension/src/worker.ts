// The extension's background part: the shortcut that fills at once, what follows the browser's
// question about access to a site (src/frame.ts, src/sites.ts), and the typed logins that
// src/watch.ts notices. It listens to nothing from web pages or from other extensions (08 section
// 3.9, E-6).

import { Session } from './channel';
import { given } from './frame';
import { addressOf, fill } from './press';
import { sync } from './sites';
import { load } from './store';
import { look } from './tab';
import { heard, marked, offer } from './typed';

/** Fills if exactly one login matches. Returns false if the user has to look at the popup. */
async function fillAtOnce(tab: chrome.tabs.Tab): Promise<boolean> {
  const record = await load();
  if (!record) return false;
  const page = await look(tab);
  if ('cannot' in page || page.form.state !== 'login') return false;
  const session = await Session.open(record);
  try {
    const answer = await session.ask({ type: 'match', address: addressOf(page) });
    if ('problem' in answer) return false;
    const [login, second] = answer.done.logins;
    if (!login || second || answer.done.more) return false;
    return (await fill(session, page, login)) === 'filled';
  } finally {
    session.close();
  }
}

chrome.commands.onCommand.addListener((command, tab) => {
  if (command !== 'fill' || !tab) return;
  void fillAtOnce(tab)
    .catch(() => false)
    .then((done) => (done ? undefined : chrome.action.openPopup()))
    // Without a window in front there is nothing to open.
    .catch(() => undefined);
});

chrome.permissions.onAdded.addListener((added) => {
  void given(added).catch(() => undefined);
});

const keep = (): void => void sync().catch(() => undefined);
chrome.permissions.onRemoved.addListener(keep);
// An update of the extension ends what the browser runs for it.
chrome.runtime.onInstalled.addListener(keep);

let last: Promise<unknown> = Promise.resolve();
chrome.runtime.onMessage.addListener((message, sender) => {
  const typed = heard(message, sender);
  // One after the other, so that the button shows the last count. While Arg is locked or not
  // there, nothing is kept.
  if (typed) last = last.then(() => offer(typed.address, typed.login)).catch(() => undefined);
  // Any message wakes this part, but only a call like this one keeps it awake in Firefox.
  else void marked().catch(() => undefined);
});
