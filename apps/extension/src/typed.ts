// A login that the user typed into a page (docs/m3/DESIGN.md section 4.5): what of it goes to Arg,
// and the question that waits for them behind the toolbar button if a page sent it.

import { Session } from './channel';
import { paced } from './pace';
import type { Typed } from './page';
import { load } from './store';
import type { Address } from './wire';

export interface TypedLogin {
  username: string;
  /** What was typed as the current password, on a form that changes it. */
  oldPassword: string;
  /** The password that Arg would save. */
  password: string;
}

/** 08 section 2.2: the longest text of a login, in bytes. */
const LONGEST = 1024;

/** Whether Arg can take this text. A page can put anything into its fields. */
export function fits(text: string): boolean {
  return !text.includes('\0') && new TextEncoder().encode(text).length <= LONGEST;
}

/** The login in what a form holds, or `null` if there is none that Arg could save. */
export function loginIn({ username, password, fresh }: Typed): TypedLogin | null {
  const login =
    fresh === '' ? { username, oldPassword: '', password } : { username, oldPassword: password, password: fresh };
  return login.password !== '' && Object.values(login).every(fits) ? login : null;
}

/** A typed login, and where. */
export interface Heard {
  address: Address;
  login: TypedLogin;
}

/** What src/watch.ts sends: a typed login, or only that there may be one soon. */
export type Message = { typed: Typed; origin: string } | { soon: true };

/**
 * What a page's script has sent, if it is what src/watch.ts sends from a page or from a frame of
 * its own site (08 section 3.9, E-10). The browser names the sender, not the message. Should the
 * two differ, the page has gone on to another site, which must not get the login.
 */
export function heard(message: unknown, sender: chrome.runtime.Sender): Heard | null {
  const { id, origin, frameId, tab } = sender;
  if (id !== chrome.runtime.id || !origin?.startsWith('https://')) return null;
  const outside = URL.canParse(tab?.url ?? '') ? new URL(tab?.url ?? '').origin : null;
  if (frameId !== 0 && outside !== origin) return null;
  const { typed, origin: from } = (message ?? {}) as { typed?: unknown; origin?: unknown };
  if (typeof typed !== 'object' || typed === null || from !== origin) return null;
  const { username, password, fresh } = typed as Partial<Typed>;
  if (typeof username !== 'string' || typeof password !== 'string') return null;
  if (typeof fresh !== 'string') return null;
  const login = loginIn({ username, password, fresh });
  return login && { address: { page: origin, frame: null }, login };
}

/** Gives a typed login to Arg, which keeps it for 5 minutes, and marks the button. */
async function offer({ address, login }: Heard): Promise<void> {
  const record = await load();
  if (!record) return;
  const session = await Session.open(record);
  try {
    await session.ask({ type: 'offer', address, ...login });
    const waiting = await session.ask({ type: 'offers' });
    if ('done' in waiting) await mark(waiting.done.length);
  } finally {
    session.close();
  }
}

/**
 * Gives a typed login to Arg. For some seconds after a click, a page can make up logins and send its
 * form as often as it likes, and Arg takes only 200 requests of a browser in 10 minutes (08 section
 * 3.8). Each of these costs two. A person is not that fast. While Arg is locked or not there,
 * nothing is kept.
 */
export const give = paced(4, 30_000, offer);

/** Shows on the toolbar button how many typed logins wait. */
export async function mark(waiting: number): Promise<void> {
  await chrome.action.setBadgeText({ text: waiting === 0 ? '' : String(waiting) });
}

export async function marked(): Promise<boolean> {
  return (await chrome.action.getBadgeText({})) !== '';
}
