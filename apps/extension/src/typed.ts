// A login that the user typed into a page (docs/m3/DESIGN.md section 4.5): what of it goes to Arg,
// and the question that waits for them behind the toolbar button if a page sent it.

import { Session } from './channel';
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

/** The login in what a form holds, or `null` if there is none that Arg could save. */
export function loginIn({ username, password, fresh }: Typed): TypedLogin | null {
  const login =
    fresh === '' ? { username, oldPassword: '', password } : { username, oldPassword: password, password: fresh };
  const fits = Object.values(login).every((s) => new TextEncoder().encode(s).length <= LONGEST);
  return login.password !== '' && fits ? login : null;
}

/** What src/watch.ts sends: a typed login, or only that there may be one soon. */
export type Message = { typed: Typed; origin: string } | { soon: true };

/**
 * What a page's script has sent, if it is what src/watch.ts sends from a page or from a frame of
 * its own site (08 section 3.9, E-10). The browser names the sender, not the message. Should the
 * two differ, the page has gone on to another site, which must not get the login.
 */
export function heard(
  message: unknown,
  sender: chrome.runtime.Sender,
): { address: Address; login: TypedLogin } | null {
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
export async function offer(address: Address, login: TypedLogin): Promise<void> {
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

/** Shows on the toolbar button how many typed logins wait. */
export async function mark(waiting: number): Promise<void> {
  await chrome.action.setBadgeText({ text: waiting === 0 ? '' : String(waiting) });
}

export async function marked(): Promise<boolean> {
  return (await chrome.action.getBadgeText({})) !== '';
}
