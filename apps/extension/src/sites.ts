// The automatic question whether to save a login (docs/m3/DESIGN.md section 4.5): off, on for some
// sites, or on for all. Where it is on, the browser itself puts src/watch.ts into the pages, and
// only while the user lets Arg into them.
//
// The browser's own question closes the popup. So what the user chose is given to the browser
// before it asks, and counts once it has given access.

import { request } from './access';
import { loadSites, saveSites } from './store';

const ID = 'watch';
export const ALL = 'https://*/*';
export const patternOf = (origin: string): string => `${origin}/*`;

const has = (pattern: string): Promise<boolean> =>
  chrome.permissions.contains({ origins: [pattern] }).catch(() => false);

async function registered(): Promise<string[]> {
  const [script] = await chrome.scripting.getRegisteredContentScripts({ ids: [ID] });
  return script?.matches ?? [];
}

async function register(matches: string[], before: string[]): Promise<void> {
  if (matches.length === 0) {
    if (before.length > 0) await chrome.scripting.unregisterContentScripts({ ids: [ID] });
    return;
  }
  const script = {
    id: ID,
    js: ['page.js', 'watch.js'],
    matches,
    allFrames: true,
    runAt: 'document_idle' as const,
  };
  const make = (): Promise<void> => chrome.scripting.registerContentScripts([script]);
  const change = (): Promise<void> => chrome.scripting.updateContentScripts([script]);
  // Another window may have done the first step meanwhile.
  await (before.length > 0 ? change().catch(make) : make().catch(change));
}

/**
 * Brings what the user chose, what the browser runs and what it lets Arg into together, and
 * returns the sites on which Arg asks. An update of the extension clears what the browser runs,
 * and the user may take the access back in the browser's settings.
 *
 * A site that the browser may still be asking about stays registered, which without access has no
 * effect. `tidy` ends that: for the popup, which is closed while the browser asks.
 */
export async function sync(tidy = false): Promise<string[]> {
  const [stored, running] = await Promise.all([loadSites(), registered()]);
  const chosen = [...new Set([...stored, ...running])];
  const given = await Promise.all(chosen.map(has));
  const sites = chosen.filter((_, n) => given[n]).sort();
  const waiting = tidy ? [] : running.filter((p) => !stored.includes(p) && !sites.includes(p));
  const same = (a: string[], b: string[]): boolean => [...a].sort().join() === [...b].sort().join();
  if (!same(stored, sites)) await saveSites(sites);
  const wanted = [...sites, ...waiting];
  // The worker and a window may do this at the same time. The next call repairs what is missing.
  if (!same(running, wanted)) await register(wanted, running).catch(() => undefined);
  return sites;
}

/**
 * Switches it on for one more pattern. Only right after the user's click, and before anything
 * else. Returns the sites afterwards: without the new one if the user said no.
 */
export function add(pattern: string, sites: string[]): Promise<string[]> {
  const registering = register([...sites, pattern], sites).catch(() => undefined);
  const answer = request([pattern]).catch(() => false);
  // Chrome does not ask again for what the user has agreed to before, and may say yes first.
  return Promise.all([answer, registering]).then(() => sync(true));
}

/** Switches it off, and gives the access back. */
export async function remove(patterns: string[]): Promise<string[]> {
  const left = (all: string[]): string[] => all.filter((p) => !patterns.includes(p));
  const running = await registered();
  await register(left(running), running);
  await saveSites(left(await loadSites()));
  await chrome.permissions.remove({ origins: patterns });
  return sync();
}
