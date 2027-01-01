// Notices when the user sends a login form, and tells Arg what it held (docs/m3/DESIGN.md section
// 4.5; 08 section 3.9, E-10). It is in a page only if the user has switched that on for the site,
// or has pressed Arg's button there; src/page.ts is in the page before it. It shows nothing and
// changes nothing.
//
// A page can send its form by itself. So only what a person does counts, and the browser says
// whether they did something just now.
//
// The browser puts the worker to sleep after half a minute. What a page sends while it leaves gets
// lost if the worker must wake up first. So this wakes it while the user is at a login form.

import type { ArgPage } from './page';
import type { Message } from './typed';
import { sends } from './words';

// Chrome also shows the page's elements here, under their names. page.ts puts its own in front.
const world = globalThis as unknown as { argPage?: ArgPage; argWatch?: unknown };

/** Milliseconds: how often the worker is told, and for how long after the user's last touch. */
const [SOON, AGAIN, ENOUGH] = [1000, 20_000, 5 * 60_000];
let told = -SOON;
let touched = 0;
let next: ReturnType<typeof setTimeout> | undefined;

function send(message: Message): void {
  try {
    // The page may be gone before the answer, and there is none.
    void chrome.runtime.sendMessage(message).catch(() => undefined);
  } catch {
    // The extension has been updated or removed since.
  }
}

function tell(): void {
  told = performance.now();
  send({ soon: true });
  clearTimeout(next);
  next = setTimeout(() => performance.now() - touched < ENOUGH && tell(), AGAIN);
}

/** The user may send a login soon. */
function wake(): void {
  touched = performance.now();
  if (touched - told >= SOON) tell();
}

/** Milliseconds: a form that is sent so soon after a click or Enter is sent by that. */
const SAME = 5000;
let pressed = -SAME;
let last = '';

function note(by: Element, { type }: Event): void {
  if (!navigator.userActivation.isActive) return;
  // By now the page may have put something else in the place of the password, such as an encrypted
  // one.
  if (type === 'submit' && performance.now() - pressed < SAME) return;
  const typed = world.argPage?.typed(by);
  if (!typed || (typed.password === '' && typed.fresh === '')) return;
  if (type !== 'submit') pressed = performance.now();
  const now = JSON.stringify(typed);
  if (now === last) return;
  last = now;
  send({ typed, origin: window.origin });
}

const place = world.argPage?.place();
if (world.argWatch !== true && (place === 'page' || place === 'same')) {
  world.argWatch = true;
  // Before the page's own code can change the form, and with what stands in open shadow trees.
  const on = (kind: string, is: (at: Element, e: Event) => boolean, act = note): void =>
    addEventListener(
      kind,
      (e) => {
        const by = e.composedPath().find((at) => at instanceof Element && is(at, e));
        if (e.isTrusted && by) act(by as Element, e);
      },
      true,
    );
  const secret = (at: Element): boolean => at instanceof HTMLInputElement && at.type === 'password';
  for (const kind of ['focusin', 'keydown', 'pointerdown']) on(kind, secret, wake);
  on('pointerdown', sends, wake);
  if (world.argPage?.typed()) wake();
  on('submit', (at) => at instanceof HTMLFormElement);
  on('click', sends);
  on('keydown', (at, e) => {
    const { key, isComposing } = e as KeyboardEvent;
    return key === 'Enter' && !isComposing && at instanceof HTMLInputElement;
  });
}
