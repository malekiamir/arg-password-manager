// Notices when the user sends a login form, and tells Arg what it held (docs/m3/DESIGN.md section
// 4.5; 08 section 3.9, E-10). It is in a page only if the user has switched that on for the site,
// or has pressed Arg's button there; src/page.ts is in the page before it. It shows nothing and
// changes nothing.
//
// A page can send its form by itself. So only what a person does counts, and the browser says
// whether they did something just now.

import type { ArgPage } from './page';
import type { Message } from './typed';
import { sends } from './words';

const world = globalThis as unknown as { argPage?: ArgPage; argWatch?: true };

let last = '';

function note(by: Element): void {
  if (!navigator.userActivation.isActive) return;
  const typed = world.argPage?.typed(by);
  if (!typed || (typed.password === '' && typed.fresh === '')) return;
  // A click on the button and the form that it sends are one thing.
  const now = JSON.stringify(typed);
  if (now === last) return;
  last = now;
  const message: Message = { typed };
  try {
    // The page may be gone before the answer, and there is none.
    void chrome.runtime.sendMessage(message).catch(() => undefined);
  } catch {
    // The extension has been updated or removed since.
  }
}

const place = world.argPage?.place();
if (!world.argWatch && (place === 'page' || place === 'same')) {
  world.argWatch = true;
  // Before the page's own code can change the form, and with what stands in open shadow trees.
  const on = (kind: string, is: (at: Element, e: Event) => boolean): void =>
    addEventListener(
      kind,
      (e) => {
        const by = e.composedPath().find((at) => at instanceof Element && is(at, e));
        if (e.isTrusted && by) note(by as Element);
      },
      true,
    );
  on('submit', (at) => at instanceof HTMLFormElement);
  on('click', sends);
  on('keydown', (at, e) => {
    const { key, isComposing } = e as KeyboardEvent;
    return key === 'Enter' && !isComposing && at instanceof HTMLInputElement;
  });
}
