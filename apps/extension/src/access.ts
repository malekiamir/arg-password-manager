// Access to web sites, which the browser gives after a question of its own.

/**
 * Asks the browser for access. Only right after the user's click, and before anything else.
 *
 * The question closes a popup, and then nobody hears the answer here: the worker does. Firefox
 * would leave the popup open, on top of a part of its question. So there the popup closes itself,
 * unless the browser has nothing to ask.
 */
export function request(origins: string[]): Promise<boolean> {
  const answer = chrome.permissions.request({ origins });
  if (FIREFOX && location.pathname === '/popup.html') {
    const closes = (given: boolean): void => void (given || close());
    void chrome.permissions.contains({ origins }).then(closes, () => undefined);
  }
  return answer;
}
