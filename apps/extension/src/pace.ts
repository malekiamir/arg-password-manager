// Keeps what web pages cause at the pace of a person (08 section 3.9, E-10).

/**
 * Passes on at most `most` things in any `within` milliseconds, one after the other. Of those that
 * must wait, only the newest counts.
 */
export function paced<T>(
  most: number,
  within: number,
  pass: (thing: T) => Promise<void>,
): (thing: T) => Promise<void> {
  const passed: number[] = [];
  let newest: [T] | null = null;
  let busy = false;
  return async (thing) => {
    newest = [thing];
    if (busy) return;
    busy = true;
    while (newest) {
      const first = passed.length < most ? undefined : passed[0];
      const wait = first === undefined ? 0 : first + within - performance.now();
      if (wait > 0) {
        await new Promise((r) => setTimeout(r, wait));
        continue;
      }
      if (first !== undefined) passed.shift();
      passed.push(performance.now());
      const [next]: [T] = newest;
      newest = null;
      await pass(next).catch(() => undefined);
    }
    busy = false;
  };
}
