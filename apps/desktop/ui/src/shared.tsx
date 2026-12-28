// Small things that several screens use.
import { useEffect } from 'preact/hooks';
import { call } from './ipc';

export const when = (ms: number) => (ms ? new Date(ms).toLocaleString() : 'unknown');

/** The start of a device's id, by which the user tells devices apart. */
export const short = (id: string | null) => (id ? id.slice(0, 8) : 'unknown');

/** A device in a sentence. Its name is in quotes and never without the id: another of the user's
 * devices may have chosen it (05 section 2.2, rule 8). */
export const device = (id: string | null, name: string | null) =>
  name ? `${short(id)} “${name}”` : short(id);

export const isMac = navigator.userAgent.includes('Mac');
export const isLinux = navigator.userAgent.includes('Linux');
export const isWindows = navigator.userAgent.includes('Windows');

/** Calls `f` when the user closes the window, which leaves Arg running (src/window.rs). */
export function useClosed(f: () => void): void {
  useEffect(() => {
    addEventListener('arg-closed', f);
    return () => removeEventListener('arg-closed', f);
  });
}

/** Ends Arg, which closing the window does not. macOS has this in its menu. */
export function Quit() {
  if (isMac) return null;
  return (
    <button type="button" class="link" onClick={() => void call('quit').catch(() => undefined)}>
      Quit Arg
    </button>
  );
}
