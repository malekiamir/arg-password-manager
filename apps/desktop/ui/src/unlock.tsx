import { useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { Status } from './types';

export function Unlock({ status, onDone }: { status: Status; onDone: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (event: Event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('password') as HTMLInputElement;
    const password = field.value;
    // Cleared at once. The string itself cannot be wiped (DESIGN section 5).
    field.value = '';
    if (!password) return;
    setBusy(true);
    setError(null);
    try {
      await call('unlock', { password });
      await onDone();
    } catch (e) {
      setError(describe(e));
      setBusy(false);
    }
  };

  const quick = async () => {
    setBusy(true);
    setError(null);
    try {
      await call('quick_unlock');
      await onDone();
    } catch (e) {
      setError(describe(e));
      setBusy(false);
      await onDone();
    }
  };

  return (
    <div class="center">
      <form class="card narrow" onSubmit={submit} autocomplete="off">
        <h1>Unlock Arg</h1>
        <p class="muted">{status.email}</p>
        <label>
          Master password
          <input
            name="password"
            type="password"
            autocomplete="off"
            spellcheck={false}
            autoFocus
            disabled={busy}
          />
        </label>
        {error && <p class="error">{error}</p>}
        <button type="submit" class="primary" disabled={busy}>
          {busy ? 'Unlocking…' : 'Unlock'}
        </button>
        {status.quick_unlock && (
          <button type="button" class="quick" disabled={busy} onClick={quick}>
            Unlock with Touch ID
          </button>
        )}
        <p class="hint">
          Unlocking uses the server. Without it, Arg unlocks for the offline window set in
          Settings.
        </p>
      </form>
    </div>
  );
}
