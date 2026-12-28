// The Recovery Kit sheet and its check, shared by sign-up, kit replacement and recovery.
import { useEffect, useState } from 'preact/hooks';
import { call, describe } from './ipc';

const CONFIRM_ATTEMPTS = 3;

/** "ARGK1-ABCD-EFGH-…" → ["ABCD", "EFGH", …]. */
export function kitGroups(text: string): string[] {
  return text
    .replace(/^ARGK1-/, '')
    .split(/[-\s]+/)
    .filter(Boolean);
}

export function KitSheet({
  kit,
  email,
  printCmd,
  onNext,
}: {
  kit: string;
  email: string | null;
  printCmd: 'signup_print_kit' | 'print_kit';
  onNext: () => void;
}) {
  const [stored, setStored] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const groups = kitGroups(kit);

  const print = async () => {
    setError(null);
    try {
      await call(printCmd);
    } catch (e) {
      setError(describe(e));
    }
  };

  return (
    <div>
      <p>
        This is your Recovery Kit. With it you can get back into your account if you forget your
        master password. Print it or write it down, and keep it somewhere safe and offline.
        Anyone who has it and your email can open your vault.
      </p>
      <div class="kit-sheet">
        <h2 class="print-only">Arg Recovery Kit</h2>
        {email && <p class="print-only">Account: {email}</p>}
        <ol class="kit-groups">
          {groups.map((g, i) => (
            <li key={i}>
              <span class="kit-index">{i + 1}</span>
              <span class="kit-group">{g}</span>
            </li>
          ))}
        </ol>
        <p class="kit-text">{kit}</p>
        <p class="print-only">Keep this sheet offline. Arg shows a kit only once.</p>
      </div>
      <p class="hint">Arg shows the kit only now. After this step it is gone from the screen.</p>
      <div class="row">
        <button type="button" onClick={print}>
          Print
        </button>
      </div>
      <label class="check">
        <input type="checkbox" checked={stored} onChange={(e) => setStored(e.currentTarget.checked)} />
        I have printed or written down my Recovery Kit and stored it safely.
      </label>
      {error && <p class="error">{error}</p>}
      <button type="button" class="primary" disabled={!stored} onClick={onNext}>
        Continue
      </button>
    </div>
  );
}

/** Three groups typed back from the kit; with `withPassword`, a fresh master password too. */
export function ConfirmKit({
  challengeCmd,
  confirm,
  withPassword = false,
  onConfirmed,
  onShowAgain,
}: {
  challengeCmd: string;
  confirm: (groups: string[], password: string) => Promise<boolean>;
  withPassword?: boolean;
  onConfirmed: () => void;
  onShowAgain: () => Promise<void>;
}) {
  const [positions, setPositions] = useState<number[] | null>(null);
  const [typed, setTyped] = useState(['', '', '']);
  const [failures, setFailures] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    call<number[]>(challengeCmd).then(setPositions, (e) => setError(describe(e)));
  }, [challengeCmd]);

  const submit = async (event: Event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('password') as HTMLInputElement | null;
    const password = field?.value ?? '';
    if (field) field.value = '';
    setBusy(true);
    setError(null);
    try {
      const ok = await confirm(typed, password);
      if (ok) {
        onConfirmed();
        return;
      }
      setFailures((n) => n + 1);
      setTyped(['', '', '']);
      setError('That does not match your kit. Check your copy and try again.');
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  if (failures >= CONFIRM_ATTEMPTS) {
    return (
      <div>
        <p>
          Three tries did not match. Your copy of the kit may have a mistake. Look at the kit
          again and correct your copy.
        </p>
        <button type="button" class="primary" onClick={() => void onShowAgain()}>
          Show the kit again
        </button>
      </div>
    );
  }

  return (
    <form onSubmit={submit} autocomplete="off">
      <p>To check your copy, type these three groups from your Recovery Kit.</p>
      {positions?.map((p, i) => (
        <label key={p}>
          Group {p}
          <input
            class="mono"
            value={typed[i]}
            maxLength={4}
            spellcheck={false}
            autoFocus={i === 0}
            onInput={(e) => {
              const next = [...typed];
              next[i] = e.currentTarget.value;
              setTyped(next);
            }}
          />
        </label>
      ))}
      {withPassword && (
        <label>
          Master password
          <input name="password" type="password" autocomplete="off" spellcheck={false} />
        </label>
      )}
      {error && <p class="error">{error}</p>}
      <button type="submit" class="primary" disabled={busy || !positions}>
        {busy ? 'Checking…' : 'Check'}
      </button>
    </form>
  );
}
