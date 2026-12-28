// A device with no account: create one, add this device to an account (06 section 3.4, SAS
// mode), or recover the account with the Recovery Kit (06 sections 3.8 and 3.10).
import { useEffect, useState } from 'preact/hooks';
import { call, describe, isCmdError } from './ipc';
import type { EnrollState, RecoverProgress, Status } from './types';
import { SignUp } from './signup';
import { ConfirmKit, KitSheet } from './kit';
import { NewPassword } from './password';

type Choice = 'menu' | 'signup' | 'enroll' | 'recover';

const TIER_TEXT: Record<string, string> = {
  B: 'Its keys are in its security chip.',
  C: 'It has no usable security chip: its keys are in the system keystore.',
};

export function Start({ status, onDone }: { status: Status; onDone: () => Promise<void> }) {
  const [choice, setChoice] = useState<Choice>(
    status.phase === 'signing_up' ? 'signup' : 'menu',
  );
  // One element per mode, so a phase change keeps the screen's state.
  const mode: Choice =
    status.phase === 'pending' ? 'enroll' : status.phase === 'recovering' ? 'recover' : choice;
  const back = () => setChoice('menu');
  // A recovery that ends early goes back to the kit, not to the menu.
  useEffect(() => {
    if (status.phase === 'recovering') setChoice('recover');
  }, [status.phase]);

  if (mode === 'signup') return <SignUp status={status} onDone={onDone} onBack={back} />;
  if (mode === 'enroll') return <Enroll status={status} onDone={onDone} onBack={back} />;
  if (mode === 'recover') return <Recover status={status} onDone={onDone} onBack={back} />;
  return (
    <div class="center">
      <div class="card wide">
        <h1>Arg</h1>
        {status.phase === 'wiped' && (
          <div class="banner warn">
            This device was removed from your account
            {status.removed_by_recovery
              ? ' when the account was recovered with the Recovery Kit'
              : ` by device ${status.removed_by ?? 'unknown'}`}
            {status.removed_at ? ` on ${new Date(status.removed_at).toLocaleString()}` : ''}, so
            Arg erased its data here. You can add it again below.
          </div>
        )}
        <div class="choices">
          <button type="button" class="choice" onClick={() => setChoice('enroll')}>
            <strong>Add this device to my account</strong>
            <span class="muted">Approve it from a device where Arg is already set up.</span>
          </button>
          <button type="button" class="choice" onClick={() => setChoice('recover')}>
            <strong>Recover my account with my Recovery Kit</strong>
            <span class="muted">If you have no other device, or forgot your master password.</span>
          </button>
          <button type="button" class="choice" onClick={() => setChoice('signup')}>
            <strong>Create a new account</strong>
            <span class="muted">Start with an empty vault.</span>
          </button>
        </div>
      </div>
    </div>
  );
}

const ENROLL_POLL_MS = 2000;

function Enroll({
  status,
  onDone,
  onBack,
}: {
  status: Status;
  onDone: () => Promise<void>;
  onBack: () => void;
}) {
  const [email, setEmail] = useState('');
  const [state, setState] = useState<EnrollState | null>(null);
  const [digits, setDigits] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = status.phase === 'pending';

  // Poll while the run is open.
  useEffect(() => {
    if (!pending) return undefined;
    let stop = false;
    const tick = async () => {
      try {
        const s = await call<EnrollState>('enroll_status');
        if (stop) return;
        setState(s);
        if (s === 'done') await onDone();
      } catch (e) {
        if (stop) return;
        // A failed check ends the run; the server being away does not.
        if (!(isCmdError(e) && e.code === 'Unreachable')) {
          setError(describe(e));
          setState(null);
          await onDone();
        }
      }
    };
    void tick();
    const timer = setInterval(() => void tick(), ENROLL_POLL_MS);
    return () => {
      stop = true;
      clearInterval(timer);
    };
  }, [pending]);

  const begin = async (event: Event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('password') as HTMLInputElement;
    const password = field.value;
    field.value = '';
    setBusy(true);
    setError(null);
    try {
      setState(await call<EnrollState>('enroll_begin', { email: email.trim(), password }));
      await onDone();
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  const enterCode = async (event: Event) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setState(await call<EnrollState>('enroll_enter_code', { digits: digits.trim() }));
    } catch (e) {
      setError(describe(e));
      await onDone();
    } finally {
      setDigits('');
      setBusy(false);
    }
  };

  const cancel = async () => {
    try {
      await call('enroll_cancel');
    } catch {
      // Already ended.
    }
    setState(null);
    await onDone();
    onBack();
  };

  if (!pending) {
    return (
      <div class="center">
        <form class="card narrow" onSubmit={begin} autocomplete="off">
          <h1>Add this device</h1>
          <p class="muted">
            Sign in, then approve this device on one of your other devices. Arg never sends your
            vault keys to a device you have not approved.
          </p>
          <label>
            Email
            <input type="email" value={email} onInput={(e) => setEmail(e.currentTarget.value)} />
          </label>
          <label>
            Master password
            <input name="password" type="password" autocomplete="off" spellcheck={false} />
          </label>
          {error && <p class="error">{error}</p>}
          <div class="row">
            <button type="button" onClick={onBack}>
              Back
            </button>
            <button type="submit" class="primary" disabled={busy || !email.trim()}>
              {busy ? 'Signing in…' : 'Continue'}
            </button>
          </div>
        </form>
      </div>
    );
  }

  return (
    <div class="center">
      <div class="card narrow">
        <h1>Add this device</h1>
        {status.device && (
          <p class="muted">
            This device is tier {status.device.tier} ({status.device.storage}).{' '}
            {TIER_TEXT[status.device.tier] ?? ''}
          </p>
        )}
        {(state === null || state === 'waiting_for_approver') && (
          <p>
            On a device where Arg is unlocked, open <strong>Devices</strong>, choose{' '}
            <strong>Add a device</strong> and approve this request. It shows a six-digit code.
          </p>
        )}
        {state === 'enter_code' && (
          <form onSubmit={enterCode} autocomplete="off">
            <p>Type the six digits your other device shows.</p>
            <label>
              Code
              <input
                class="mono"
                inputMode="numeric"
                maxLength={6}
                value={digits}
                autoFocus
                onInput={(e) => setDigits(e.currentTarget.value.replace(/\D/g, ''))}
              />
            </label>
            <button type="submit" class="primary" disabled={busy || digits.length !== 6}>
              Check the code
            </button>
          </form>
        )}
        {state === 'waiting_for_approval' && (
          <p>
            <strong>Code accepted.</strong> On your other device, confirm that this device showed
            "Code accepted". Arg then adds it.
          </p>
        )}
        {error && <p class="error">{error}</p>}
        <button type="button" onClick={cancel}>
          Cancel
        </button>
      </div>
    </div>
  );
}

const RECOVER_POLL_MS = 30_000;

type RecoverStep = 'kit' | 'confirm' | 'password';

function Recover({
  status,
  onDone,
  onBack,
}: {
  status: Status;
  onDone: () => Promise<void>;
  onBack: () => void;
}) {
  const [progress, setProgress] = useState<RecoverProgress | null>(null);
  const [step, setStep] = useState<RecoverStep | null>(null);
  const [kit, setKit] = useState<string | null>(null);
  const [password, setPassword] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const recovering = status.phase === 'recovering';

  useEffect(() => {
    if (!recovering) return undefined;
    const tick = () =>
      call<RecoverProgress>('recover_status').then(setProgress, (e) => setError(describe(e)));
    void tick();
    const timer = setInterval(() => void tick(), RECOVER_POLL_MS);
    return () => clearInterval(timer);
  }, [recovering]);

  const run = async (f: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await f();
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  const begin = (event: Event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const kitField = form.elements.namedItem('kit') as HTMLTextAreaElement;
    const pwField = form.elements.namedItem('password') as HTMLInputElement;
    const kitText = kitField.value;
    const pw = pwField.value;
    kitField.value = '';
    pwField.value = '';
    void run(async () => {
      setProgress(
        await call<RecoverProgress>('recover_begin', { kitText, password: pw || null }),
      );
      await onDone();
    });
  };

  const showKit = () =>
    run(async () => {
      setKit(await call<string>('recover_kit'));
      setStep('kit');
    });

  const finish = (pw: string) =>
    run(async () => {
      try {
        await call('recover_finish', { password: pw });
      } catch (e) {
        // The last step may be without an answer now, or need the kit again.
        await onDone();
        await call<RecoverProgress>('recover_status').then(setProgress, () => undefined);
        throw e;
      }
      await onDone();
    });

  const finishAgain = (event: Event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('password') as HTMLInputElement;
    const pw = field.value;
    field.value = '';
    if (pw) void finish(pw);
  };

  const cancel = () =>
    run(async () => {
      await call('recover_cancel');
      await onDone();
      onBack();
    });

  /** Leaves an unanswered last step and shows the form for the kit. */
  const useKit = () =>
    run(async () => {
      await call('recover_cancel');
      setProgress(null);
      setStep(null);
      await onDone();
    });

  if (recovering && progress?.state === 'unanswered') {
    return (
      <div class="center">
        <form class="card wide" onSubmit={finishAgain} autocomplete="off">
          <h1>Finish your recovery</h1>
          <p>
            Arg sent the last step of your recovery and got no answer. Enter the master password
            that you chose for it. Arg then finds out whether the step went through, and finishes
            the recovery.
          </p>
          <label>
            Master password
            <input name="password" type="password" autocomplete="off" spellcheck={false} />
          </label>
          {error && <p class="error">{error}</p>}
          <div class="row">
            <button type="button" disabled={busy} onClick={useKit}>
              Use my Recovery Kit instead
            </button>
            <button type="submit" class="primary" disabled={busy}>
              {busy ? 'Finishing…' : 'Finish recovery'}
            </button>
          </div>
        </form>
      </div>
    );
  }

  if (!recovering) {
    return (
      <div class="center">
        <form class="card wide" onSubmit={begin} autocomplete="off">
          <h1>Recover with your Recovery Kit</h1>
          <p>
            Recovery makes this device the only device of your account, with a new master
            password and a new kit. Your other devices are told at once and can cancel it while
            you wait.
          </p>
          <label>
            Recovery Kit
            <textarea
              name="kit"
              class="mono"
              rows={3}
              spellcheck={false}
              placeholder="ARGK1-…"
            />
          </label>
          <label>
            Master password, if you still know it (optional)
            <input name="password" type="password" autocomplete="off" spellcheck={false} />
          </label>
          <p class="hint">
            With the right password the wait is 24 hours; without it, 48 hours. If you started a
            recovery on this device before, typing the kit again continues it.
          </p>
          {error && <p class="error">{error}</p>}
          <div class="row">
            <button type="button" onClick={onBack}>
              Back
            </button>
            <button type="submit" class="primary" disabled={busy}>
              {busy ? 'Starting…' : 'Start recovery'}
            </button>
          </div>
        </form>
      </div>
    );
  }

  const ready = progress?.state === 'ready';
  return (
    <div class="center">
      <div class="card wide">
        <h1>Recovering your account</h1>
        {progress?.state === 'waiting' && (
          <p>
            Your other devices were notified. If nobody cancels, you can finish after{' '}
            <strong>{new Date(progress.end_time).toLocaleString()}</strong>. Keep this window
            open or come back then and type your kit again.
          </p>
        )}
        {progress?.state === 'closed' && (
          <p class="error">
            This recovery was cancelled, from one of your devices or with the kit. Nothing
            changed.
          </p>
        )}
        {ready && step === null && (
          <div>
            <p>The waiting period is over. Arg now makes your new Recovery Kit.</p>
            <button type="button" class="primary" disabled={busy} onClick={showKit}>
              Show my new kit
            </button>
          </div>
        )}
        {ready && step === 'kit' && kit && (
          <KitSheet
            kit={kit}
            email={null}
            printCmd="print_kit"
            onNext={() => {
              setKit(null);
              setStep('confirm');
            }}
          />
        )}
        {ready && step === 'confirm' && (
          <ConfirmKit
            challengeCmd="recover_kit_challenge"
            confirm={(groups) => call<boolean>('recover_confirm_kit', { groups })}
            onConfirmed={() => setStep('password')}
            onShowAgain={showKit}
          />
        )}
        {ready && step === 'password' && (
          <div>
            <p>
              Choose your master password. Arg suggests a new one; your old one also works if it
              still passes the checks.
            </p>
            <NewPassword breachService={status.breach_service} onChange={setPassword} />
            <button type="button" class="primary" disabled={busy || !password} onClick={() => password && void finish(password)}>
              {busy ? 'Recovering…' : 'Finish recovery'}
            </button>
          </div>
        )}
        {error && <p class="error">{error}</p>}
        <div class="row">
          <button type="button" class="danger" disabled={busy} onClick={cancel}>
            {progress?.state === 'closed' ? 'Close' : 'Cancel recovery'}
          </button>
        </div>
      </div>
    </div>
  );
}
