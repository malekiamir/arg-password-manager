import { useEffect, useRef, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { PasswordCheck, Status } from './types';
import { ConfirmKit, KitSheet } from './kit';
import { Strength } from './password';

type Step = 'email' | 'kit' | 'confirm' | 'password';

export function SignUp({
  status,
  onDone,
  onBack,
}: {
  status: Status;
  onDone: () => Promise<void>;
  onBack?: () => void;
}) {
  const [step, setStep] = useState<Step>('email');
  const [email, setEmail] = useState('');
  const [kit, setKit] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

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

  const showKit = () =>
    run(async () => {
      setKit(await call<string>('signup_kit'));
      setStep('kit');
    });

  const begin = (event: Event) => {
    event.preventDefault();
    void run(async () => {
      await call('signup_begin', { email: email.trim() });
      setKit(await call<string>('signup_kit'));
      setStep('kit');
    });
  };

  return (
    <div class="center">
      <div class="card wide">
        <h1>Create your Arg account</h1>
        <ol class="steps">
          <li class={step === 'email' ? 'current' : ''}>Email</li>
          <li class={step === 'kit' ? 'current' : ''}>Recovery Kit</li>
          <li class={step === 'confirm' ? 'current' : ''}>Check the kit</li>
          <li class={step === 'password' ? 'current' : ''}>Master password</li>
        </ol>

        {step === 'email' && (
          <form onSubmit={begin} autocomplete="off">
            {status.phase === 'signing_up' && (
              <p class="hint">
                A sign-up was started earlier. Starting again discards it and its kit.
              </p>
            )}
            <p>
              Arg encrypts everything on this device. Nobody at Arg can read your vault or reset
              your master password. If you lose both your master password and your Recovery Kit,
              your data cannot be recovered.
            </p>
            <label>
              Email
              <input
                type="email"
                value={email}
                onInput={(e) => setEmail(e.currentTarget.value)}
                autoFocus
                required
              />
            </label>
            {error && <p class="error">{error}</p>}
            <div class="row">
              {onBack && (
                <button type="button" onClick={onBack}>
                  Back
                </button>
              )}
              <button type="submit" class="primary" disabled={busy || !email.trim()}>
                {busy ? 'Starting…' : 'Continue'}
              </button>
            </div>
          </form>
        )}

        {step === 'kit' && kit && (
          <KitSheet
            kit={kit}
            email={email}
            printCmd="signup_print_kit"
            onNext={() =>
              run(async () => {
                setKit(null);
                setStep('confirm');
              })
            }
          />
        )}

        {step === 'confirm' && (
          <ConfirmKit
            challengeCmd="signup_kit_challenge"
            confirm={(groups) => call<boolean>('signup_confirm_kit', { groups })}
            onConfirmed={() => setStep('password')}
            onShowAgain={showKit}
          />
        )}

        {step === 'password' && (
          <MasterPassword breachService={status.breach_service} onDone={onDone} />
        )}

        {step !== 'email' && error && <p class="error">{error}</p>}
      </div>
    </div>
  );
}

function MasterPassword({
  breachService,
  onDone,
}: {
  breachService: string;
  onDone: () => Promise<void>;
}) {
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [code, setCode] = useState('');
  const [check, setCheck] = useState<PasswordCheck | null>(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const seq = useRef(0);

  // The estimate and breach check run in the core, 600 ms after typing stops.
  useEffect(() => {
    setCheck(null);
    if (!password) return undefined;
    const mine = ++seq.current;
    const timer = setTimeout(async () => {
      setChecking(true);
      try {
        const r = await call<PasswordCheck>('check_password', { password });
        if (seq.current === mine) setCheck(r);
      } catch (e) {
        if (seq.current === mine) setError(describe(e));
      } finally {
        if (seq.current === mine) setChecking(false);
      }
    }, 600);
    return () => clearTimeout(timer);
  }, [password]);

  const matches = password === repeat;
  const ready = !!check?.acceptable && matches && code.trim() !== '' && !checking;

  const submit = async (event: Event) => {
    event.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      await call('signup_finish', { code: code.trim(), password });
      setPassword('');
      setRepeat('');
      await onDone();
    } catch (e) {
      setError(describe(e));
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} autocomplete="off">
      <p>
        Choose a master password of at least 12 characters. A few unrelated words make a strong,
        memorable one. You will type it every time you unlock Arg.
      </p>
      <label>
        Master password
        <input
          type="password"
          value={password}
          autocomplete="off"
          spellcheck={false}
          autoFocus
          onInput={(e) => setPassword(e.currentTarget.value)}
        />
      </label>
      {password && <Strength check={check} checking={checking} breachService={breachService} />}
      <label>
        Repeat it
        <input
          type="password"
          value={repeat}
          autocomplete="off"
          spellcheck={false}
          onInput={(e) => setRepeat(e.currentTarget.value)}
        />
      </label>
      {repeat && !matches && <p class="error">The two passwords differ.</p>}
      <label>
        Sign-up code
        <input
          class="mono"
          value={code}
          spellcheck={false}
          onInput={(e) => setCode(e.currentTarget.value)}
        />
      </label>
      <p class="hint">
        The code from the sign-up email. In this development build the server writes it to its
        log instead.
      </p>
      {error && <p class="error">{error}</p>}
      <button type="submit" class="primary" disabled={!ready || busy}>
        {busy ? 'Creating your account…' : 'Create account'}
      </button>
    </form>
  );
}
