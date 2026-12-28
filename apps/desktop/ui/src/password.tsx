// Password strength, and the new-password fields of password change and recovery.
import { useEffect, useRef, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { PasswordCheck } from './types';

const SCORE_TEXT = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];

export function Strength({
  check,
  checking,
  breachService,
}: {
  check: PasswordCheck | null;
  checking: boolean;
  breachService: string;
}) {
  if (!check) return <p class="hint">{checking ? 'Checking…' : ' '}</p>;
  return (
    <div class="strength">
      <meter min={0} max={4} low={2} high={3} optimum={4} value={check.score} />
      <span>{SCORE_TEXT[check.score] ?? ''}</span>
      {!check.long_enough && <p class="error">Use at least 12 characters.</p>}
      {check.warning && <p class="error">{check.warning}</p>}
      {check.suggestions.map((s) => (
        <p key={s} class="hint">
          {s}
        </p>
      ))}
      <p class={check.breach === 'found' ? 'error' : 'hint'}>
        {check.breach === 'found' &&
          `This password appears in known data breaches (${check.breach_count ?? 'many'} times). Choose another.`}
        {check.breach === 'not_found' && 'Not found in known data breaches.'}
        {check.breach === 'unavailable' && 'The breach check could not be reached.'}
        {check.breach === 'not_checked' && 'Not checked against known data breaches.'}{' '}
        Breach check: {breachService}. Only the first characters of a hash of your password are
        sent.
      </p>
    </div>
  );
}

/**
 * A new master password typed twice and checked by the core. `onChange` gets the password
 * once it passes the policy and both copies match, otherwise `null`.
 */
export function NewPassword({
  breachService,
  label = 'New master password',
  onChange,
}: {
  breachService: string;
  label?: string;
  onChange: (password: string | null) => void;
}) {
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [check, setCheck] = useState<PasswordCheck | null>(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const seq = useRef(0);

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
  const ready = !!check?.acceptable && matches && !checking;
  useEffect(() => onChange(ready ? password : null), [ready, password]);

  return (
    <div>
      <label>
        {label}
        <input
          type="password"
          value={password}
          autocomplete="off"
          spellcheck={false}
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
      {error && <p class="error">{error}</p>}
    </div>
  );
}
