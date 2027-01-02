// Account (docs/m2/DESIGN.md section 5): change the master password (02 section 3.6), replace
// the Recovery Kit (06 section 3.7), export (05 section 3.17) and delete the account (06
// section 3.17).
import { useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { Status } from './types';
import { NewPassword } from './password';
import { ConfirmKit, KitSheet } from './kit';

type Panel = 'password' | 'kit' | 'export' | 'delete' | null;

export function Account({ status, refresh }: { status: Status; refresh: () => Promise<void> }) {
  const [panel, setPanel] = useState<Panel>(null);
  const close = () => {
    setPanel(null);
    void refresh();
  };
  const online = !status.offline;

  if (panel === 'password') return <ChangePassword status={status} onClose={close} />;
  if (panel === 'kit') return <ReplaceKit status={status} onClose={close} />;
  if (panel === 'export') return <Export onClose={close} />;
  if (panel === 'delete') return <DeleteAccount onClose={close} onExport={() => setPanel('export')} />;
  return (
    <div class="pad narrow-content">
      <h2>Account</h2>
      <p class="muted">{status.email}</p>
      {!online && <p class="hint">Arg is unlocked offline: these actions need the server.</p>}
      <h3>Master password</h3>
      <p class="muted">
        Changing it signs out your other devices; they ask for the new password next time.
      </p>
      <button type="button" disabled={!online} onClick={() => setPanel('password')}>
        Change master password
      </button>
      <h3>Recovery Kit</h3>
      <p class="muted">
        Replace your kit if you lost it, or if someone else may have seen it. The old kit stops
        working.
      </p>
      <button type="button" disabled={!online} onClick={() => setPanel('kit')}>
        Replace Recovery Kit
      </button>
      <h3>Export</h3>
      <p class="muted">
        Save your items to a file that other password managers can import. The file is not
        encrypted.
      </p>
      <button type="button" disabled={!online} onClick={() => setPanel('export')}>
        Export…
      </button>
      <h3>Delete account</h3>
      <p class="muted">Deletes your account and vault on the server and on all your devices.</p>
      <button type="button" class="danger" disabled={!online} onClick={() => setPanel('delete')}>
        Delete account…
      </button>
    </div>
  );
}

function ChangePassword({ status, onClose }: { status: Status; onClose: () => void }) {
  const [next, setNext] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: Event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('current') as HTMLInputElement;
    const current = field.value;
    field.value = '';
    if (!next) return;
    setBusy(true);
    setError(null);
    try {
      await call('change_password', { current, new: next });
      setDone(true);
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  if (done) {
    return (
      <div class="pad narrow-content">
        <h2>Master password changed</h2>
        <p>Your other devices were signed out and ask for the new password next time.</p>
        <button type="button" class="primary" onClick={onClose}>
          Done
        </button>
      </div>
    );
  }
  return (
    <form class="pad narrow-content" onSubmit={submit} autocomplete="off">
      <h2>Change master password</h2>
      <label>
        Current master password
        <input name="current" type="password" autocomplete="off" spellcheck={false} autoFocus />
      </label>
      <NewPassword breachService={status.breach_service} onChange={setNext} />
      {error && <p class="error">{error}</p>}
      <div class="row">
        <button type="button" onClick={onClose}>
          Cancel
        </button>
        <button type="submit" class="primary" disabled={busy || !next}>
          {busy ? 'Changing…' : 'Change password'}
        </button>
      </div>
    </form>
  );
}

function ReplaceKit({ status, onClose }: { status: Status; onClose: () => void }) {
  const [kit, setKit] = useState<string | null>(null);
  const [step, setStep] = useState<'intro' | 'kit' | 'confirm' | 'done'>('intro');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const show = async () => {
    setBusy(true);
    setError(null);
    try {
      setKit(await call<string>('replace_kit'));
      setStep('kit');
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="pad narrow-content">
      <h2>Replace Recovery Kit</h2>
      {step === 'intro' && (
        <div>
          <p>
            Arg makes a new kit. Once you have checked your copy and entered your master
            password, the old kit stops working and your account key changes.
          </p>
          <div class="row">
            <button type="button" onClick={onClose}>
              Cancel
            </button>
            <button type="button" class="primary" disabled={busy} onClick={show}>
              Make a new kit
            </button>
          </div>
        </div>
      )}
      {step === 'kit' && kit && (
        <KitSheet
          kit={kit}
          email={status.email}
          printCmd="print_kit"
          onNext={() => {
            setKit(null);
            setStep('confirm');
          }}
        />
      )}
      {step === 'confirm' && (
        <ConfirmKit
          challengeCmd="replace_kit_challenge"
          withPassword
          confirm={(groups, password) =>
            call<boolean>('replace_kit_confirm', { groups, password })
          }
          onConfirmed={() => setStep('done')}
          onShowAgain={show}
        />
      )}
      {step === 'done' && (
        <div>
          <p>Your new Recovery Kit is in place. The old one no longer works.</p>
          <button type="button" class="primary" onClick={onClose}>
            Done
          </button>
        </div>
      )}
      {error && <p class="error">{error}</p>}
    </div>
  );
}

function Export({ onClose }: { onClose: () => void }) {
  const [result, setResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: Event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('password') as HTMLInputElement;
    const password = field.value;
    field.value = '';
    setBusy(true);
    setError(null);
    try {
      const r = await call<{
        items: number;
        fill_only: number;
        vaults_left_out: number;
      } | null>('export', { password });
      const count = (n: number) => `${n} item${n === 1 ? '' : 's'}`;
      const left = r?.fill_only
        ? ` ${count(r.fill_only)} shared with you for filling in only ${r.fill_only === 1 ? 'is' : 'are'} not in the file.`
        : '';
      const n = r?.vaults_left_out ?? 0;
      const vaults = n
        ? ` ${n === 1 ? 'One of your vaults is' : `${n} of your vaults are`} not in the file, because Arg could not open or confirm ${n === 1 ? 'it' : 'them'}.`
        : '';
      setResult(r ? `Exported ${count(r.items)}.${left}${vaults}` : 'Cancelled.');
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form class="pad narrow-content" onSubmit={submit} autocomplete="off">
      <h2>Export</h2>
      <p class="error">
        The file is not encrypted. Anyone who can read it can read every password in it. Keep it
        only as long as you need it, then delete it.
      </p>
      <p class="muted">
        The file uses the layout of Bitwarden's unencrypted JSON export; Arg can import it back.
      </p>
      <label>
        Master password
        <input name="password" type="password" autocomplete="off" spellcheck={false} autoFocus />
      </label>
      {error && <p class="error">{error}</p>}
      {result && <p>{result}</p>}
      <div class="row">
        <button type="button" onClick={onClose}>
          {result ? 'Done' : 'Cancel'}
        </button>
        <button type="submit" class="primary" disabled={busy}>
          {busy ? 'Exporting…' : 'Choose file and export'}
        </button>
      </div>
    </form>
  );
}

function DeleteAccount({ onClose, onExport }: { onClose: () => void; onExport: () => void }) {
  const [sure, setSure] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: Event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('password') as HTMLInputElement;
    const password = field.value;
    field.value = '';
    setBusy(true);
    setError(null);
    try {
      await call('delete_account', { password });
      onClose();
    } catch (e) {
      setError(describe(e));
      setBusy(false);
    }
  };

  return (
    <form class="pad narrow-content" onSubmit={submit} autocomplete="off">
      <h2>Delete account</h2>
      <p>
        This removes your other devices, deletes your account and vault on the server, and
        erases Arg's data on this device. It cannot be undone, and the Recovery Kit will not
        bring it back.
      </p>
      <p>
        Export your items first if you want to keep them.{' '}
        <button type="button" class="link" onClick={onExport}>
          Export…
        </button>
      </p>
      <label class="check">
        <input type="checkbox" checked={sure} onChange={(e) => setSure(e.currentTarget.checked)} />
        I understand that my account and all my items will be deleted.
      </label>
      <label>
        Master password
        <input name="password" type="password" autocomplete="off" spellcheck={false} />
      </label>
      {error && <p class="error">{error}</p>}
      <div class="row">
        <button type="button" onClick={onClose}>
          Cancel
        </button>
        <button type="submit" class="danger" disabled={busy || !sure}>
          {busy ? 'Deleting…' : 'Delete my account'}
        </button>
      </div>
    </form>
  );
}
