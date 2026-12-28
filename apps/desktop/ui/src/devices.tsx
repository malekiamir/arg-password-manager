// Devices (docs/m2/DESIGN.md section 5): the account's devices with tier and fingerprint,
// removal (06 section 3.5), and approving a new device (06 section 3.4, SAS mode).
import { useEffect, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type {
  Approve,
  DeviceRow,
  EnrollRequest,
  RemovalOutcome,
  RemovalPreview,
  RemoveReason,
  Status,
} from './types';
import { NewPassword } from './password';
import { device, short, when } from './shared';

export function Devices({ status, refresh }: { status: Status; refresh: () => Promise<void> }) {
  const [devices, setDevices] = useState<DeviceRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [naming, setNaming] = useState<string | null>(null);

  const load = async () => {
    setError(null);
    try {
      setDevices(await call<DeviceRow[]>('devices'));
    } catch (e) {
      setError(describe(e));
    } finally {
      await refresh();
    }
  };

  useEffect(() => {
    void load();
  }, []);

  if (adding) {
    return (
      <AddDevice
        onClose={() => {
          setAdding(false);
          void load();
        }}
      />
    );
  }
  if (removing) {
    return (
      <RemoveDevice
        id={removing}
        status={status}
        onClose={() => {
          setRemoving(null);
          void load();
        }}
      />
    );
  }

  return (
    <div class="pad narrow-content">
      <div class="detail-head">
        <h2>Devices</h2>
        <button type="button" class="primary" disabled={status.offline} onClick={() => setAdding(true)}>
          Add a device
        </button>
      </div>
      {status.offline && (
        <p class="hint">Arg is unlocked offline: device changes need the server.</p>
      )}
      <p class="muted">
        Each device has its own keys, made on it, and can open your vault only after one of your
        devices approved it. To check a device, open this page on it: the fingerprint of the one
        marked “this device” there is the same as here.
      </p>
      {error && <p class="error">{error}</p>}
      {devices?.map((d) => (
        <div key={d.id} class="field">
          <div class="device">
            <div>
              <strong>{d.name ? `“${d.name}”` : 'Device'}</strong>{' '}
              <span class="mono">{short(d.id)}</span>
              {d.this_device && <span class="badge">this device</span>}
            </div>
            <button type="button" onClick={() => setNaming(d.id)}>
              {d.name ? 'Rename' : 'Name'}
            </button>
            <button
              type="button"
              class="danger"
              disabled={status.offline}
              onClick={() => setRemoving(d.id)}
            >
              Remove
            </button>
          </div>
          {naming === d.id && (
            <NameDevice
              device={d}
              onClose={(changed) => {
                setNaming(null);
                if (changed) void load();
              }}
            />
          )}
          <div class="hint">
            Tier {d.tier}, {d.storage}. Added {when(d.added_at)}
            {d.added_by
              ? ` by device ${device(d.added_by, devices.find((o) => o.id === d.added_by)?.name ?? null)}`
              : ' when the account was made'}
          </div>
          <div class="hint">
            Fingerprint <span class="mono">{d.fingerprint}</span>
          </div>
          <div class="hint">{d.tier_reason}</div>
        </div>
      ))}
    </div>
  );
}

/** A name for a device, which only the user's own devices see. */
function NameDevice({
  device: d,
  onClose,
}: {
  device: DeviceRow;
  onClose: (changed: boolean) => void;
}) {
  const [name, setName] = useState(d.name ?? '');
  const [error, setError] = useState<string | null>(null);

  const save = async (event: Event) => {
    event.preventDefault();
    try {
      await call('rename_device', { id: d.id, name });
      onClose(true);
    } catch (e) {
      setError(describe(e));
    }
  };

  return (
    <form class="naming" onSubmit={save} autocomplete="off">
      <div class="row">
        <input
          value={name}
          maxLength={64}
          placeholder="For example: Work laptop"
          aria-label="Name of the device"
          spellcheck={false}
          autoFocus
          onInput={(e) => setName(e.currentTarget.value)}
        />
        <button type="button" onClick={() => onClose(false)}>
          Cancel
        </button>
        <button type="submit" class="primary">
          Save
        </button>
      </div>
      <p class="hint">
        Your other devices show it too, and nobody else sees it. Leave it empty to have none.
      </p>
      {error && <p class="error">{error}</p>}
    </form>
  );
}

const REASONS: [RemoveReason, string][] = [
  ['retired', 'I no longer use it'],
  ['lost', 'It is lost or stolen'],
  ['compromised', 'Someone else may have used it'],
  ['other', 'Another reason'],
];

function RemoveDevice({
  id,
  status,
  onClose,
}: {
  id: string;
  status: Status;
  onClose: () => void;
}) {
  const [preview, setPreview] = useState<RemovalPreview | null>(null);
  const [reason, setReason] = useState<RemoveReason>('retired');
  const [usedUnlocked, setUsedUnlocked] = useState(false);
  const [changePassword, setChangePassword] = useState(false);
  const [newPassword, setNewPassword] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<RemovalOutcome | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    call<RemovalPreview>('removal_preview', { id }).then(setPreview, (e) => setError(describe(e)));
  }, [id]);

  const exposing = reason === 'lost' || reason === 'compromised';
  const self = preview?.device.this_device ?? false;

  const submit = async (event: Event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('password') as HTMLInputElement;
    const password = field.value;
    field.value = '';
    setBusy(true);
    setError(null);
    try {
      setOutcome(
        await call<RemovalOutcome>('remove_device', {
          id,
          reason,
          usedUnlocked,
          password,
          newPassword: changePassword ? newPassword : null,
        }),
      );
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  if (outcome) {
    return (
      <div class="pad narrow-content">
        <h2>Device removed</h2>
        <p>
          Removed {outcome.removed.length} device{outcome.removed.length === 1 ? '' : 's'}. The
          server stopped answering {outcome.removed.length === 1 ? 'it' : 'them'} at once.
        </p>
        {outcome.rotated && <p>Your account key changed, so the removed devices cannot read anything new.</p>}
        {outcome.kit_replacement_required && (
          <p class="error">
            Your Recovery Kit was set up by a removed device. Replace it now (Account › Recovery
            Kit): your account key changes only after that.
          </p>
        )}
        {!outcome.rotated && !outcome.kit_replacement_required && status.rotation_pending && (
          <p class="error">Lock Arg and unlock it with your password to finish changing your account key.</p>
        )}
        {outcome.exposed.length > 0 && (
          <div>
            <p>
              The removed devices could read these items. Change their passwords on the
              websites they belong to:
            </p>
            <ul>
              {outcome.exposed.map((t, i) => (
                <li key={i}>{t || '(untitled)'}</li>
              ))}
            </ul>
          </div>
        )}
        <button type="button" class="primary" onClick={onClose}>
          Done
        </button>
      </div>
    );
  }

  return (
    <form class="pad narrow-content" onSubmit={submit} autocomplete="off">
      <h2>Remove {self ? 'this device' : 'a device'}</h2>
      {preview && (
        <p class="muted">
          Device {device(preview.device.id, preview.device.name)} · tier {preview.device.tier} ·{' '}
          {preview.device.storage} · fingerprint{' '}
          <span class="mono">{preview.device.fingerprint}</span>
        </p>
      )}
      {self && (
        <p class="error">
          Removing this device erases Arg's data on it. Your other devices keep the account.
        </p>
      )}
      <label>
        Why?
        <select value={reason} onChange={(e) => setReason(e.currentTarget.value as RemoveReason)}>
          {REASONS.map(([r, text]) => (
            <option key={r} value={r}>
              {text}
            </option>
          ))}
        </select>
      </label>
      {!exposing && (
        <label class="check">
          <input
            type="checkbox"
            checked={usedUnlocked}
            onChange={(e) => setUsedUnlocked(e.currentTarget.checked)}
          />
          Someone else may have used it while Arg was unlocked
        </label>
      )}
      {preview && preview.introduced.length > 0 && (
        <div class={exposing ? 'error' : 'muted'}>
          {exposing
            ? 'This also removes the devices it approved, since they could have been added by whoever has it:'
            : 'It approved the devices below, and they stay. Remove any that you do not know or no longer use, too:'}
          <ul>
            {preview.introduced.map((d) => (
              <li key={d.id}>
                {device(d.id, d.name)}, fingerprint <span class="mono">{d.fingerprint}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {preview?.kit_introduced && (
        <p class="error">
          Your Recovery Kit was set up by this device. You will need to replace the kit.
        </p>
      )}
      {(exposing || usedUnlocked) && (
        <p class="hint">
          Arg will list the items the device could read, so you can change those passwords.
        </p>
      )}
      {!self && (
        <label class="check">
          <input
            type="checkbox"
            checked={changePassword}
            onChange={(e) => setChangePassword(e.currentTarget.checked)}
          />
          Also change my master password
        </label>
      )}
      {changePassword && !self && (
        <NewPassword breachService={status.breach_service} onChange={setNewPassword} />
      )}
      <label>
        Current master password
        <input name="password" type="password" autocomplete="off" spellcheck={false} />
      </label>
      {error && <p class="error">{error}</p>}
      <div class="row">
        <button type="button" onClick={onClose}>
          Cancel
        </button>
        <button
          type="submit"
          class="primary"
          disabled={busy || !preview || (changePassword && !newPassword)}
        >
          {busy ? 'Removing…' : 'Remove'}
        </button>
      </div>
    </form>
  );
}

const APPROVE_POLL_MS = 2000;

function AddDevice({ onClose }: { onClose: () => void }) {
  const [requests, setRequests] = useState<EnrollRequest[] | null>(null);
  const [chosen, setChosen] = useState<EnrollRequest | null>(null);
  const [approve, setApprove] = useState<Approve | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // The open requests, until one is chosen.
  useEffect(() => {
    if (chosen) return undefined;
    const tick = () =>
      call<EnrollRequest[]>('approve_requests').then(setRequests, (e) => setError(describe(e)));
    void tick();
    const timer = setInterval(() => void tick(), APPROVE_POLL_MS);
    return () => clearInterval(timer);
  }, [chosen]);

  // The chosen run's progress, until the code shows.
  useEffect(() => {
    if (!chosen || !approve || approve.state !== 'waiting_for_code') return undefined;
    const timer = setInterval(async () => {
      try {
        setApprove(await call<Approve>('approve_status', { id: chosen.id }));
      } catch (e) {
        setError(describe(e));
        setApprove(null);
        setChosen(null);
      }
    }, APPROVE_POLL_MS);
    return () => clearInterval(timer);
  }, [chosen, approve]);

  const begin = async (event: Event) => {
    event.preventDefault();
    if (!chosen) return;
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('password') as HTMLInputElement;
    const password = field.value;
    field.value = '';
    setBusy(true);
    setError(null);
    try {
      await call<EnrollRequest>('approve_begin', { id: chosen.id, password });
      setApprove(await call<Approve>('approve_status', { id: chosen.id }));
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    if (!chosen) return;
    setBusy(true);
    setError(null);
    try {
      let a = await call<Approve>('approve_confirm', { id: chosen.id });
      for (let i = 0; a.state === 'waiting_for_device' && i < 30; i++) {
        await new Promise((r) => setTimeout(r, APPROVE_POLL_MS));
        a = await call<Approve>('approve_confirm', { id: chosen.id });
      }
      setApprove(a);
    } catch (e) {
      setError(describe(e));
      setApprove(null);
      setChosen(null);
    } finally {
      setBusy(false);
    }
  };

  const cancel = async () => {
    if (chosen) await call('approve_cancel', { id: chosen.id }).catch(() => undefined);
    onClose();
  };

  return (
    <div class="pad narrow-content">
      <h2>Add a device</h2>
      {!chosen && (
        <div>
          <p class="muted">
            On the new device, choose "Add this device to my account" and sign in. Its request
            appears here.
          </p>
          {requests?.length === 0 && <p class="hint">No request yet. Waiting…</p>}
          {requests?.map((r) => (
            <div key={r.id} class="field">
              <div class="field-value">
                <strong>New device</strong>
                <span class="badge">Tier {r.tier}</span>
                <span class="muted">{r.storage}</span>
                <span class="spacer" />
                <button type="button" class="primary" onClick={() => setChosen(r)}>
                  Approve…
                </button>
              </div>
              <div class="hint">
                Server-reported: asked {when(r.requested_at)} from network {r.network}
              </div>
              <div class="hint">{r.tier_reason}</div>
            </div>
          ))}
        </div>
      )}
      {chosen && !approve && (
        <form onSubmit={begin} autocomplete="off">
          <p>
            Approve only a device you are setting up yourself, now. If you did not ask for this,
            cancel and change your master password.
          </p>
          <label>
            Your master password
            <input name="password" type="password" autocomplete="off" spellcheck={false} autoFocus />
          </label>
          <button type="submit" class="primary" disabled={busy}>
            {busy ? 'Checking…' : 'Continue'}
          </button>
        </form>
      )}
      {approve?.state === 'waiting_for_code' && <p>Waiting for the new device…</p>}
      {approve?.state === 'show_code' && (
        <div>
          <p>Type this code on the new device:</p>
          <p class="sas mono">{approve.code}</p>
          <p>Did the new device say "Code accepted"?</p>
          <button type="button" class="primary" disabled={busy} onClick={confirm}>
            {busy ? 'Adding…' : 'Yes, add it'}
          </button>
        </div>
      )}
      {approve?.state === 'waiting_for_device' && <p>Waiting for the new device to finish…</p>}
      {approve?.state === 'done' && (
        <div>
          <p>The device was added. It can now open your vault. You can give it a name in the list.</p>
          <button type="button" class="primary" onClick={onClose}>
            Done
          </button>
        </div>
      )}
      {error && <p class="error">{error}</p>}
      {approve?.state !== 'done' && (
        <button type="button" onClick={cancel}>
          Cancel
        </button>
      )}
    </div>
  );
}
