// Notices (06 section 3.15; docs/m2/DESIGN.md section 4.7). All but the server-reported ones
// come from statements this device verified; a push never makes a notice.
import { useEffect, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { Notice } from './types';
import { device, short, when } from './shared';

const REASON_TEXT: Record<string, string> = {
  retired: 'no longer used',
  lost: 'lost or stolen',
  compromised: 'possibly used by someone else',
  other: 'another reason',
};

function text(n: Notice): string {
  const by = n.by_this_device ? 'this device' : `device ${device(n.by, n.by_name)}`;
  switch (n.kind) {
    case 'device_added':
      return `Device ${device(n.device, n.device_name)} (tier ${n.tier ?? '?'}, ${n.storage ?? 'unknown'}) was added by ${by}.`;
    case 'device_removed':
      return `Device ${device(n.device, n.device_name)} was removed by ${by}${n.removal_reason ? `: ${REASON_TEXT[n.removal_reason]}` : ''}.`;
    case 'kit_replaced':
      return `Your Recovery Kit was replaced by ${by}.`;
    case 'recovery_contact_added':
      return `A recovery contact was added by ${by}. This person can help recover your account.`;
    case 'recovery_contact_removed':
      return `A recovery contact was removed by ${by}.`;
    case 'account_recovered':
      return 'Your account was recovered with the Recovery Kit.';
    case 'new_generation':
      return `Your account key changed (by ${by}).`;
    case 'recovery_request': {
      const r = n.request;
      if (!r) return 'A recovery request.';
      if (r.state === 'closed')
        return `A recovery request from device ${short(r.device_id)} was closed${r.cancelled_by_kit ? ' with the Recovery Kit' : ''}.`;
      return `Someone started recovering your account with your Recovery Kit, on a new device (${r.storage}). They can finish after ${when(r.end_time)}.`;
    }
    case 'new_device_login':
      return `A sign-in for your account came from a device not on your list, from network ${n.network ?? 'unknown'}.`;
    case 'login_failures':
      return `${n.failures} failed sign-in${n.failures === 1 ? '' : 's'} in the last 24 hours, from network ${n.network ?? 'unknown'}.`;
  }
}

export function Notices({
  onGoTo,
  onChanged,
}: {
  onGoTo: (view: 'devices' | 'account') => void;
  onChanged: () => void;
}) {
  const [notices, setNotices] = useState<Notice[] | null>(null);
  const [cancelling, setCancelling] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      setNotices(await call<Notice[]>('notices'));
      setError(null);
    } catch (e) {
      setError(describe(e));
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const cancel = async (event: Event) => {
    event.preventDefault();
    if (!cancelling) return;
    const form = event.currentTarget as HTMLFormElement;
    const field = form.elements.namedItem('password') as HTMLInputElement;
    const password = field.value;
    field.value = '';
    setBusy(true);
    setError(null);
    try {
      await call('cancel_recovery', { id: cancelling, password });
      setCancelling(null);
      await load();
      onChanged();
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="pad narrow-content">
      <div class="detail-head">
        <h2>Notices</h2>
        <button type="button" onClick={load}>
          Refresh
        </button>
      </div>
      {error && <p class="error">{error}</p>}
      {notices?.length === 0 && <p class="muted">Nothing to report.</p>}
      {notices?.map((n, i) => (
        <div key={i} class={n.prominent ? 'banner danger notice' : 'field'}>
          <div>
            {text(n)}
            {n.server_reported && <span class="badge">server-reported</span>}
          </div>
          {n.kind !== 'recovery_request' && <div class="hint">{when(n.at)}</div>}
          {n.kind === 'recovery_request' && n.request && n.request.state !== 'closed' && (
            <div>
              <p>If this was not you, cancel it now, then replace your Recovery Kit.</p>
              {cancelling === n.request.id ? (
                <form onSubmit={cancel} autocomplete="off" class="row">
                  <input
                    name="password"
                    type="password"
                    placeholder="Master password"
                    autocomplete="off"
                    autoFocus
                  />
                  <button type="submit" class="danger" disabled={busy}>
                    Cancel recovery
                  </button>
                </form>
              ) : (
                <button
                  type="button"
                  class="danger"
                  onClick={() => setCancelling(n.request?.id ?? null)}
                >
                  Cancel this recovery…
                </button>
              )}
            </div>
          )}
          {n.kind === 'kit_replaced' && n.prominent && (
            <div>
              <p>If you did not do this, replace the kit and remove that device.</p>
              <div class="row">
                <button type="button" onClick={() => onGoTo('account')}>
                  Replace kit
                </button>
                {n.active && (
                  <button type="button" class="danger" onClick={() => onGoTo('devices')}>
                    Remove that device
                  </button>
                )}
              </div>
            </div>
          )}
          {n.kind === 'recovery_contact_added' && n.prominent && (
            <div>
              <p>If you did not do this, remove that device.</p>
              {n.active && (
                <button type="button" class="danger" onClick={() => onGoTo('devices')}>
                  Remove that device
                </button>
              )}
            </div>
          )}
          {n.kind === 'device_added' && n.active && !n.by_this_device && (
            <button type="button" class="link" onClick={() => onGoTo('devices')}>
              Review devices
            </button>
          )}
          {n.kind === 'new_device_login' && (
            <p class="hint">
              If this was not you, someone knows your master password: change it in Account.
              Without one of your devices they cannot open your vault.
            </p>
          )}
        </div>
      ))}
    </div>
  );
}
