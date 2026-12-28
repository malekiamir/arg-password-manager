import { useCallback, useEffect, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import { useClosed } from './shared';
import type { History, Item, Settings, Summary, TotpCode } from './types';
import { Editor } from './editor';

const KIND_LABEL = { login: 'Login', totp: 'One-time code', note: 'Secure note' } as const;

type Pane = { mode: 'none' } | { mode: 'view'; id: string } | { mode: 'edit'; id: string | null };

export function Items({
  deleted,
  settings,
  generated,
  onGeneratedUsed,
  refresh,
}: {
  deleted: boolean;
  settings: Settings | null;
  generated: string | null;
  onGeneratedUsed: () => void;
  refresh: () => Promise<void>;
}) {
  const [query, setQuery] = useState('');
  const [items, setItems] = useState<Summary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [pane, setPane] = useState<Pane>(generated ? { mode: 'edit', id: null } : { mode: 'none' });
  const [reload, setReload] = useState(0);

  useEffect(() => {
    const timer = setTimeout(async () => {
      try {
        setItems(await call<Summary[]>('list_items', { query, deleted }));
        setError(null);
      } catch (e) {
        setError(describe(e));
      }
    }, 150);
    return () => clearTimeout(timer);
  }, [query, deleted, reload]);

  const changed = useCallback(
    (next: Pane) => {
      setPane(next);
      setReload((n) => n + 1);
      void refresh();
    },
    [refresh],
  );

  const selected = pane.mode === 'none' ? null : pane.id;

  return (
    <div class="split">
      <section class="list">
        <div class="list-head">
          <input
            type="search"
            placeholder={deleted ? 'Search recently deleted' : 'Search'}
            value={query}
            onInput={(e) => setQuery(e.currentTarget.value)}
          />
          {!deleted && (
            <button type="button" class="primary" onClick={() => setPane({ mode: 'edit', id: null })}>
              New
            </button>
          )}
        </div>
        {error && <p class="error">{error}</p>}
        {items.length === 0 && !error && (
          <p class="muted pad">
            {query ? 'Nothing matches.' : deleted ? 'Nothing was deleted recently.' : 'No items yet.'}
          </p>
        )}
        <ul>
          {items.map((s) => (
            <li key={s.id}>
              <button
                type="button"
                class={s.id === selected ? 'entry active' : 'entry'}
                onClick={() => setPane({ mode: 'view', id: s.id })}
              >
                <span class="entry-title">
                  {s.title || '(untitled)'}
                  {s.conflicted && <span class="badge warn">Conflict</span>}
                </span>
                <span class="entry-sub">
                  {[s.username, s.host].filter(Boolean).join(' · ') || KIND_LABEL[s.kind]}
                </span>
              </button>
            </li>
          ))}
        </ul>
      </section>
      <section class="detail">
        {pane.mode === 'view' && (
          <ItemView
            key={pane.id}
            id={pane.id}
            settings={settings}
            onEdit={() => setPane({ mode: 'edit', id: pane.id })}
            onChanged={changed}
          />
        )}
        {pane.mode === 'edit' && (
          <Editor
            key={pane.id ?? 'new'}
            id={pane.id}
            generated={pane.id === null ? generated : null}
            onCancel={() => {
              onGeneratedUsed();
              setPane(pane.id ? { mode: 'view', id: pane.id } : { mode: 'none' });
            }}
            onSaved={(id) => {
              onGeneratedUsed();
              changed({ mode: 'view', id });
            }}
          />
        )}
        {pane.mode === 'none' && <p class="muted pad">Select an item.</p>}
      </section>
    </div>
  );
}

function ItemView({
  id,
  settings,
  onEdit,
  onChanged,
}: {
  id: string;
  settings: Settings | null;
  onEdit: () => void;
  onChanged: (next: Pane) => void;
}) {
  const [item, setItem] = useState<Item | null>(null);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<History[] | null>(null);

  const load = useCallback(async () => {
    try {
      setItem(await call<Item>('get_item', { id }));
    } catch (e) {
      setError(describe(e));
    }
  }, [id]);

  useEffect(() => {
    void load();
  }, [load]);

  const act = async (f: () => Promise<void>) => {
    setError(null);
    setMessage(null);
    try {
      await f();
    } catch (e) {
      setError(describe(e));
    }
  };

  const reveal = (field: string) =>
    act(async () => {
      const value = await call<string>('reveal_field', { id, field });
      setRevealed((r) => ({ ...r, [field]: value }));
    });
  // The window comes back as it was, and somebody else may be there then.
  useClosed(() => setRevealed({}));
  const hide = (field: string) =>
    setRevealed((r) => {
      const next = { ...r };
      delete next[field];
      return next;
    });
  const copy = (field: string) =>
    act(async () => {
      await call('copy_field', { id, field });
      const s = settings?.clipboard_clear_seconds;
      setMessage(s ? `Copied. Arg clears the clipboard in ${s} seconds.` : 'Copied.');
    });

  if (!item) return error ? <p class="error pad">{error}</p> : <p class="muted pad">Loading…</p>;

  const secret = (field: string, label: string, present: boolean) => (
    <div class="field" key={field}>
      <div class="field-label">{label}</div>
      {present ? (
        <div class="field-value">
          <span class="mono">{revealed[field] ?? '••••••••••••'}</span>
          {revealed[field] === undefined ? (
            <button type="button" class="link" onClick={() => reveal(field)}>
              Reveal
            </button>
          ) : (
            <button type="button" class="link" onClick={() => hide(field)}>
              Hide
            </button>
          )}
          <button type="button" class="link" onClick={() => copy(field)}>
            Copy
          </button>
        </div>
      ) : (
        <div class="field-value muted">None</div>
      )}
    </div>
  );

  return (
    <div class="pad">
      <div class="detail-head">
        <div>
          <h2>{item.title || '(untitled)'}</h2>
          <div class="muted">{KIND_LABEL[item.kind]}</div>
        </div>
        <div class="row">
          {item.deleted ? (
            <button
              type="button"
              onClick={() =>
                act(async () => {
                  await call('restore_item', { id });
                  onChanged({ mode: 'none' });
                })
              }
            >
              Restore
            </button>
          ) : (
            <>
              <button type="button" onClick={onEdit} disabled={item.waiting}>
                Edit
              </button>
              <button
                type="button"
                class="danger"
                onClick={() =>
                  act(async () => {
                    await call('delete_item', { id });
                    onChanged({ mode: 'none' });
                  })
                }
              >
                Delete
              </button>
            </>
          )}
        </div>
      </div>

      {item.conflicted && !item.waiting && (
        <div class="banner warn">
          This item was changed on two of your devices at about the same time. You see the newest
          change; the other one is in the history below.
          <div class="row">
            <button
              type="button"
              onClick={() =>
                act(async () => {
                  // `keep`: if a change of this device began to wait meanwhile, it is not dropped.
                  await call('resolve_conflict', { id, keep: true });
                  await load();
                  onChanged({ mode: 'view', id });
                })
              }
            >
              OK
            </button>
          </div>
        </div>
      )}
      {item.waiting && (
        <div class="banner warn">
          Your change to this item could not be saved because it was also changed elsewhere.
          Apply your change on top, or drop it and keep the other version.
          <div class="row">
            <button
              type="button"
              onClick={() =>
                act(async () => {
                  await call('resolve_conflict', { id, keep: true });
                  await load();
                  onChanged({ mode: 'view', id });
                })
              }
            >
              Apply my change
            </button>
            <button
              type="button"
              onClick={() =>
                act(async () => {
                  await call('resolve_conflict', { id, keep: false });
                  await load();
                  onChanged({ mode: 'view', id });
                })
              }
            >
              Drop my change
            </button>
          </div>
        </div>
      )}
      {message && <p class="hint">{message}</p>}
      {error && <p class="error">{error}</p>}

      {item.kind === 'login' && (
        <div class="field">
          <div class="field-label">Username</div>
          <div class="field-value">
            <span>{item.username || '—'}</span>
            {item.username && (
              <button type="button" class="link" onClick={() => copy('username')}>
                Copy
              </button>
            )}
          </div>
        </div>
      )}
      {item.kind === 'login' && secret('password', 'Password', item.password_present)}
      {item.totp && <TotpField id={id} onCopy={() => copy('totp_code')} />}
      {item.totp?.short_secret && (
        <p class="hint">This one-time-code secret is shorter than recommended.</p>
      )}
      {item.urls.map((u, i) => (
        <div class="field" key={`u${i}`}>
          <div class="field-label">Website{u.matching === 'never' ? ' (never filled)' : ''}</div>
          <div class="field-value">{u.url}</div>
        </div>
      ))}
      {item.fields.map((f, i) =>
        f.kind === 'hidden' ? (
          secret(`custom:${i}`, f.name, f.present)
        ) : (
          <div class="field" key={`f${i}`}>
            <div class="field-label">{f.name}</div>
            <div class="field-value">{f.value}</div>
          </div>
        ),
      )}
      {item.notes && (
        <div class="field">
          <div class="field-label">Notes</div>
          <div class="field-value notes">{item.notes}</div>
        </div>
      )}
      {item.tags.length > 0 && (
        <div class="field">
          <div class="field-label">Tags</div>
          <div class="field-value">
            {item.tags.map((t) => (
              <span class="badge" key={t}>
                {t}
              </span>
            ))}
          </div>
        </div>
      )}

      <div class="history">
        {history === null ? (
          <button
            type="button"
            class="link"
            onClick={() => act(async () => setHistory(await call<History[]>('item_history', { id })))}
          >
            Show history
          </button>
        ) : (
          <>
            <h3>History</h3>
            <ul>
              {history.map((h) => (
                <li key={h.version}>
                  Version {h.version}, {new Date(h.created_at * 1000).toLocaleString()}
                  {h.current && <span class="badge">Current</span>}
                  {!h.current && h.available && !item.deleted && (
                    <button
                      type="button"
                      class="link"
                      onClick={() =>
                        act(async () => {
                          await call('restore_version', { id, version: h.version });
                          setHistory(null);
                          await load();
                          onChanged({ mode: 'view', id });
                        })
                      }
                    >
                      Restore this version
                    </button>
                  )}
                  {!h.available && <span class="muted"> (no longer stored)</span>}
                </li>
              ))}
            </ul>
          </>
        )}
      </div>
    </div>
  );
}

/** The current code, refreshed every second; the secret itself never reaches the page. */
function TotpField({ id, onCopy }: { id: string; onCopy: () => void }) {
  const [code, setCode] = useState<TotpCode | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    const tick = async () => {
      try {
        const c = await call<TotpCode>('totp_code', { id });
        if (live) setCode(c);
      } catch (e) {
        if (live) setError(describe(e));
      }
    };
    void tick();
    const timer = setInterval(() => void tick(), 1000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [id]);

  return (
    <div class="field">
      <div class="field-label">One-time code</div>
      <div class="field-value">
        {code ? (
          <>
            <span class="mono totp">{code.code}</span>
            <span class="muted">{code.seconds_left} s</span>
            <button type="button" class="link" onClick={onCopy}>
              Copy
            </button>
          </>
        ) : (
          <span class={error ? 'error' : 'muted'}>{error ?? '…'}</span>
        )}
      </div>
    </div>
  );
}
