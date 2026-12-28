import type { ComponentChildren } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type {
  Draft,
  FieldDraft,
  FieldKind,
  Generated,
  Item,
  Kind,
  Matching,
  Saved,
  SecretEdit,
  Url,
} from './types';

/** How a stored secret is edited: the page never holds the stored value. */
type SecretState = { mode: 'keep' } | { mode: 'remove' } | { mode: 'set'; value: string };

/** A custom field in the form. `keepFrom` marks a stored hidden value the page never saw. */
interface FieldRow {
  name: string;
  kind: FieldKind;
  keepFrom: number | null;
  value: string;
}

const DEFAULT_PASSWORD = {
  type: 'password',
  length: 20,
  lower: true,
  upper: true,
  digits: true,
  symbols: true,
  avoid_ambiguous: false,
} as const;

function edit(s: SecretState): SecretEdit {
  return s.mode === 'set' ? { op: 'set', value: s.value } : { op: s.mode };
}

export function Editor({
  id,
  generated,
  onCancel,
  onSaved,
}: {
  id: string | null;
  generated: string | null;
  onCancel: () => void;
  onSaved: (id: string) => void;
}) {
  const [loaded, setLoaded] = useState<Item | null>(null);
  const [kind, setKind] = useState<Kind>('login');
  const [title, setTitle] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState<SecretState>(
    generated ? { mode: 'set', value: generated } : { mode: 'keep' },
  );
  const [totp, setTotp] = useState<SecretState>({ mode: 'keep' });
  const [urls, setUrls] = useState<Url[]>([]);
  const [notes, setNotes] = useState('');
  const [tags, setTags] = useState('');
  const [fields, setFields] = useState<FieldRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!id) return;
    call<Item>('get_item', { id }).then(
      (item) => {
        setLoaded(item);
        setKind(item.kind);
        setTitle(item.title);
        setUsername(item.username);
        setUrls(item.urls);
        setNotes(item.notes);
        setTags(item.tags.join(', '));
        setFields(
          item.fields.map((f, i) => ({
            name: f.name,
            kind: f.kind,
            keepFrom: f.kind === 'hidden' && f.present ? i : null,
            value: f.value ?? '',
          })),
        );
      },
      (e) => setError(describe(e)),
    );
  }, [id]);

  const generate = async () => {
    try {
      const g = await call<Generated>('generate', { options: DEFAULT_PASSWORD });
      setPassword({ mode: 'set', value: g.value });
    } catch (e) {
      setError(describe(e));
    }
  };

  const save = async (event: Event) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    const draft: Draft = {
      id,
      base_version: loaded?.version ?? 0,
      kind,
      title: title.trim(),
      username: kind === 'login' ? username : '',
      password: kind === 'login' ? edit(password) : { op: 'remove' },
      urls: urls.filter((u) => u.url.trim() !== ''),
      totp: edit(totp),
      notes,
      tags: tags
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean),
      fields: fields.map(
        (f): FieldDraft => ({
          name: f.name.trim(),
          kind: f.kind,
          keep_from: f.keepFrom,
          value: f.keepFrom === null ? f.value : null,
        }),
      ),
    };
    try {
      const saved = await call<Saved>('save_item', { draft });
      onSaved(saved.id);
    } catch (e) {
      setError(describe(e));
      setBusy(false);
    }
  };

  if (id && !loaded) return error ? <p class="error pad">{error}</p> : <p class="muted pad">Loading…</p>;

  const setUrl = (i: number, next: Partial<Url>) =>
    setUrls(urls.map((u, j) => (j === i ? { ...u, ...next } : u)));
  const setField = (i: number, next: Partial<FieldRow>) =>
    setFields(fields.map((f, j) => (j === i ? { ...f, ...next } : f)));

  return (
    <form class="pad editor" onSubmit={save} autocomplete="off">
      <h2>{id ? 'Edit item' : 'New item'}</h2>
      <label>
        Type
        <select value={kind} onChange={(e) => setKind(e.currentTarget.value as Kind)}>
          <option value="login">Login</option>
          <option value="totp">One-time code</option>
          <option value="note">Secure note</option>
        </select>
      </label>
      <label>
        Title
        <input value={title} onInput={(e) => setTitle(e.currentTarget.value)} autoFocus />
      </label>

      {kind === 'login' && (
        <>
          <label>
            Username
            <input
              value={username}
              spellcheck={false}
              onInput={(e) => setUsername(e.currentTarget.value)}
            />
          </label>
          <SecretInput
            label="Password"
            stored={id !== null && !!loaded?.password_present}
            state={password}
            onChange={setPassword}
            extra={
              <button type="button" onClick={generate}>
                Generate
              </button>
            }
          />
        </>
      )}

      {kind !== 'note' && (
        <SecretInput
          label="One-time-code secret or otpauth:// link"
          stored={id !== null && !!loaded?.totp}
          state={totp}
          onChange={setTotp}
        />
      )}

      {kind === 'login' && (
        <fieldset>
          <legend>Websites</legend>
          {urls.map((u, i) => (
            <div class="row" key={i}>
              <input
                value={u.url}
                placeholder="https://example.com"
                spellcheck={false}
                onInput={(e) => setUrl(i, { url: e.currentTarget.value })}
              />
              <select
                value={u.matching}
                onChange={(e) => setUrl(i, { matching: e.currentTarget.value as Matching })}
              >
                <option value="origin">Exact site</option>
                <option value="domain">Whole domain</option>
                <option value="never">Never fill</option>
              </select>
              <button type="button" class="link" onClick={() => setUrls(urls.filter((_, j) => j !== i))}>
                Remove
              </button>
            </div>
          ))}
          <button type="button" class="link" onClick={() => setUrls([...urls, { url: '', matching: 'origin' }])}>
            Add website
          </button>
        </fieldset>
      )}

      <fieldset>
        <legend>Custom fields</legend>
        {fields.map((f, i) => (
          <div class="row" key={i}>
            <input
              value={f.name}
              placeholder="Name"
              onInput={(e) => setField(i, { name: e.currentTarget.value })}
            />
            <select
              value={f.kind}
              disabled={f.keepFrom !== null}
              onChange={(e) => setField(i, { kind: e.currentTarget.value as FieldKind })}
            >
              <option value="text">Text</option>
              <option value="hidden">Hidden</option>
              <option value="url">Link</option>
            </select>
            {f.keepFrom !== null ? (
              <>
                <span class="muted">Stored value kept</span>
                <button type="button" class="link" onClick={() => setField(i, { keepFrom: null, value: '' })}>
                  Change
                </button>
              </>
            ) : (
              <ValueInput
                hidden={f.kind === 'hidden'}
                value={f.value}
                onChange={(value) => setField(i, { value })}
              />
            )}
            <button type="button" class="link" onClick={() => setFields(fields.filter((_, j) => j !== i))}>
              Remove
            </button>
          </div>
        ))}
        <button
          type="button"
          class="link"
          onClick={() => setFields([...fields, { name: '', kind: 'text', keepFrom: null, value: '' }])}
        >
          Add field
        </button>
      </fieldset>

      <label>
        Notes
        <textarea rows={5} value={notes} onInput={(e) => setNotes(e.currentTarget.value)} />
      </label>
      <label>
        Tags, separated by commas
        <input value={tags} onInput={(e) => setTags(e.currentTarget.value)} />
      </label>

      {error && <p class="error">{error}</p>}
      <div class="row">
        <button type="submit" class="primary" disabled={busy}>
          {busy ? 'Saving…' : 'Save'}
        </button>
        <button type="button" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function ValueInput({
  hidden,
  value,
  onChange,
}: {
  hidden: boolean;
  value: string;
  onChange: (value: string) => void;
}) {
  const onInput = (e: { currentTarget: HTMLInputElement }) => onChange(e.currentTarget.value);
  return hidden ? (
    <input type="password" value={value} placeholder="Value" autocomplete="off" onInput={onInput} />
  ) : (
    <input type="text" value={value} placeholder="Value" spellcheck={false} onInput={onInput} />
  );
}

function SecretInput({
  label,
  stored,
  state,
  onChange,
  extra,
}: {
  label: string;
  stored: boolean;
  state: SecretState;
  onChange: (s: SecretState) => void;
  extra?: ComponentChildren;
}) {
  if (stored && state.mode !== 'set') {
    return (
      <div class="field">
        <div class="field-label">{label}</div>
        <div class="field-value">
          <span class="muted">{state.mode === 'keep' ? 'Stored value kept' : 'Will be removed'}</span>
          <button type="button" class="link" onClick={() => onChange({ mode: 'set', value: '' })}>
            Change
          </button>
          {state.mode === 'keep' ? (
            <button type="button" class="link" onClick={() => onChange({ mode: 'remove' })}>
              Remove
            </button>
          ) : (
            <button type="button" class="link" onClick={() => onChange({ mode: 'keep' })}>
              Keep
            </button>
          )}
          {extra}
        </div>
      </div>
    );
  }
  const value = state.mode === 'set' ? state.value : '';
  return (
    <label>
      {label}
      <div class="row">
        <input
          class="mono"
          type="password"
          value={value}
          autocomplete="off"
          spellcheck={false}
          onInput={(e) => {
            const v = e.currentTarget.value;
            onChange(v === '' && !stored ? { mode: 'keep' } : { mode: 'set', value: v });
          }}
        />
        {stored && (
          <button type="button" class="link" onClick={() => onChange({ mode: 'keep' })}>
            Keep stored value
          </button>
        )}
        {extra}
      </div>
    </label>
  );
}
