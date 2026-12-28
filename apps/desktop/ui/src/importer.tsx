import { useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { ImportSummary } from './types';

const FORMATS: [string, string][] = [
  ['bitwarden_json', 'Bitwarden (.json, unencrypted)'],
  ['bitwarden_csv', 'Bitwarden (.csv)'],
  ['onepassword_1pux', '1Password (.1pux)'],
  ['onepassword_csv', '1Password (.csv)'],
  ['generic_csv', 'Other CSV with a header row'],
];

export function Import({ onImported }: { onImported: () => Promise<void> }) {
  const [format, setFormat] = useState(FORMATS[0][0]);
  const [summary, setSummary] = useState<ImportSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const choose = async () => {
    setBusy(true);
    setError(null);
    setSummary(null);
    try {
      const s = await call<ImportSummary | null>('import', { format });
      if (s) {
        setSummary(s);
        await onImported();
      }
    } catch (e) {
      setError(describe(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div class="pad narrow-content">
      <h2>Import</h2>
      <p>
        Export your passwords from the other manager, then choose the file here. Arg reads it
        directly; the file's contents never pass through this window.
      </p>
      <label>
        Exported from
        <select value={format} onChange={(e) => setFormat(e.currentTarget.value)}>
          {FORMATS.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
      </label>
      <button type="button" class="primary" disabled={busy} onClick={choose}>
        {busy ? 'Importing…' : 'Choose file…'}
      </button>
      {error && <p class="error">{error}</p>}
      {summary && (
        <div class="banner">
          <p>
            Imported {summary.imported} item{summary.imported === 1 ? '' : 's'}.
            {summary.changed > 0 &&
              ` In ${summary.changed}, some values were shortened or moved to custom fields.`}
            {summary.skipped > 0 && ` ${summary.skipped} had nothing to import and were skipped.`}
          </p>
        </div>
      )}
      {summary && (
        <div class="banner warn">
          <strong>Delete the export file now.</strong> It holds all your passwords unencrypted.
          Move it to the Trash and empty the Trash. Arg cannot erase it securely, and backups such
          as Time Machine may still hold a copy.
        </div>
      )}
    </div>
  );
}
