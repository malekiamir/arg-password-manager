import { useEffect, useState } from 'preact/hooks';
import { call, describe } from './ipc';
import type { Generated, GeneratorOptions } from './types';

export function Generator({ onUse }: { onUse: (value: string) => void }) {
  const [type, setType] = useState<'password' | 'passphrase'>('password');
  const [length, setLength] = useState(20);
  const [lower, setLower] = useState(true);
  const [upper, setUpper] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [avoidAmbiguous, setAvoidAmbiguous] = useState(false);
  const [words, setWords] = useState(6);
  const [separator, setSeparator] = useState('-');
  const [capitalize, setCapitalize] = useState(false);
  const [digit, setDigit] = useState(false);
  const [result, setResult] = useState<Generated | null>(null);
  const [error, setError] = useState<string | null>(null);

  const options: GeneratorOptions =
    type === 'password'
      ? { type, length, lower, upper, digits, symbols, avoid_ambiguous: avoidAmbiguous }
      : { type, words, separator, capitalize, digit };

  const generate = async () => {
    setError(null);
    try {
      setResult(await call<Generated>('generate', { options }));
    } catch (e) {
      setResult(null);
      setError(describe(e));
    }
  };

  // A new value whenever an option changes.
  const key = JSON.stringify(options);
  useEffect(() => {
    void generate();
  }, [key]);

  const box = (label: string, value: boolean, set: (v: boolean) => void) => (
    <label class="check">
      <input type="checkbox" checked={value} onChange={(e) => set(e.currentTarget.checked)} />
      {label}
    </label>
  );

  return (
    <div class="pad generator">
      <h2>Generator</h2>
      <div class="row">
        <label class="check">
          <input type="radio" checked={type === 'password'} onChange={() => setType('password')} />
          Password
        </label>
        <label class="check">
          <input type="radio" checked={type === 'passphrase'} onChange={() => setType('passphrase')} />
          Passphrase
        </label>
      </div>

      <div class="generated mono">{result?.value ?? ' '}</div>
      {result && <p class="hint">About {Math.floor(result.bits)} bits of strength.</p>}
      {error && <p class="error">{error}</p>}
      <div class="row">
        <button type="button" onClick={generate}>
          Generate again
        </button>
        <button
          type="button"
          class="primary"
          disabled={!result}
          onClick={() => result && onUse(result.value)}
        >
          Use in a new login
        </button>
      </div>

      {type === 'password' ? (
        <fieldset>
          <label>
            Length: {length}
            <input
              type="range"
              min={8}
              max={128}
              value={length}
              onInput={(e) => setLength(Number(e.currentTarget.value))}
            />
          </label>
          {box('Lower-case letters', lower, setLower)}
          {box('Capital letters', upper, setUpper)}
          {box('Digits', digits, setDigits)}
          {box('Symbols', symbols, setSymbols)}
          {box('Avoid look-alike characters (0 O, 1 l I)', avoidAmbiguous, setAvoidAmbiguous)}
        </fieldset>
      ) : (
        <fieldset>
          <label>
            Words: {words}
            <input
              type="range"
              min={3}
              max={20}
              value={words}
              onInput={(e) => setWords(Number(e.currentTarget.value))}
            />
          </label>
          <label>
            Separator
            <input
              class="mono short"
              value={separator}
              maxLength={3}
              onInput={(e) => setSeparator(e.currentTarget.value)}
            />
          </label>
          {box('Capitalize each word', capitalize, setCapitalize)}
          {box('Add a digit', digit, setDigit)}
        </fieldset>
      )}
      <p class="hint">
        Passphrases use the EFF long word list (7,776 words, CC BY 3.0, Electronic Frontier
        Foundation).
      </p>
    </div>
  );
}
