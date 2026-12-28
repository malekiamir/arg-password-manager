// What the extension keeps: its pairing with Arg (08 section 2.8), and the sites on which Arg asks
// by itself to save a login (src/sites.ts). It lies in a database of the extension's own origin,
// which neither web pages nor the scripts that Arg puts into them can open. `chrome.storage` would
// need one more permission.

const DATABASE = 'arg';
const STORE = 'pairing';
const PAIRING = 1;
const SITES = 2;

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DATABASE, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
    r.onblocked = () => reject(new Error('blocked'));
  });
}

async function run<T>(
  mode: IDBTransactionMode,
  f: (s: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const t = db.transaction(STORE, mode, { durability: 'strict' });
      const r = f(t.objectStore(STORE));
      t.oncomplete = () => resolve(r.result);
      t.onabort = () => reject(t.error);
    });
  } finally {
    db.close();
  }
}

/** The record, or `null` if this browser is not connected. */
export async function load(): Promise<Uint8Array | null> {
  const r: unknown = await run('readonly', (s) => s.get(PAIRING));
  return r instanceof Uint8Array ? r : null;
}

/** Stores a new pairing in place of any earlier one. */
export async function save(record: Uint8Array): Promise<void> {
  await run('readwrite', (s) => s.put(record, PAIRING));
}

export async function forget(): Promise<void> {
  await run('readwrite', (s) => s.delete(PAIRING));
}

/** The sites on which Arg asks by itself, as the browser's patterns. */
export async function loadSites(): Promise<string[]> {
  const all: unknown = await run('readonly', (s) => s.get(SITES));
  return Array.isArray(all) ? all.filter((p) => typeof p === 'string') : [];
}

export async function saveSites(all: string[]): Promise<void> {
  await run('readwrite', (s) => s.put(all, SITES));
}
