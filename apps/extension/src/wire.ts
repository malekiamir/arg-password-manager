// Requests and answers between the extension and the Arg app: docs/spec/08-extension.md ("08")
// sections 2.5 to 2.7, in the encoding of 00 section 4. The same test vectors check this file and
// the app (test/wire.test.ts).
//
// The channel's WebAssembly module decodes every request before it seals it and every answer
// before it hands it over, with the app's own rules. What is checked here is what this code needs
// to read safely.

export class Malformed extends Error {
  override name = 'Malformed';
}

/** 08 section 2.5, item 4. */
export const Field = { username: 1, password: 2, code: 3 } as const;
export type Field = (typeof Field)[keyof typeof Field];

/** 08 section 2.6. */
export const Type = {
  pair: 1,
  match: 2,
  fill: 3,
  copy: 4,
  check: 5,
  save: 6,
  update: 7,
  add_address: 8,
  create: 9,
  renew: 10,
  disconnect: 11,
  offer: 12,
  offers: 13,
  settle: 14,
} as const;

/** 08 section 2.6, `settle`. */
const DECISIONS = { save: 1, update: 2, drop: 3 } as const;
export type Decision = keyof typeof DECISIONS;

/** 08 section 2.7: every outcome but `done`. */
const PROBLEMS = {
  2: 'bad_address',
  3: 'no_match',
  4: 'not_permitted',
  5: 'limit',
  6: 'declined',
  7: 'not_available',
  8: 'not_saved',
} as const;
export type Problem = (typeof PROBLEMS)[keyof typeof PROBLEMS];

/** The vault's and the item's id, as the app gave them: 32 bytes that the extension only repeats. */
export type LoginRef = Uint8Array;

export interface Address {
  /** Origin of the tab's page. */
  page: string;
  /** Origin of the frame with the form, only if it is another one. */
  frame: string | null;
}

export interface Login {
  login: LoginRef;
  title: string;
  username: string;
  hasPassword: boolean;
  hasCode: boolean;
  mayCopy: boolean;
  mayChange: boolean;
}

export interface Match {
  logins: Login[];
  more: boolean;
  sameDomain: { entry: Login; host: string }[];
  lookAlike: string | null;
}

/** How a typed login compares with those that Arg has. */
export interface Compared {
  state: 'new' | 'changed' | 'known';
  login: Login | null;
}

/** A typed login that waits in Arg until the user decides. Its password is not here. */
export interface Offer {
  /** 16 bytes that the extension only repeats. */
  offer: Uint8Array;
  host: string;
  username: string;
  /** The login that `update` would change, or `null` if it is new. */
  changes: Login | null;
}

export type Request =
  | { type: 'match'; address: Address }
  | { type: 'fill'; address: Address; login: LoginRef; fields: Field[] }
  | { type: 'copy'; address: Address; login: LoginRef; field: Field }
  | { type: 'check'; address: Address; username: string; password: string }
  | { type: 'save'; address: Address; title: string; username: string; password: string }
  | { type: 'update'; address: Address; login: LoginRef; password: string }
  | { type: 'add_address'; address: Address; login: LoginRef }
  | { type: 'create'; address: Address; title: string; username: string; maxLength: number }
  | { type: 'renew'; address: Address; login: LoginRef; maxLength: number }
  | { type: 'disconnect' }
  | { type: 'offer'; address: Address; username: string; oldPassword: string; password: string }
  | { type: 'offers' }
  /** `username` only to save it. */
  | { type: 'settle'; offer: Uint8Array; decision: Decision; username: string };

/** What a request brings when it was carried out. */
export interface Done {
  match: Match;
  fill: Map<Field, string>;
  copy: null;
  check: Compared;
  save: LoginRef;
  update: null;
  add_address: null;
  create: { login: LoginRef; password: string };
  renew: string;
  disconnect: null;
  offer: Compared;
  offers: Offer[];
  settle: null;
}

export type Answer<T extends Request['type']> = { done: Done[T] } | { problem: Problem };

const LOGIN_REF = 32;
const OFFER = 16;

class Writer {
  #parts: Uint8Array[] = [];

  bytes(b: Uint8Array): this {
    this.#parts.push(b);
    return this;
  }

  u8(n: number): this {
    return this.bytes(Uint8Array.of(n));
  }

  u16(n: number): this {
    return this.bytes(Uint8Array.of(n >> 8, n & 255));
  }

  u32(n: number): this {
    return this.u16(n >>> 16).u16(n & 0xffff);
  }

  text(s: string): this {
    const b = new TextEncoder().encode(s);
    return this.u32(b.length).bytes(b);
  }

  address(a: Address): this {
    this.text(a.page);
    return a.frame === null ? this.u8(0) : this.u8(1).text(a.frame);
  }

  end(): Uint8Array {
    const all = new Uint8Array(this.#parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of this.#parts) {
      all.set(p, at);
      at += p.length;
    }
    return all;
  }
}

export function encodeRequest(r: Request): Uint8Array {
  const w = new Writer().u16(Type[r.type]);
  switch (r.type) {
    case 'disconnect':
    case 'offers':
      return w.end();
    case 'settle':
      return w.bytes(r.offer).u16(DECISIONS[r.decision]).text(r.username).end();
  }
  w.address(r.address);
  switch (r.type) {
    case 'match':
      break;
    case 'fill': {
      const fields = [...new Set(r.fields)].sort((a, b) => a - b);
      w.bytes(r.login).u32(2 * fields.length);
      for (const f of fields) w.u16(f);
      break;
    }
    case 'copy':
      w.bytes(r.login).u16(r.field);
      break;
    case 'check':
      w.text(r.username).text(r.password);
      break;
    case 'save':
      w.text(r.title).text(r.username).text(r.password);
      break;
    case 'update':
      w.bytes(r.login).text(r.password);
      break;
    case 'add_address':
      w.bytes(r.login);
      break;
    case 'create':
      w.text(r.title).text(r.username).u16(r.maxLength);
      break;
    case 'renew':
      w.bytes(r.login).u16(r.maxLength);
      break;
    case 'offer':
      w.text(r.username).text(r.oldPassword).text(r.password);
      break;
  }
  return w.end();
}

class Reader {
  #at = 0;
  #view: DataView;

  constructor(private readonly all: Uint8Array) {
    this.#view = new DataView(all.buffer, all.byteOffset, all.length);
  }

  bytes(n: number): Uint8Array {
    if (n > this.all.length - this.#at) throw new Malformed();
    this.#at += n;
    return this.all.slice(this.#at - n, this.#at);
  }

  u16(): number {
    this.bytes(2);
    return this.#view.getUint16(this.#at - 2);
  }

  u32(): number {
    this.bytes(4);
    return this.#view.getUint32(this.#at - 4);
  }

  bool(): boolean {
    const [b] = this.bytes(1);
    if (b !== 0 && b !== 1) throw new Malformed();
    return b === 1;
  }

  text(max: number): string {
    const n = this.u32();
    if (n > max) throw new Malformed();
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(this.bytes(n));
    } catch {
      throw new Malformed();
    }
  }

  optional<T>(read: () => T): T | null {
    return this.bool() ? read() : null;
  }

  /** A list: the length of all entries in bytes, then the entries. */
  list<T>(max: number, read: (r: Reader) => T): T[] {
    const inner = new Reader(this.bytes(this.u32()));
    const all: T[] = [];
    while (!inner.done) {
      if (all.length === max) throw new Malformed();
      all.push(read(inner));
    }
    return all;
  }

  get done(): boolean {
    return this.#at === this.all.length;
  }
}

function login(r: Reader): Login {
  return {
    login: r.bytes(LOGIN_REF),
    title: r.text(256),
    username: r.text(256),
    hasPassword: r.bool(),
    hasCode: r.bool(),
    mayCopy: r.bool(),
    mayChange: r.bool(),
  };
}

function field(n: number): Field {
  if (n !== 1 && n !== 2 && n !== 3) throw new Malformed();
  return n;
}

const STATES = { 1: 'new', 2: 'changed', 3: 'known' } as const;

function compared(r: Reader): Compared {
  const n = r.u16();
  const state = STATES[n as keyof typeof STATES];
  if (state === undefined) throw new Malformed();
  const l = r.optional(() => login(r));
  if ((state === 'new') !== (l === null)) throw new Malformed();
  return { state, login: l };
}

const DONE: { [T in Request['type']]: (r: Reader) => Done[T] } = {
  match(r) {
    const m: Match = {
      logins: r.list(100, login),
      more: r.bool(),
      sameDomain: r.list(10, (e) => ({ entry: login(e), host: e.text(300) })),
      lookAlike: r.optional(() => r.text(300)),
    };
    const some = m.logins.length > 0;
    const hints = m.sameDomain.length > 0;
    if ((m.more && !some) || (some && hints) || (m.lookAlike !== null && (some || hints))) {
      throw new Malformed();
    }
    return m;
  },
  fill: (r) => new Map(r.list(3, (v) => [field(v.u16()), v.text(1024)] as const)),
  copy: () => null,
  check: compared,
  save: (r) => r.bytes(LOGIN_REF),
  update: () => null,
  add_address: () => null,
  create: (r) => ({ login: r.bytes(LOGIN_REF), password: r.text(1024) }),
  renew: (r) => r.text(1024),
  disconnect: () => null,
  offer: compared,
  offers: (r) =>
    r.list(5, (o) => ({
      offer: o.bytes(OFFER),
      host: o.text(300),
      username: o.text(1024),
      changes: o.optional(() => login(o)),
    })),
  settle: () => null,
};

/** The answer to a request of type `type`. An answer to another request is an error. */
export function decodeAnswer<T extends Request['type']>(type: T, bytes: Uint8Array): Answer<T> {
  const r = new Reader(bytes);
  if (r.u16() !== Type[type]) throw new Malformed();
  const answer = outcome(type, r);
  if (!r.done) throw new Malformed();
  return answer;
}

function outcome<T extends Request['type']>(type: T, r: Reader): Answer<T> {
  const n = r.u16();
  if (n === 1) return { done: DONE[type](r) };
  return { problem: problem(n) };
}

/** An outcome other than `done`, by its number. */
export function problem(n: number): Problem {
  const p = PROBLEMS[n as keyof typeof PROBLEMS];
  if (p === undefined) throw new Malformed();
  return p;
}
