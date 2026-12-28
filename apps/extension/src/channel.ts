// The extension's end of the connection to the Arg app: docs/spec/08-extension.md ("08") sections
// 3.1, 3.3 to 3.5 and 3.11. The cryptography is in a WebAssembly module, built from the same
// source as the app's end (crates/arg-channel-wasm).

import { type Answer, decodeAnswer, encodeRequest, type Request, problem, type Problem } from './wire';

/** 08 section 2.3. */
const VERSION = 1;
/** 08 section 3.1, item 1: the longest frame in Base64. */
const TEXT_MAX = 87_392;

/** 08 section 2.4. */
const REASONS = {
  1: 'version',
  2: 'not_running',
  3: 'locked',
  4: 'not_paired',
  5: 'no_code',
  6: 'not_allowed',
  7: 'busy',
  8: 'failed',
} as const;
type Reason = (typeof REASONS)[keyof typeof REASONS];

/** Why there is no answer from Arg. */
export type Why =
  /** The app or the helper refused (08 section 2.4). Nobody vouches for it: it is only shown. */
  | Exclude<Reason, 'version'>
  /** The two speak different versions. */
  | 'update_arg'
  | 'update_extension'
  /** The browser could not start the helper, or it ended without a word. */
  | 'unreachable'
  /** The connection ended before the answer. Arg may have locked. */
  | 'closed'
  | 'timeout'
  /** The other side does not follow the protocol, or does not hold the keys. */
  | 'broken';

export class Trouble extends Error {
  override name = 'Trouble';
  constructor(readonly why: Why) {
    super(why);
  }
}

interface Module {
  memory: WebAssembly.Memory;
  arg_input(length: number): number;
  arg_output(): number;
  arg_output_len(): number;
  arg_code(): number;
  arg_pair(idLength: number): number;
  arg_connect(idLength: number): number;
  arg_show(): number;
  arg_request(): number;
  arg_receive(): number;
}
type Call = 'arg_code' | 'arg_pair' | 'arg_connect' | 'arg_show' | 'arg_request' | 'arg_receive';

const CHECKSUM_FAILED = -2;
const UNSUPPORTED_VERSION = -3;

/** What `arg_receive` returns. */
const Event = { send: 1, paired: 2, notPaired: 3, ready: 4, answer: 5, shown: 6, refused: 7 } as const;

class Failed extends Error {
  constructor(readonly code: number) {
    super(`error ${code}`);
  }
}

const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const u16 = (b: Uint8Array): number => ((b[0] ?? 0) << 8) | (b[1] ?? 0);

/** One instance of the module, for one connection. */
class Noise {
  static #compiled: Promise<WebAssembly.Module> | undefined;

  static async start(): Promise<Noise> {
    this.#compiled ??= fetch(chrome.runtime.getURL('arg_channel.wasm'))
      .then((r) => r.arrayBuffer())
      .then((b) => WebAssembly.compile(b));
    return new Noise(await this.#compiled);
  }

  #wasm: Module;

  private constructor(module: WebAssembly.Module) {
    const arg_random = (at: number, length: number): number => {
      crypto.getRandomValues(new Uint8Array(this.#wasm.memory.buffer, at, length));
      return 0;
    };
    const { exports } = new WebAssembly.Instance(module, { env: { arg_random } });
    this.#wasm = exports as unknown as Module;
  }

  /** Runs one call on `input`. Throws [`Failed`] with the module's error. */
  call(name: Call, input: Uint8Array = new Uint8Array(), idLength = 0): [number, Uint8Array] {
    const w = this.#wasm;
    const at = w.arg_input(input.length);
    if (at === 0) throw new Failed(-1);
    new Uint8Array(w.memory.buffer, at, input.length).set(input);
    const result = w[name](idLength);
    if (result < 0) throw new Failed(result);
    // A call can move the memory, so its buffer is taken anew.
    return [result, new Uint8Array(w.memory.buffer, w.arg_output(), w.arg_output_len()).slice()];
  }

  /** `arg_pair` or `arg_connect`: the extension's id, then the rest. */
  start(name: 'arg_pair' | 'arg_connect', rest: Uint8Array): Uint8Array {
    const id = utf8(chrome.runtime.id);
    const input = new Uint8Array(id.length + rest.length);
    input.set(id);
    input.set(rest, id.length);
    const [, frame] = this.call(name, input, id.length);
    input.fill(0);
    return frame;
  }

  /** 08 section 3.11: with every key, and with what `snow` leaves. */
  wipe(): void {
    new Uint8Array(this.#wasm.memory.buffer).fill(0);
  }
}

/** One connection to the app: a helper process and an instance of the module. */
class Port {
  static async open(): Promise<Port> {
    const noise = await Noise.start();
    return new Port(noise, chrome.runtime.connectNative(HOST));
  }

  #open = true;
  /** Whether the other side has ever said something. */
  #heard = false;
  #waiting: { resolve: (frame: Uint8Array) => void; reject: (e: Trouble) => void } | undefined;
  readonly #leave = (): void => this.close();

  private constructor(
    private readonly noise: Noise,
    private readonly native: chrome.runtime.Port,
  ) {
    native.onMessage.addListener((m) => this.#message(m));
    native.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      this.#end(this.#heard ? 'closed' : 'unreachable');
    });
    // A popup or page that goes away takes its connection along, and wipes it first.
    globalThis.addEventListener('pagehide', this.#leave);
  }

  #message(message: unknown): void {
    this.#heard = true;
    const frame = readMessage(message);
    const waiting = this.#waiting;
    this.#waiting = undefined;
    // The app never says anything unasked (08 section 3.3, item 2).
    if (!waiting || !frame) {
      this.#end('broken');
      waiting?.reject(new Trouble('broken'));
      return;
    }
    waiting.resolve(frame);
  }

  #end(why: Why): void {
    const waiting = this.#waiting;
    this.#waiting = undefined;
    this.close();
    waiting?.reject(new Trouble(why));
  }

  close(): void {
    if (!this.#open) return;
    this.#open = false;
    globalThis.removeEventListener('pagehide', this.#leave);
    this.noise.wipe();
    this.native.disconnect();
    // The page went away in the middle of something: nobody hears it any more.
    this.#waiting?.reject(new Trouble('closed'));
    this.#waiting = undefined;
  }

  /** Runs a step of the module. An error ends the connection. */
  #step<T>(f: () => T, frame?: Uint8Array): T {
    if (!this.#open) throw new Trouble('closed');
    try {
      return f();
    } catch (e) {
      this.close();
      if (e instanceof Failed && e.code === UNSUPPORTED_VERSION && frame) {
        throw new Trouble(u16(frame) > VERSION ? 'update_extension' : 'update_arg');
      }
      throw new Trouble('broken');
    }
  }

  first(f: (noise: Noise) => Uint8Array): Uint8Array {
    return this.#step(() => f(this.noise));
  }

  /** Sends a frame and waits for the next one. Returns its event and what that carries. */
  async ask(frame: Uint8Array, seconds: number): Promise<[number, Uint8Array]> {
    if (!this.#open) throw new Trouble('closed');
    const answer = new Promise<Uint8Array>((resolve, reject) => {
      this.#waiting = { resolve, reject };
    });
    const timer = setTimeout(() => this.#end('timeout'), seconds * 1000);
    try {
      this.native.postMessage({ frame: btoa(String.fromCharCode(...frame)) });
      const received = await answer;
      const [event, output] = this.#step(() => this.noise.call('arg_receive', received), received);
      if (event === Event.refused) {
        this.close();
        const reason = REASONS[u16(output) as keyof typeof REASONS] ?? 'failed';
        throw new Trouble(reason === 'version' ? 'update_arg' : reason);
      }
      return [event, output];
    } finally {
      clearTimeout(timer);
    }
  }
}

/** 08 section 3.1, item 1: exactly `{"frame":"<base64>"}`. */
function readMessage(message: unknown): Uint8Array | null {
  if (typeof message !== 'object' || message === null) return null;
  const entries = Object.entries(message);
  const [name, text] = entries[0] ?? [];
  if (entries.length !== 1 || name !== 'frame' || typeof text !== 'string') return null;
  if (text.length > TEXT_MAX || text.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text)) return null;
  try {
    return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

/** The app ends a handshake after 10 seconds itself (08 section 3.3, item 6). */
const HANDSHAKE = 12;
const ANSWER = 15;
/** A change waits until Arg has finished what it is doing, at most one request to its server. */
const CHANGE = 60;
/** Arg may ask the user, for up to 120 seconds (08 section 3.4, step 5). */
const PAIRING = 130;

/** An encrypted connection of a pairing. */
export class Session {
  static async open(record: Uint8Array): Promise<Session> {
    const port = await Port.open();
    const first = port.first((n) => n.start('arg_connect', record));
    const [event] = await port.ask(first, HANDSHAKE);
    if (event !== Event.ready) {
      port.close();
      throw new Trouble('broken');
    }
    return new Session(port);
  }

  #last: Promise<unknown> = Promise.resolve();

  private constructor(private readonly port: Port) {}

  /** Sends one request at a time: the next one waits for the answer to the last. */
  ask<R extends Request>(request: R): Promise<Answer<R['type']>> {
    const answer = this.#last.then(() => this.#ask(request));
    this.#last = answer.catch(() => undefined);
    return answer;
  }

  async #ask<R extends Request>(request: R): Promise<Answer<R['type']>> {
    const quick = !['save', 'update', 'add_address', 'create', 'renew', 'settle'].includes(request.type);
    const plain = encodeRequest(request);
    const frame = this.port.first((n) => n.call('arg_request', plain)[1]);
    plain.fill(0);
    const [event, output] = await this.port.ask(frame, quick ? ANSWER : CHANGE);
    try {
      if (event !== Event.answer) throw new Trouble('broken');
      return decodeAnswer<R['type']>(request.type, output);
    } catch {
      this.port.close();
      throw new Trouble('broken');
    } finally {
      output.fill(0);
    }
  }

  close(): void {
    this.port.close();
  }
}

/** What the user pasted: a code, a code with a typing error, a Recovery Kit, or something else. */
export async function readCode(typed: string): Promise<'code' | 'typo' | 'kit' | 'other'> {
  const noise = await Noise.start();
  try {
    return noise.call('arg_code', utf8(typed))[0] === 1 ? 'kit' : 'code';
  } catch (e) {
    return e instanceof Failed && e.code === CHECKSUM_FAILED ? 'typo' : 'other';
  } finally {
    noise.wipe();
  }
}

/**
 * Pairs with the app (08 section 3.4, steps 2 to 7). Returns the record to store, or what the app
 * said. `waiting` is called once the code has reached Arg, which may now ask the user.
 */
export async function pair(
  code: string,
  waiting: () => void,
): Promise<{ record: Uint8Array } | { problem: Problem }> {
  const port = await Port.open();
  try {
    const first = port.first((n) => n.start('arg_pair', utf8(code)));
    const [event, third] = await port.ask(first, HANDSHAKE);
    if (event !== Event.send) throw new Trouble('broken');
    waiting();
    const [end, output] = await port.ask(third, PAIRING);
    if (end === Event.paired) return { record: output };
    if (end === Event.notPaired) return { problem: problem(u16(output)) };
    throw new Trouble('broken');
  } finally {
    port.close();
  }
}

/** Brings Arg's window forward (08 section 3.3, item 7). Needs no pairing. */
export async function showArg(): Promise<void> {
  const port = await Port.open();
  try {
    const [event] = await port.ask(port.first((n) => n.call('arg_show')[1]), HANDSHAKE);
    if (event !== Event.shown) throw new Trouble('broken');
  } finally {
    port.close();
  }
}
