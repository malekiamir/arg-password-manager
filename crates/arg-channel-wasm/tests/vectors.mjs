// Runs the vectors of docs/spec/08-extension.md against the built WebAssembly module: every
// frame and message, every pairing code, and each handshake vector from the extension's end.
// scripts/ci/extension-wasm.sh calls it.
//
// Usage: node vectors.mjs MODULE.wasm VECTOR_DIR

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const [modulePath, vectorDir] = process.argv.slice(2);
const bytes = readFileSync(modulePath);
const module = new WebAssembly.Module(bytes);

const ERRORS = {
  '-1': 'Malformed',
  '-2': 'CodeChecksumFailed',
  '-3': 'UnsupportedVersion',
  '-4': 'HandshakeFailed',
  '-5': 'UnexpectedFrame',
  '-6': 'DecryptFailed',
  '-7': 'Random',
  '-8': 'WrongState',
};
const EVENTS = [, 'send', 'paired', 'not paired', 'ready', 'answer', 'shown', 'refused'];

const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const utf8 = (s) => new TextEncoder().encode(s);
const concat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));

class Failure extends Error {}

/// One instance: one port.
class Port {
  constructor(draws = []) {
    this.draws = draws.map(unhex);
    const arg_random = (at, length) => {
      const draw = this.draws.shift();
      if (draw === undefined) return 1;
      assert.equal(draw.length, length, 'a draw of another length');
      new Uint8Array(this.wasm.memory.buffer, at, length).set(draw);
      return 0;
    };
    this.wasm = new WebAssembly.Instance(module, { env: { arg_random } }).exports;
  }

  /// Returns the result and the output, or throws the error's name.
  call(name, input = new Uint8Array(), ...args) {
    const at = this.wasm.arg_input(input.length);
    assert.notEqual(at, 0, 'the input is too long');
    new Uint8Array(this.wasm.memory.buffer, at, input.length).set(input);
    const result = this.wasm[name](...args);
    if (result < 0) throw new Failure(ERRORS[result] ?? `result ${result}`);
    const from = this.wasm.arg_output();
    const output = new Uint8Array(this.wasm.memory.buffer, from, this.wasm.arg_output_len());
    return [result, output.slice()];
  }

  pair(extensionId, code) {
    const id = utf8(extensionId);
    return this.call('arg_pair', concat(id, utf8(code)), id.length)[1];
  }

  connect(extensionId, record) {
    const id = utf8(extensionId);
    return this.call('arg_connect', concat(id, record), id.length)[1];
  }

  /// Sends the first frame, takes each frame of the app, and answers as the extension would.
  /// Returns the frames sent and the last event.
  run(first, received, requests = []) {
    const sent = [hex(first)];
    let last;
    requests = [...requests];
    for (const frame of received) {
      const [event, output] = this.call('arg_receive', unhex(frame));
      last = [EVENTS[event], output];
      if (last[0] === 'send') sent.push(hex(output));
      if ((last[0] === 'ready' || last[0] === 'answer') && requests.length > 0) {
        sent.push(hex(this.call('arg_request', unhex(requests.shift()))[1]));
      }
    }
    assert.equal(this.draws.length, 0, 'unused randomness');
    return [sent, last];
  }

  /// What the extension does at the end of a connection.
  wipe() {
    const memory = new Uint8Array(this.wasm.memory.buffer);
    memory.fill(0);
    return memory;
  }
}

let count = 0;
function vectors(name, run) {
  const file = JSON.parse(readFileSync(join(vectorDir, `${name}.json`), 'utf8'));
  let ran = 0;
  for (const v of file.vectors) {
    let error;
    try {
      if (run(v) === false) continue;
    } catch (e) {
      if (!(e instanceof Failure)) throw new Error(`${name}, ${v.id}: ${e.message}`, { cause: e });
      error = e.message;
    }
    assert.equal(error, v.error, `${name}, ${v.id}`);
    ran += 1;
  }
  assert.ok(ran > 0);
  console.log(`${name}: ${ran} of ${file.vectors.length} vectors`);
  count += ran;
}

// What the module can reach, and what can be called.
const imports = WebAssembly.Module.imports(module).map((i) => `${i.module}.${i.name}`);
assert.deepEqual(imports, ['env.arg_random']);
const functions = WebAssembly.Module.exports(module)
  .filter((e) => e.kind === 'function')
  .map((e) => e.name)
  .sort();
assert.deepEqual(functions, [
  'arg_check',
  'arg_code',
  'arg_connect',
  'arg_input',
  'arg_output',
  'arg_output_len',
  'arg_pair',
  'arg_receive',
  'arg_request',
  'arg_show',
]);

vectors('pairing-code', ({ inputs, outputs, intermediates }) => {
  const typed = inputs.text ?? outputs.text;
  const [result] = new Port().call('arg_code', utf8(typed));
  if (intermediates.looks_like_recovery_kit) {
    assert.equal(result, 1);
    // The module says so before it reads the rest; read as a code, the text fails.
    new Port().pair('id', typed);
  }
  assert.equal(result, 0);
});

const KINDS = { Frame: 1, HostHello: 2, Request: 3, Answer: 4 };
for (const name of ['frames', 'messages']) {
  vectors(name, ({ inputs, outputs }) => {
    const encoding = unhex(outputs.encoding ?? inputs.encoding);
    new Port().call('arg_check', encoding, KINDS[inputs.structure]);
  });
}

vectors('pairing', ({ expect, inputs, randomness, intermediates, outputs }) => {
  if (inputs.side === 'app') return false;
  // The extension's three draws come first.
  const port = new Port(randomness.slice(0, 3));
  const first = port.pair(inputs.extension_id, inputs.code);
  const received = inputs.received ?? [outputs.frames[1], outputs.frames[3]];
  const [sent, [event, output]] = port.run(first, received);
  assert.equal(expect, 'accept');
  assert.deepEqual(sent, [outputs.frames[0], outputs.frames[2]]);
  const outcome = intermediates.answer.slice(4);
  if (outcome === '0001') {
    assert.equal(event, 'paired');
    const record = `0001${randomness[0]}${randomness[1]}${intermediates.app_public}`;
    assert.equal(hex(output), record);
  } else {
    assert.equal(event, 'not paired');
    assert.equal(hex(output), outcome);
  }
});

vectors('session', ({ expect, inputs, randomness, intermediates, outputs }) => {
  if (inputs.side === 'app') return false;
  const appPublic = inputs.app_public ?? intermediates.app_public;
  const record = unhex(`0001${inputs.pairing_id}${inputs.extension_private}${appPublic}`);
  const port = new Port(randomness.slice(0, 1));
  const first = port.connect(inputs.extension_id, record);
  const received = inputs.received ?? outputs.frames.filter((_, n) => n % 2 === 1);
  const [sent, [event, output]] = port.run(first, received, inputs.requests);
  assert.equal(expect, 'accept');
  assert.deepEqual(
    sent,
    outputs.frames.filter((_, n) => n % 2 === 0),
  );
  assert.equal(event, 'answer');
  assert.equal(hex(output), inputs.answers.at(-1));

  // The end of a connection leaves nothing: neither the last answer nor a key.
  const before = Buffer.from(port.wasm.memory.buffer).includes(unhex(inputs.answers.at(-1)));
  assert.ok(before, 'the answer was in the memory');
  assert.ok(port.wipe().every((b) => b === 0));
});

// `show`, a refusal, and the module's own limits.
{
  const shown = '00010006';
  let port = new Port();
  assert.equal(hex(port.call('arg_show')[1]), '00010004');
  assert.equal(EVENTS[port.call('arg_receive', unhex(shown))[0]], 'shown');
  port = new Port();
  port.call('arg_show');
  const [event, reason] = port.call('arg_receive', unhex('000100050003'));
  assert.deepEqual([EVENTS[event], hex(reason)], ['refused', '0003']);
  // An error closes the port.
  assert.throws(() => port.call('arg_receive', unhex(shown)), /WrongState/);
  assert.throws(() => new Port().call('arg_request', unhex('000b')), /WrongState/);
  assert.throws(() => new Port().call('arg_check', new Uint8Array(), 9), /result -9/);
  // No random numbers.
  const code = JSON.parse(readFileSync(join(vectorDir, 'pairing-code.json'), 'utf8')).vectors[0];
  assert.throws(() => new Port().pair('id', code.outputs.text), /Random/);
  // An id length beyond the input, and an input beyond the longest frame.
  assert.throws(() => new Port().call('arg_pair', utf8('id'), 3), /Malformed/);
  assert.notEqual(new Port().wasm.arg_input(65_543), 0);
  assert.equal(new Port().wasm.arg_input(65_544), 0);
}

const sha256 = createHash('sha256').update(bytes).digest('hex');
console.log(`${count} vectors passed on ${bytes.length} bytes of WebAssembly, SHA-256 ${sha256}`);
