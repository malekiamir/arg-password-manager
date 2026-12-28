// src/wire.ts against docs/spec/vectors/08-extension/messages.json, the vectors that the app's
// Rust code and the WebAssembly module pass too (08 section 6.3, item 5).

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import {
  type Address,
  type Answer,
  decodeAnswer,
  encodeRequest,
  type Field,
  type Login,
  Malformed,
  type Request,
  Type,
} from '../src/wire';

declare const ROOT: string;

interface Vector {
  id: string;
  inputs: { structure: string; fields?: any; encoding?: string };
  outputs: { encoding?: string };
  expect: 'accept' | 'reject';
}

const file = join(ROOT, 'docs/spec/vectors/08-extension/messages.json');
const vectors: Vector[] = JSON.parse(readFileSync(file, 'utf8')).vectors;
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const unhex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'hex'));

const NAMES = Object.keys(Type) as (keyof typeof Type)[];
const typeOf = (n: number): keyof typeof Type => {
  const name = NAMES.find((k) => Type[k] === n);
  assert.ok(name, `type ${n}`);
  return name;
};

/** A vector's login as this code has it. */
const ref = (l: any): Uint8Array => unhex(l.vault_id + l.item_id);
const loginOf = (l: any): Login => ({
  login: ref(l.login),
  title: l.title,
  username: l.username,
  hasPassword: l.has_password,
  hasCode: l.has_code,
  mayCopy: l.may_copy,
  mayChange: l.may_change,
});

function requestOf(f: any): Request {
  const type = typeOf(f.request_type);
  const address = f.address as Address;
  const login = f.login ? ref(f.login) : new Uint8Array();
  const { username, password, title, field } = f;
  const maxLength = f.max_length;
  switch (type) {
    case 'match':
      return { type, address };
    case 'fill':
      return { type, address, login, fields: f.fields as Field[] };
    case 'copy':
      return { type, address, login, field };
    case 'check':
      return { type, address, username, password };
    case 'save':
      return { type, address, title, username, password };
    case 'update':
      return { type, address, login, password };
    case 'add_address':
      return { type, address, login };
    case 'create':
      return { type, address, title, username, maxLength };
    case 'renew':
      return { type, address, login, maxLength };
    case 'disconnect':
      return { type };
    case 'offer':
      return { type, address, username, oldPassword: f.old_password, password };
    case 'offers':
      return { type };
    case 'settle': {
      const decision = (['save', 'update', 'drop'] as const)[f.decision - 1];
      assert.ok(decision);
      return { type, offer: unhex(f.offer_id), decision, username };
    }
    case 'pair':
      throw new Error('never a request');
  }
}

const PROBLEMS = [
  'bad_address',
  'no_match',
  'not_permitted',
  'limit',
  'declined',
  'not_available',
  'not_saved',
];

function answerOf(f: any): unknown {
  if (f.outcome !== 1) return { problem: PROBLEMS[f.outcome - 2] };
  const done = (): unknown => {
    switch (typeOf(f.request_type)) {
      case 'match':
        return {
          logins: f.match.logins.map(loginOf),
          more: f.match.more,
          sameDomain: f.match.same_domain.map((d: any) => ({
            entry: loginOf(d.entry),
            host: d.host,
          })),
          lookAlike: f.match.look_alike,
        };
      case 'fill':
        return new Map(f.values.map((v: any) => [v.field, v.value]));
      case 'check':
      case 'offer':
        return {
          state: ['new', 'changed', 'known'][f.check.state - 1],
          login: f.check.login && loginOf(f.check.login),
        };
      case 'save':
        return ref(f.login);
      case 'create':
        return { login: ref(f.login), password: f.password };
      case 'renew':
        return f.password;
      case 'offers':
        return f.offers.map((o: any) => ({
          offer: unhex(o.offer_id),
          host: o.host,
          username: o.username,
          changes: o.changes && loginOf(o.changes),
        }));
      default:
        return null;
    }
  };
  return { done: done() };
}

const accepted = (structure: string): Vector[] =>
  vectors.filter((v) => v.inputs.structure === structure && v.expect === 'accept');

test('requests are written as the vectors have them', () => {
  const all = accepted('Request');
  assert.equal(all.length, 18);
  for (const v of all) {
    assert.equal(hex(encodeRequest(requestOf(v.inputs.fields))), v.outputs.encoding, v.id);
  }
});

test('the fields of a fill are put in order, each once', () => {
  const v = vectors.find((v) => v.id === 'request-fill-all');
  assert.ok(v);
  const request = requestOf(v.inputs.fields);
  assert.equal(request.type, 'fill');
  if (request.type === 'fill') request.fields = [3, 1, 2, 3];
  assert.equal(hex(encodeRequest(request)), v.outputs.encoding);
});

// `pair` is answered inside the module, which gives only the outcome.
const isPair = (v: Vector): boolean => v.outputs.encoding?.startsWith('0001') ?? false;

test('answers are read as the vectors have them', () => {
  const all = accepted('Answer').filter((v) => !isPair(v));
  assert.ok(all.length >= 20, `${all.length}`);
  for (const v of all) {
    const type = typeOf(v.inputs.fields.request_type) as Request['type'];
    const bytes = unhex(v.outputs.encoding ?? '');
    const answer: Answer<Request['type']> = decodeAnswer(type, bytes);
    assert.deepEqual(answer, answerOf(v.inputs.fields), v.id);
    // As the answer to another request it is an error, and so is a byte too few or too many.
    const other = type === 'copy' ? 'update' : 'copy';
    assert.throws(() => decodeAnswer(other, bytes), Malformed, v.id);
    assert.throws(() => decodeAnswer(type, bytes.subarray(0, -1)), Malformed, v.id);
    assert.throws(() => decodeAnswer(type, Uint8Array.of(...bytes, 0)), Malformed, v.id);
  }
});

test('answers that break a rule are refused', () => {
  const all = vectors.filter((v) => v.inputs.structure === 'Answer' && v.expect === 'reject');
  let ran = 0;
  for (const v of all) {
    const bytes = unhex(v.inputs.encoding ?? '');
    const type = NAMES.find((k) => Type[k] === ((bytes[0] ?? 0) << 8) + (bytes[1] ?? 0));
    if (type === undefined || type === 'pair') continue;
    assert.throws(() => decodeAnswer(type, bytes), Malformed, v.id);
    ran += 1;
  }
  assert.ok(ran >= 20, `${ran}`);
});
