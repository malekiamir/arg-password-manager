// What a page causes reaches Arg at the pace of a person (src/pace.ts).

import assert from 'node:assert/strict';
import test from 'node:test';

import { paced } from '../src/pace';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

test('at most so many at once, and then the newest', async () => {
  const got: number[] = [];
  const give = paced(3, 300, async (n: number) => {
    got.push(n);
    await sleep(1);
    throw new Error('Arg is locked');
  });
  for (let n = 0; n < 100; n++) {
    void give(n);
    if (n < 3) await sleep(5);
  }
  await sleep(100);
  assert.deepEqual(got, [0, 1, 2]);
  await sleep(300);
  assert.deepEqual(got, [0, 1, 2, 99]);
  // After a rest it is as at the beginning.
  await sleep(310);
  for (const n of [200, 201, 202]) {
    void give(n);
    await sleep(5);
  }
  assert.deepEqual(got.slice(4), [200, 201, 202]);
});

test('one after the other', async () => {
  let inside = 0;
  const got: number[] = [];
  const give = paced(10, 1000, async (n: number) => {
    assert.equal(inside++, 0);
    await sleep(10);
    inside--;
    got.push(n);
  });
  for (const n of [1, 2, 3]) void give(n);
  await sleep(60);
  assert.deepEqual(got, [1, 3]);
});
