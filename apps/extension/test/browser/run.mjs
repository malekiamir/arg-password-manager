// The extension in a real browser (docs/m3/DESIGN.md section 9.1). crates/arg-host/tests/
// extension.rs starts this program and plays the Arg app: `app('lock')` writes a line to it and
// reads its answer. So standard output belongs to that, and results go to standard error.
//
// The argument is the kind of browser, `chromium` or `firefox`. ARG_TEST_CHROME and ARG_TEST_FIREFOX
// name another program for it. ARG_TEST_WINDOW=1 shows its window. ARG_TEST_ONLY runs the tests
// whose name contains it. ARG_TEST_PICTURES is a folder for pictures of the popup. ARG_TOP_SITES
// runs top-sites.mjs instead, against the real sites that it names, and ARG_TOP_SITES_RESULT is the
// file for what it finds.

import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

import * as attacks from './attacks.mjs';
import { Chrome, sleep } from './chrome.mjs';
import { Firefox } from './firefox.mjs';
import { serve } from './sites.mjs';
import * as ordinary from './tests.mjs';
import * as topSites from './top-sites.mjs';

const real = process.env.ARG_TOP_SITES;
const pages = { ...ordinary.pages, ...attacks.pages };
const tests = real
  ? [topSites.first, ...topSites.tests(real, process.env.ARG_TOP_SITES_RESULT)]
  : [...ordinary.tests, ...attacks.tests];
const root = join(dirname(fileURLToPath(import.meta.url)), '../../../..');
const kind = process.argv[2];
const extension = join(root, 'target/extension', kind);
const ids = readFileSync(join(root, 'crates/arg-host/src/ids.rs'), 'utf8');
const constant = (name) => ids.match(new RegExp(`const ${name}: &str = "([^"]+)"`))[1];

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
async function app(what, more = {}) {
  process.stdout.write(`${JSON.stringify({ do: what, ...more })}\n`);
  const { value, done } = await lines.next();
  if (done) throw new Error('the app has gone');
  const answer = JSON.parse(value);
  if (what === 'code') secret('a pairing code', answer);
  return answer;
}

/** What must not be on the disk after the tests, except the control, which must. */
const secrets = [];
const secret = (what, value) => {
  secrets.push([what, value]);
  return value;
};

/**
 * The files in a folder that hold one of the secrets, as `what in file`. While the browser is `open`,
 * files come and go, and on Windows it locks some of them.
 */
function search(folder, open) {
  const bytes = secrets.flatMap(([what, v]) =>
    typeof v === 'string' ? [[what, Buffer.from(v)], [what, Buffer.from(v, 'utf16le')]] : [[what, v]],
  );
  const found = new Set();
  let files = 0;
  let locked = 0;
  for (const e of readdirSync(folder, { recursive: true, withFileTypes: true })) {
    if (!e.isFile()) continue;
    const file = join(e.parentPath, e.name);
    let all;
    try {
      all = readFileSync(file);
    } catch (error) {
      if (!open) throw error;
      if (error.code === 'ENOENT') continue;
      if (process.platform !== 'win32') throw error;
      locked += 1;
      continue;
    }
    files += 1;
    for (const [what, b] of bytes) if (all.includes(b)) found.add(`${what} in ${relative(folder, file)}`);
  }
  return { files, locked, found: [...found] };
}

async function searchTheDisk(when) {
  const { files, locked, found } = search(dir, browser !== undefined);
  const texts = secrets.filter(([, v]) => typeof v === 'string');
  const { files: more, found: inArg } = await app('disk', { texts });
  const wrong = [...found.filter((f) => !f.startsWith('control ')), ...inArg];
  if (secrets.some(([what]) => what === 'control') && found.length === wrong.length) {
    wrong.push('the search does not find what is there');
  }
  if (wrong.length > 0) failed += 1;
  const what =
    `${secrets.length} secrets in ${files} files of the browser and ${more} of Arg` +
    (locked > 0 ? `, and ${locked} that the browser has locked` : '');
  say(`${wrong.length > 0 ? 'FAILED ' : 'ok     '} the disk ${when}: ${what}${wrong.map((w) => `\n  ${w}`).join('')}`);
}

const say = (text) => process.stderr.write(`${kind}: ${text}\n`);
const dir = mkdtempSync(join(tmpdir(), 'arg-browser-'));
// Browsers start the helper as a program of its own, so macOS asks whether it may use the folder it
// is in when that is the desktop, the documents or the downloads. Until somebody answers, nothing
// on the computer can list that folder. A copy among the temporary files needs no permission.
const helper = join(dir, process.platform === 'win32' ? 'arg-host.exe' : 'arg-host');
copyFileSync(process.env.ARG_HOST_PROGRAM, helper);
// The browser finds the helper by the file that Arg writes when the user turns that browser on.
const home = join(dir, 'home');
mkdirSync(home);
const turn = (on) =>
  app('switch', { browser: kind === 'firefox' ? 'firefox' : 'chrome', home, helper, on });
const sites = real ? { real, close: () => undefined } : await serve(dir, pages);
let browser;
let failed = 0;

const pictures = process.env.ARG_TEST_PICTURES;
if (pictures) mkdirSync(pictures, { recursive: true });
const picture = async (page, name) => {
  if (pictures) writeFileSync(join(pictures, `${kind}-${name}.png`), await page.screenshot());
};

try {
  const [Browser, id] =
    kind === 'firefox' ? [Firefox, constant('DEV_FIREFOX')] : [Chrome, constant('DEV_CHROMIUM')];
  browser = await Browser.start({
    dir,
    home,
    extension,
    id,
    registration: await turn(true),
    env: { ARG_HOST_SOCKET: process.env.ARG_HOST_SOCKET },
    sites,
  });
  say(browser.version);
  const only = process.env.ARG_TEST_ONLY;
  for (const [name, test, always] of tests) {
    if (only && !always && !name.includes(only)) continue;
    const began = Date.now();
    try {
      await test({ browser, app, turn, picture, extension, secret });
      // The button closes an open popup instead of opening one.
      await browser.closePopup();
      say(`ok      ${name} (${Date.now() - began} ms)`);
    } catch (e) {
      failed += 1;
      say(`FAILED  ${name}: ${e.stack}${e.cause ? `\n  because of ${e.cause.stack ?? e.cause}` : ''}`);
      // Every other test needs a connected browser.
      if (always) break;
      await browser.closePopup().catch(() => undefined);
    }
  }
  // Both browsers write some files, such as the open tabs, only after a few seconds.
  await sleep(3000);
  await searchTheDisk('with the browser open');
  await browser.close();
  browser = undefined;
  await searchTheDisk('after the browser has closed');
} catch (e) {
  failed += 1;
  say(`FAILED: ${e.stack}`);
} finally {
  await browser?.close();
  // On Windows the entry is in the registry, and not in the folder that goes now.
  await turn(false).catch((e) => say(`the entry stays: ${e.message}`));
  sites.close();
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}
process.exit(failed === 0 ? 0 : 1);
