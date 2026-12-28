// Builds the extension into the folders that the browsers load: target/extension/chromium, and
// target/extension/firefox. They differ in the manifest and where src/ says FIREFOX.
//
//   node build.mjs           both. Needs target/extension/arg_channel.wasm first:
//                            scripts/ci/extension-wasm.sh
//   node build.mjs --tests   the tests of test/*.test.ts, for Node, into target/extension/tests
//
// What the extension may do is fixed in RULES. A manifest that asks for more, or a file that does
// not belong into it, fails the build (docs/m3/DESIGN.md section 8).
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { build } from 'esbuild';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '../..');
const target = join(root, 'target/extension');
process.chdir(here);

const RULES = {
  permissions: ['activeTab', 'scripting', 'nativeMessaging'],
  // Nothing at install: the extension may ask for a site, or for all, after a click (sections 4.4
  // and 4.5).
  optional: ['https://*/*'],
  policy: {
    'default-src': "'none'",
    'script-src': "'self' 'wasm-unsafe-eval'",
    'style-src': "'self'",
    'img-src': "'self'",
    'connect-src': "'self'",
    'base-uri': "'none'",
    'form-action': "'none'",
    'frame-ancestors': "'none'",
  },
  // Every other key belongs to one kind of browser: BROWSERS.
  keys: [
    'action',
    'commands',
    'content_security_policy',
    'description',
    'icons',
    'manifest_version',
    'name',
    'optional_host_permissions',
    'options_ui',
    'permissions',
    'version',
  ],
  files: [
    'arg_channel.wasm',
    'connect.html',
    'connect.js',
    'icons/128.png',
    'icons/16.png',
    'icons/32.png',
    'icons/48.png',
    'manifest.json',
    'page.js',
    'popup.html',
    'popup.js',
    'style.css',
    'watch.js',
    'worker.js',
  ],
};

/** The ids that the helper and the app know: one source for both sides. */
function constant(name) {
  const source = readFileSync(join(root, 'crates/arg-host/src/ids.rs'), 'utf8');
  const found = source.match(new RegExp(`pub const ${name}: &str = "([^"]+)";`));
  assert.ok(found, `crates/arg-host/src/ids.rs has no ${name}`);
  return found[1];
}

const common = {
  bundle: true,
  jsx: 'automatic',
  jsxImportSource: 'preact',
  logLevel: 'warning',
  define: { HOST: JSON.stringify(constant('HOST')), FIREFOX: 'false' },
};

async function tests() {
  const out = join(target, 'tests');
  rmSync(out, { recursive: true, force: true });
  await build({
    ...common,
    entryPoints: readdirSync('test')
      .filter((f) => f.endsWith('.test.ts'))
      .map((f) => join('test', f)),
    outdir: out,
    outExtension: { '.js': '.mjs' },
    format: 'esm',
    platform: 'node',
    target: 'node20',
    define: { ...common.define, ROOT: JSON.stringify(root) },
  });
}

/** What only one kind of browser knows. */
const BROWSERS = {
  chromium: {
    target: 'chrome127',
    manifest: {
      // The development build's id on every computer. Release builds of Arg refuse it.
      key: constant('DEV_CHROMIUM_KEY'),
      background: { service_worker: 'worker.js', type: 'module' },
      minimum_chrome_version: '127',
      // No page and no other extension may connect. Firefox has no such key: there, only an
      // extension that listens can hear them, and check() makes sure that Arg does not.
      externally_connectable: { ids: [] },
    },
  },
  firefox: {
    target: 'firefox153',
    // Firefox would hide the button behind the one for all extensions, and with it the number of
    // logins that wait. The user can move it.
    action: { default_area: 'navbar' },
    // Firefox switches the direction of text with Ctrl+Shift+X, and on Linux it opens its downloads
    // with Ctrl+Shift+Y. Its own keys win.
    keys: {
      _execute_action: { default: 'Ctrl+Shift+L' },
      fill: { default: 'Ctrl+Shift+Y', linux: 'Alt+Shift+Y' },
    },
    manifest: {
      background: { scripts: ['worker.js'], type: 'module' },
      browser_specific_settings: {
        gecko: {
          id: constant('DEV_FIREFOX'),
          // The first one that sends a script to a document instead of a tab.
          strict_min_version: '153.0',
          // Mozilla counts what goes to a program on the same computer as sent.
          data_collection_permissions: { required: ['authenticationInfo'] },
        },
      },
    },
  },
};

async function extension(name) {
  const { target: engine, action, keys = {}, manifest: more } = BROWSERS[name];
  const out = join(target, name);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const define = { ...common.define, FIREFOX: `${name === 'firefox'}` };
  const options = { ...common, define, outdir: out, target: [engine], minify: true };
  await build({
    ...options,
    entryPoints: ['src/popup.tsx', 'src/connect.tsx', 'src/worker.ts'],
    format: 'esm',
  });
  // These go into web pages, where they leave nothing but `argPage` and `argWatch` in their own
  // world.
  await build({ ...options, entryPoints: ['src/page.ts', 'src/watch.ts'], format: 'iife' });
  cpSync('static', out, { recursive: true, filter: (f) => !f.endsWith('.svg') });
  cpSync(join(target, 'arg_channel.wasm'), join(out, 'arg_channel.wasm'));
  const manifest = { ...JSON.parse(readFileSync('manifest.json', 'utf8')), ...more };
  manifest.action = { ...manifest.action, ...action };
  for (const command of Object.keys(keys)) manifest.commands[command].suggested_key = keys[command];
  writeFileSync(join(out, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  check(out, more);
}

function check(out, more) {
  const manifest = JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8'));
  const keys = [...new Set([...RULES.keys, ...Object.keys(more)])].sort();
  assert.deepEqual(Object.keys(manifest).sort(), keys);
  assert.deepEqual(manifest.permissions, RULES.permissions);
  assert.deepEqual(manifest.optional_host_permissions, RULES.optional);
  for (const [key, value] of Object.entries(more)) assert.deepEqual(manifest[key], value);
  const policy = Object.entries(RULES.policy).map(([k, v]) => `${k} ${v}`);
  assert.deepEqual(manifest.content_security_policy, { extension_pages: policy.join('; ') });
  const files = readdirSync(out, { recursive: true, withFileTypes: true })
    .filter((f) => f.isFile())
    .map((f) => join(f.parentPath, f.name).slice(out.length + 1).replaceAll('\\', '/'));
  assert.deepEqual(files.sort(), RULES.files);
  for (const f of files.filter((f) => f.endsWith('.js'))) {
    const text = readFileSync(join(out, f), 'utf8');
    // Nothing that a page or another extension could send is listened to (08 section 3.9, E-6).
    // One script in web pages sends one kind of message, and only the worker hears it (E-10).
    const only = { 'runtime.onMessage': 'worker.js', sendMessage: 'watch.js' };
    for (const word of ['onMessageExternal', 'onConnect', 'console.', ...Object.keys(only)]) {
      assert.equal(text.includes(word), only[word] === f, `${f}: ${word}`);
    }
  }
}

if (process.argv[2] === '--tests') {
  await tests();
} else {
  await Promise.all(Object.keys(BROWSERS).map(extension));
  console.log(`target/extension built for ${Object.keys(BROWSERS).join(' and ')}`);
}
