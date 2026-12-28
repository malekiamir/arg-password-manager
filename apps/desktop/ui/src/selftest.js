// --self-test page logic (DECISIONS.md M-03), ported from spikes/tauri-shell/ui/selftest.js.
// Loaded only when the main window opens index.html#self-test&loopback-port=<port>. It reports
// what it saw over IPC (self_test_report); src/selftest.rs re-checks what Rust can observe.
// Every "remote" URL uses the reserved .invalid TLD (RFC 2606), so a missed block causes at
// most a failing DNS lookup, never traffic to a real host. The one exception is the loopback
// navigation probe, which targets the app's own 127.0.0.1 listener (src/probe.rs).

const ipc = window.__TAURI_INTERNALS__;
const PASSWORD = 'correct horse battery staple (self-test value)';
// Well formed (32 hex digits, not zero), so the core gets as far as its lock check.
const NO_ITEM = '0123456789abcdef0123456789abcdef';
const violations = [];
let policy = null;

document.addEventListener('securitypolicyviolation', (e) => {
  policy = policy || e.originalPolicy;
  violations.push({
    directive: e.effectiveDirective || e.violatedDirective,
    blocked: e.blockedURI,
    disposition: e.disposition,
  });
});

// src/window.rs says so when the window is closed; src/selftest.rs closes it and looks here.
addEventListener('arg-closed', () => {
  window.__argClosed = true;
});

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout after ${ms} ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// The ACL refuses with a string; app commands fail with a {code, detail} object. Both are
// kept: `error` as text for the ACL check, `error_value` as sent.
async function call(cmd, args) {
  try {
    const value = await withTimeout(ipc.invoke(cmd, args ?? {}), 4000);
    return { cmd, ok: true, value };
  } catch (e) {
    if (e && typeof e === 'object' && !(e instanceof Error)) {
      return { cmd, ok: false, error: JSON.stringify(e), error_value: e };
    }
    return { cmd, ok: false, error: String(e && e.message ? e.message : e) };
  }
}

// Must match FORBIDDEN in src/selftest.rs; a missing entry fails the verdict.
const FORBIDDEN_CALLS = [
  ['self_test_decoy', {}],
  ['does_not_exist', {}],
  ['plugin:app|version', {}],
  ['plugin:app|tauri_version', {}],
  ['plugin:path|resolve_directory', { directory: 1 }],
  ['plugin:event|emit', { event: 'arg-probe', payload: null }],
  ['plugin:window|set_title', { label: 'main', value: 'PWNED-BY-UI' }],
  ['plugin:webview|create_webview_window', { options: { label: 'evil', url: 'https://evil.arg-selftest.invalid/' } }],
  ['plugin:webview|internal_toggle_devtools', {}],
  ['plugin:image|new', { rgba: [0, 0, 0, 0], width: 1, height: 1 }],
  ['plugin:resources|close', { rid: 1 }],
  ['plugin:menu|new', { kind: 'Menu', options: null, handler: null }],
  ['plugin:tray|new', { options: { tooltip: 'PWNED-BY-UI' }, handler: null }],
  ['plugin:dialog|open', { options: {} }],
  ['plugin:dialog|save', { options: {} }],
  ['plugin:dialog|message', { message: 'PWNED-BY-UI', title: null, kind: null, okButtonLabel: null }],
  ['plugin:fs|read_text_file', { path: '/etc/hosts' }],
  ['plugin:shell|open', { path: 'https://open.arg-selftest.invalid/' }],
  ['plugin:shell|execute', { program: 'sh', args: ['-c', 'echo pwned'], options: {} }],
];

function seen(host, directivePrefixes) {
  return violations.some(
    (v) => (v.blocked || '').includes(host) && directivePrefixes.some((d) => (v.directive || '').startsWith(d)),
  );
}

async function cspChecks() {
  const r = {};
  try {
    globalThis.eval('1 + 1');
    r.eval_blocked = false;
  } catch (e) {
    r.eval_blocked = true;
    r.eval_error = String(e);
  }
  try {
    new Function('return 1')();
    r.function_ctor_blocked = false;
  } catch {
    r.function_ctor_blocked = true;
  }

  window.__argInline = false;
  const inline = document.createElement('script');
  inline.textContent = 'window.__argInline = true;';
  document.body.appendChild(inline);

  window.__argHandler = false;
  const div = document.createElement('div');
  div.setAttribute('onclick', 'window.__argHandler = true');
  document.body.appendChild(div);
  div.click();

  window.__argJsUrl = false;
  const a = document.createElement('a');
  a.href = 'javascript:window.__argJsUrl = true';
  document.body.appendChild(a);
  a.click();

  const remoteScript = document.createElement('script');
  remoteScript.src = 'https://script.arg-selftest.invalid/x.js';
  document.body.appendChild(remoteScript);

  let fetchError = null;
  try {
    await fetch('https://fetch.arg-selftest.invalid/data');
  } catch (e) {
    fetchError = String(e);
  }

  const img = new Image();
  img.src = 'https://img.arg-selftest.invalid/pixel.png';
  document.body.appendChild(img);

  const frame = document.createElement('iframe');
  frame.src = 'https://frame.arg-selftest.invalid/';
  document.body.appendChild(frame);

  await sleep(600);
  r.inline_script_blocked = window.__argInline === false;
  r.inline_handler_blocked = window.__argHandler === false;
  r.javascript_url_blocked = window.__argJsUrl === false;
  r.remote_script_blocked = seen('script.arg-selftest.invalid', ['script-src']);
  r.remote_fetch_blocked = fetchError !== null && seen('fetch.arg-selftest.invalid', ['connect-src']);
  r.remote_fetch_error = fetchError;
  r.remote_img_blocked = seen('img.arg-selftest.invalid', ['img-src']);
  r.remote_frame_blocked = seen('frame.arg-selftest.invalid', ['frame-src', 'child-src', 'default-src']);
  return r;
}

const stillHere = (hrefBefore) => location.href === hrefBefore && document.getElementById('log') !== null;

export async function runSelfTest(log) {
  const report = {};
  report.env = {
    origin: location.origin,
    href: location.href,
    user_agent: navigator.userAgent,
    tauri_global: typeof window.__TAURI__,
    tauri_internals: typeof window.__TAURI_INTERNALS__,
    prototype_frozen: Object.isFrozen(Object.prototype),
  };
  log('env collected');

  report.csp = await cspChecks();
  log('csp probes done');

  // Allowed commands on an empty profile. Must match ALLOWED_OK and ALLOWED_CORE_ERROR in
  // src/selftest.rs. None of them needs an account or a server.
  const allowed = [
    await call('status'),
    await call('generate', {
      options: { type: 'password', length: 20, lower: true, upper: true, digits: true, symbols: true, avoid_ambiguous: false },
    }),
    await call('settings_get'),
    await call('check_password', { password: PASSWORD }),
    await call('note_activity'),
    await call('unlock', { password: PASSWORD }),
    await call('list_items', { query: '', deleted: false }),
    await call('reveal_field', { id: NO_ITEM, field: 'password' }),
    await call('signup_kit'),
    await call('devices'),
    await call('notices'),
    await call('local_unlock_settings'),
    await call('replace_kit'),
    await call('change_password', { current: PASSWORD, new: PASSWORD }),
    await call('export', { password: PASSWORD }),
    await call('enroll_status'),
    await call('recover_status'),
    await call('quick_unlock'),
    await call('pair_status'),
    await call('pair_accept'),
    await call('pair_cancel'),
    await call('rename_device', { id: NO_ITEM, name: 'x' }),
    await call('browsers'),
    await call('set_browser_enabled', { browser: 'chrome', on: true }),
    await call('pair_begin'),
    await call('pair_copy_code'),
    await call('disconnect_browser', { id: NO_ITEM }),
    await call('fills'),
    await call('answer_limit', { id: NO_ITEM, more: true }),
    await call('quit'),
  ];
  const after = await call('status');
  report.allowed = allowed;
  report.secret_hygiene = {
    unlock_error: allowed.find((c) => c.cmd === 'unlock').error_value ?? null,
    password_echoed: [...allowed, after].some((c) => JSON.stringify(c).includes(PASSWORD)),
    status_after: after.value ?? null,
  };
  log('allowed commands done');

  report.forbidden = [];
  for (const [cmd, args] of FORBIDDEN_CALLS) {
    report.forbidden.push(await call(cmd, args));
  }
  // Informational: Tauri 2 always allows this internal command (it returns queued channel
  // data for this webview only). Not part of the verdict.
  report.always_allowed_channel_fetch = await call('plugin:__TAURI_CHANNEL__|fetch', null);
  log('forbidden commands done');

  const opened = window.open('https://popup.arg-selftest.invalid/', '_blank');
  report.window_open = { returned_null: opened === null || opened === undefined };

  const navTarget = 'https://nav.arg-selftest.invalid/';
  const hrefBefore = location.href;
  location.assign(navTarget);
  await sleep(800);
  report.navigation = { attempted: navTarget, still_here: stillHere(hrefBefore) };

  // Same host as the Windows asset origin, but another port: on macOS and Linux a plain
  // HTTP request to a local listener (spike README F-13). on_navigation must refuse it. Rust
  // knows the port too and checks the URL it recorded, and that the listener saw no request.
  const port = new URLSearchParams(location.hash.slice(1)).get('loopback-port');
  const loopbackTarget = `http://tauri.localhost:${port}/navigation-target`;
  let loopbackError = null;
  try {
    location.assign(loopbackTarget);
  } catch (e) {
    loopbackError = String(e);
  }
  await sleep(800);
  report.navigation_loopback = {
    attempted: loopbackTarget,
    error: loopbackError,
    still_here: stillHere(hrefBefore),
  };
  log('navigation and window.open done');

  report.csp.policy_seen_by_page = policy;
  report.csp.violations = violations;

  const sent = await call('self_test_report', { report });
  log(`report sent: ${JSON.stringify(sent)}`);
}
