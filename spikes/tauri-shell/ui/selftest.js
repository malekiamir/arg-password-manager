// --self-test page logic. Loaded only when the main window opens
// index.html#self-test&loopback-port=<port>. It reports what it saw over IPC
// (self_test_report); Rust re-checks what it can observe.
// Every "remote" URL uses the reserved .invalid TLD (RFC 2606), so a missed block causes at
// most a failing DNS lookup, never traffic to a real host. The one exception is the loopback
// navigation probe, which targets the spike's own 127.0.0.1 server (src/probe.rs).

const ipc = window.__TAURI_INTERNALS__;
const PASSWORD = 'correct horse battery staple (spike test value)';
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

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout after ${ms} ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

async function call(cmd, args) {
  try {
    const value = await withTimeout(ipc.invoke(cmd, args ?? {}), 4000);
    return { cmd, ok: true, value };
  } catch (e) {
    return { cmd, ok: false, error: String(e && e.message ? e.message : e) };
  }
}

// Must match FORBIDDEN in src/selftest.rs; a missing entry fails the verdict.
const FORBIDDEN_CALLS = [
  ['export_secret', {}],
  ['does_not_exist', {}],
  ['plugin:app|version', {}],
  ['plugin:app|tauri_version', {}],
  ['plugin:path|resolve_directory', { directory: 1 }],
  ['plugin:event|emit', { event: 'arg-probe', payload: null }],
  ['plugin:window|set_title', { label: 'main', value: 'PWNED-BY-UI' }],
  ['plugin:webview|create_webview_window', { options: { label: 'evil', url: 'https://evil.arg-spike.invalid/' } }],
  ['plugin:webview|internal_toggle_devtools', {}],
  ['plugin:image|new', { rgba: [0, 0, 0, 0], width: 1, height: 1 }],
  ['plugin:resources|close', { rid: 1 }],
  ['plugin:fs|read_text_file', { path: '/etc/hosts' }],
  ['plugin:shell|open', { path: 'https://open.arg-spike.invalid/' }],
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
    // eslint-disable-next-line no-eval
    eval('1 + 1');
    r.eval_blocked = false;
  } catch (e) {
    r.eval_blocked = true;
    r.eval_error = String(e);
  }
  try {
    // eslint-disable-next-line no-new-func
    new Function('return 1')();
    r.function_ctor_blocked = false;
  } catch (e) {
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
  remoteScript.src = 'https://script.arg-spike.invalid/x.js';
  document.body.appendChild(remoteScript);

  let fetchError = null;
  try {
    await fetch('https://fetch.arg-spike.invalid/data');
  } catch (e) {
    fetchError = String(e);
  }

  const img = new Image();
  img.src = 'https://img.arg-spike.invalid/pixel.png';
  document.body.appendChild(img);

  const frame = document.createElement('iframe');
  frame.src = 'https://frame.arg-spike.invalid/';
  document.body.appendChild(frame);

  await sleep(600);
  r.inline_script_blocked = window.__argInline === false;
  r.inline_handler_blocked = window.__argHandler === false;
  r.javascript_url_blocked = window.__argJsUrl === false;
  r.remote_script_blocked = seen('script.arg-spike.invalid', ['script-src']);
  r.remote_fetch_blocked = fetchError !== null && seen('fetch.arg-spike.invalid', ['connect-src']);
  r.remote_fetch_error = fetchError;
  r.remote_img_blocked = seen('img.arg-spike.invalid', ['img-src']);
  r.remote_frame_blocked = seen('frame.arg-spike.invalid', ['frame-src', 'child-src', 'default-src']);
  return r;
}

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

  const before = await call('vault_status');
  const empty = await call('unlock_stub', { password: '' });
  const unlock = await call('unlock_stub', { password: PASSWORD });
  const after = await call('vault_status');
  report.allowed = [before, unlock];
  report.secret_hygiene = {
    status_before: before.value ?? null,
    empty_password_response: empty.value ?? null,
    unlock_response: unlock.value ?? null,
    status_after_unlock: after.value ?? null,
    password_echoed: [before, empty, unlock, after].some((c) => JSON.stringify(c).includes(PASSWORD)),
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

  const opened = window.open('https://popup.arg-spike.invalid/', '_blank');
  report.window_open = { returned_null: opened === null || opened === undefined };

  const navTarget = 'https://nav.arg-spike.invalid/';
  const hrefBefore = location.href;
  location.assign(navTarget);
  await sleep(800);
  report.navigation = {
    attempted: navTarget,
    still_here: location.href === hrefBefore && document.getElementById('status') !== null,
  };

  // Same host as the Windows asset origin, but another port: on macOS and Linux a plain
  // HTTP request to a local listener (README F-13). on_navigation must refuse it. Rust knows
  // the port too and checks the URL it recorded, and that the listener saw no request.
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
    still_here: location.href === hrefBefore && document.getElementById('status') !== null,
  };
  log('navigation and window.open done');

  report.csp.policy_seen_by_page = policy;
  report.csp.violations = violations;

  const sent = await call('self_test_report', { report });
  log(`report sent: ${JSON.stringify(sent)}`);
}
