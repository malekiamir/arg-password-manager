// Arg spike UI. Static, bundled, no dependencies. It talks to the Rust core only through
// window.__TAURI_INTERNALS__.invoke (injected by Tauri; window.__TAURI__ is not injected).
const ipc = window.__TAURI_INTERNALS__;
const $ = (id) => document.getElementById(id);

async function refreshStatus() {
  try {
    const s = await ipc.invoke('vault_status');
    $('status').textContent = `Vault: ${s.locked ? 'locked' : 'unlocked'}`;
  } catch (e) {
    $('status').textContent = `Vault: error (${e})`;
  }
}

async function onSubmit(event) {
  event.preventDefault();
  const field = $('password');
  const password = field.value;
  // The field is cleared at once. The JS string itself cannot be wiped (README, zeroize section).
  field.value = '';
  try {
    const r = await ipc.invoke('unlock_stub', { password });
    $('log').textContent = `unlock_stub -> ${JSON.stringify(r)}`;
  } catch (e) {
    $('log').textContent = `unlock_stub failed: ${e}`;
  }
  await refreshStatus();
}

async function start() {
  $('unlock-form').addEventListener('submit', onSubmit);
  const log = (line) => { $('log').textContent += `${line}\n`; };
  // The self-test, chosen by Rust through the URL fragment, with a parameter:
  // #self-test&loopback-port=<port>. It makes its own status calls.
  if (location.hash.split('&')[0] === '#self-test') {
    const { runSelfTest } = await import('./selftest.js');
    await runSelfTest(log);
    return;
  }
  await refreshStatus();
}

start();
