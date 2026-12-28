// Entry point. The page talks to the core only through window.__TAURI_INTERNALS__.invoke;
// window.__TAURI__ is not injected (tauri.conf.json, withGlobalTauri = false).
import { render } from 'preact';
import { App } from './app';

async function start(): Promise<void> {
  const root = document.getElementById('app');
  if (!root) return;
  // --self-test: Rust opens index.html#self-test&loopback-port=<port>.
  if (location.hash.split('&')[0] === '#self-test') {
    const log = document.createElement('pre');
    log.id = 'log';
    root.appendChild(log);
    // A computed URL, so esbuild leaves the import alone and selftest.js stays its own file.
    const url = new URL('./selftest.js', import.meta.url).href;
    const mod = (await import(url)) as { runSelfTest(log: (line: string) => void): Promise<void> };
    await mod.runSelfTest((line) => {
      log.textContent += `${line}\n`;
    });
    return;
  }
  render(<App />, root);
}

void start();
