// Builds ui/dist, which tauri.conf.json bundles into the binary. Two entry points: the app,
// and the self-test page logic, which main.js loads only in --self-test mode.
import { build } from 'esbuild';
import { cpSync, mkdirSync, rmSync } from 'node:fs';

const out = 'dist';
rmSync(out, { recursive: true, force: true });
mkdirSync(out);
await build({
  entryPoints: ['src/main.tsx', 'src/selftest.js'],
  outdir: out,
  bundle: true,
  format: 'esm',
  // WKWebView on macOS 13, WebView2 (evergreen), WebKitGTK 2.40 or later.
  target: ['safari16', 'chrome110'],
  jsx: 'automatic',
  jsxImportSource: 'preact',
  minify: true,
  sourcemap: false,
  logLevel: 'warning',
});
cpSync('static', out, { recursive: true });
console.log('ui/dist built');
