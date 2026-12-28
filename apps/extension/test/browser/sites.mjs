// Web sites on this computer under made-up names, over https with a certificate that only the
// test's browser accepts.

import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { join } from 'node:path';

/**
 * `pages`: the body for each `host/path`, or `{ body, headers }`. Every page counts what happens to
 * its fields, in `window.events`. The path `/never` gets no answer.
 */
export async function serve(dir, pages) {
  const [key, cert] = [join(dir, 'key.pem'), join(dir, 'cert.pem')];
  const args = ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=test'];
  execFileSync('openssl', [...args, '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const answer = (request, response) => {
    if (request.url === '/never') return;
    const page = pages[`${request.headers.host}${request.url}`];
    const { body, headers } = typeof page === 'object' ? page : { body: page };
    response.writeHead(page ? 200 : 404, { 'content-type': 'text/html', ...headers });
    response.end(`<!doctype html><meta charset="utf-8"><title>test</title>${body ?? 'nothing'}
<script>
  window.events = [];
  for (const kind of ['focus', 'input', 'change', 'submit', 'click', 'keydown'])
    addEventListener(kind, (e) => events.push([kind, e.target?.name ?? '']), true);
</script>`);
  };
  const secure = https.createServer({ key: readFileSync(key), cert: readFileSync(cert) }, answer);
  const plain = http.createServer(answer);
  for (const s of [secure, plain]) await new Promise((r) => s.listen(0, '127.0.0.1', r));
  const spki = new X509Certificate(readFileSync(cert)).publicKey.export({
    type: 'spki',
    format: 'der',
  });
  return {
    ports: { https: secure.address().port, http: plain.address().port },
    spki: createHash('sha256').update(spki).digest('base64'),
    // Every name ends here: port 80 without a certificate, and any other port with one.
    rules: [
      ...['*.test', '*.test.'].flatMap((name) => [
        `MAP ${name}:80 127.0.0.1:${plain.address().port}`,
        `MAP ${name} 127.0.0.1:${secure.address().port}`,
      ]),
      'MAP * ~NOTFOUND',
    ].join(','),
    close() {
      for (const s of [secure, plain]) {
        s.close();
        s.closeAllConnections();
      }
    },
  };
}
