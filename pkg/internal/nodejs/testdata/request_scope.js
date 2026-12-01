// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Run by TestAgentRequestScope: loads ./agent.js with traces enabled and
// prints the /dev/null/obi/<fd1><fd2> reports it makes for a call inside a
// request, a call after its response (the next request already in flight on
// the same keep-alive connection) and a background call.
const fs = require('fs');
const http = require('http');
const reports = [];

fs.existsSync = (p) => { if (String(p).startsWith('/dev/null/obi/')) reports.push(String(p).slice(14)); return false; };
require('./agent.js');

const up = http.createServer((req, res) => res.end('ok')).listen(0);
const upPort = () => up.address().port;
const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
const call = () => new Promise((r) => http.get({ port: upPort(), agent }, (res) => { res.resume(); res.on('end', r); }));
const mark = (label) => reports.push('--' + label);

const srv = http.createServer(async (req, res) => {
  if (req.url === '/inside') { mark('inside'); await call(); res.end('a'); return; }
  if (req.url === '/fire') {
    res.on('finish', () => setTimeout(async () => { mark('after-response'); await call(); }, 50));
    res.end('b'); return;
  }
  res.end('c');
}).listen(0, async () => {
  const port = srv.address().port;
  const client = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const get = (path) => new Promise((r) => http.get({ port, path, agent: client }, (res) => { res.resume(); res.on('end', r); }));
  await get('/inside');
  await get('/fire');
  await get('/other');          // next request on the same connection, while the fire timer waits
  await new Promise((r) => setTimeout(r, 150));
  mark('background'); await call();
  console.log(reports.join('\n'));
  process.exit(0);
});
