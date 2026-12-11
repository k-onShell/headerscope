import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { audit, auditUrl } from '../src/audit.js';
import { cspWeaknesses, parseCsp } from '../src/csp.js';

const https = new URL('https://example.test/');
const strong = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
};
const statusOf = (report, id) => report.findings.find((f) => f.id === id)?.status;

test('a well configured site gets full marks', () => {
  const report = audit(new Headers(strong), https);
  assert.equal(report.score, 100);
  assert.equal(report.grade, 'A');
});

test('a bare HTTP response fails', () => {
  assert.equal(audit(new Headers(), new URL('http://example.test/')).grade, 'F');
});

test('short HSTS lifetimes are flagged', () => {
  const report = audit(new Headers({ ...strong, 'strict-transport-security': 'max-age=60' }), https);
  assert.equal(statusOf(report, 'hsts'), 'warn');
});

test('the first duplicate CSP directive wins', () => {
  assert.deepEqual(parseCsp("script-src 'self'; script-src *").get('script-src'), ["'self'"]);
});

test('CSP weaknesses', () => {
  const rest = "base-uri 'none'; object-src 'none'";
  assert.match(cspWeaknesses(`script-src 'unsafe-inline'; ${rest}`).join(), /unsafe-inline/);
  assert.deepEqual(cspWeaknesses(`script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic' https:; ${rest}`), []);
  assert.match(cspWeaknesses("img-src 'self'").join(), /no script-src/);
});

test('cookies are checked one by one and values stay private', () => {
  const headers = new Headers(strong);
  headers.append('set-cookie', 'sid=topsecret; Secure; HttpOnly; SameSite=Lax');
  headers.append('set-cookie', 'lang=topsecret; Expires=Wed, 21 Oct 2037 07:28:00 GMT');
  const report = audit(headers, https);
  assert.deepEqual(report.findings.filter((f) => f.id === 'cookie').map((f) => f.status), ['pass', 'warn']);
  assert.ok(!JSON.stringify(report).includes('topsecret'));
});

test('auditUrl follows redirects and reports the final URL', async () => {
  const server = createServer((request, response) => {
    if (request.url === '/') response.writeHead(302, { location: '/home' }).end();
    else response.writeHead(200, { 'x-content-type-options': 'nosniff' }).end('ok');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const report = await auditUrl(`http://127.0.0.1:${server.address().port}/`);
    assert.match(report.url, /\/home$/);
    assert.equal(statusOf(report, 'nosniff'), 'pass');
  } finally {
    server.close();
    server.closeAllConnections();
  }
});

test('unsupported protocols are rejected', async () => {
  await assert.rejects(auditUrl('file:///etc/passwd'), /unsupported protocol/);
});
