import { cspWeaknesses, parseCsp } from './csp.js';

/**
 * @typedef {'pass' | 'warn' | 'fail'} Status
 * @typedef {{ id: string, status: Status, message: string, fix?: string, penalty: number }} Finding
 */

const SIX_MONTHS = 15_552_000;

/**
 * Audits response headers. Performs no network access.
 * @param {Headers} headers
 * @param {URL} url
 * @returns {{ grade: string, score: number, findings: Finding[] }}
 */
export function audit(headers, url) {
  /** @type {Finding[]} */
  const findings = [];
  const pass = (id, message) => findings.push({ id, status: 'pass', message, penalty: 0 });
  const warn = (id, penalty, message, fix) => findings.push({ id, status: 'warn', message, fix, penalty });
  const fail = (id, penalty, message, fix) => findings.push({ id, status: 'fail', message, fix, penalty });

  if (url.protocol !== 'https:') {
    fail('transport', 40, 'The page is served over plain HTTP', 'Serve over HTTPS and redirect HTTP to it');
  } else {
    const hsts = headers.get('strict-transport-security');
    const maxAge = Number(/(?:^|;)\s*max-age\s*=\s*"?(\d+)/i.exec(hsts ?? '')?.[1] ?? 0);
    if (!hsts) {
      fail('hsts', 20, 'Strict-Transport-Security is missing', 'Strict-Transport-Security: max-age=31536000; includeSubDomains');
    } else if (maxAge < SIX_MONTHS) {
      warn('hsts', 10, `HSTS max-age is short or invalid (${maxAge}s)`, 'Use max-age=31536000');
    } else {
      pass('hsts', `HSTS is enabled (max-age=${maxAge})`);
    }
  }

  const csp = headers.get('content-security-policy');
  if (!csp) {
    const reportOnly = headers.has('content-security-policy-report-only');
    fail(
      'csp',
      25,
      reportOnly ? 'The CSP is report-only and blocks nothing' : 'Content-Security-Policy is missing',
      "Start from: default-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    );
  } else {
    const problems = cspWeaknesses(csp);
    if (problems.length) {
      warn('csp', Math.min(20, 5 * problems.length), `Weak CSP: ${problems.join('; ')}`, 'Prefer nonces or hashes over broad sources');
    } else {
      pass('csp', 'The CSP has no obvious weaknesses');
    }
  }

  // frame-ancestors is ignored in report-only policies, so only `csp` counts.
  const framing = headers.get('x-frame-options')?.trim().toLowerCase();
  if ((csp && parseCsp(csp).has('frame-ancestors')) || framing === 'deny' || framing === 'sameorigin') {
    pass('framing', 'Framing is restricted');
  } else {
    fail('framing', 10, 'Any site can frame this page (clickjacking)', "Content-Security-Policy: frame-ancestors 'none'");
  }

  if (headers.get('x-content-type-options')?.trim().toLowerCase() === 'nosniff') {
    pass('nosniff', 'MIME sniffing is disabled');
  } else {
    fail('nosniff', 10, 'X-Content-Type-Options is not nosniff', 'X-Content-Type-Options: nosniff');
  }

  const referrer = headers.get('referrer-policy');
  const referrerFix = 'Referrer-Policy: strict-origin-when-cross-origin';
  if (!referrer) warn('referrer', 5, 'Referrer-Policy is not set', referrerFix);
  else if (/unsafe-url/i.test(referrer)) fail('referrer', 10, 'unsafe-url leaks full URLs to other sites', referrerFix);
  else pass('referrer', `Referrer-Policy is ${referrer}`);

  if (headers.get('access-control-allow-origin') === '*') {
    warn('cors', 5, 'Any origin can read this response', 'Allow specific origins unless the content is public');
  }

  for (const name of ['server', 'x-powered-by']) {
    const value = headers.get(name);
    if (value && /\d/.test(value)) {
      warn('disclosure', 3, `${name} reveals a version: ${value}`, `Remove the version from ${name}`);
    }
  }

  for (const cookie of headers.getSetCookie()) {
    const [pair = '', ...attributes] = cookie.split(';');
    const name = pair.split('=')[0].trim();
    const flags = attributes.map((a) => a.trim().toLowerCase());
    const missing = [];
    if (!flags.includes('secure')) missing.push('Secure');
    if (!flags.includes('httponly')) missing.push('HttpOnly');
    if (!flags.some((f) => f.startsWith('samesite='))) missing.push('SameSite');
    // The cookie value is never reported: it may be a session token.
    if (missing.length) {
      warn('cookie', 5, `Cookie "${name}" lacks ${missing.join(', ')}`, 'Set-Cookie: ...; Secure; HttpOnly; SameSite=Lax');
    } else {
      pass('cookie', `Cookie "${name}" is protected`);
    }
  }

  const score = Math.max(0, 100 - findings.reduce((sum, f) => sum + f.penalty, 0));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';
  return { grade, score, findings };
}

/**
 * Fetches a URL, following redirects, and audits the final response.
 * @param {string} target
 * @param {{ timeoutMs?: number }} [options]
 */
export async function auditUrl(target, { timeoutMs = 10_000 } = {}) {
  const start = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(target) ? target : `https://${target}`);
  if (!['http:', 'https:'].includes(start.protocol)) throw new Error(`unsupported protocol ${start.protocol}`);
  const response = await fetch(start, {
    headers: { 'user-agent': 'headerscope/1.0' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  await response.body?.cancel();
  return { url: response.url, status: response.status, ...audit(response.headers, new URL(response.url)) };
}
