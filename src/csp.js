/**
 * Parses one Content-Security-Policy value. As in browsers, the first
 * occurrence of a directive wins and later duplicates are ignored.
 * @param {string} value
 * @returns {Map<string, string[]>}
 */
export function parseCsp(value) {
  const directives = new Map();
  for (const part of value.split(';')) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name && !directives.has(name.toLowerCase())) directives.set(name.toLowerCase(), sources);
  }
  return directives;
}

/**
 * Lists weaknesses that make a policy ineffective against script injection.
 * @param {string} value
 * @returns {string[]}
 */
export function cspWeaknesses(value) {
  const csp = parseCsp(value);
  const scripts = (csp.get('script-src') ?? csp.get('default-src'))?.map((s) => s.toLowerCase());
  const problems = [];

  if (!scripts) {
    problems.push('no script-src or default-src, so scripts may load from anywhere');
  } else {
    const hasNonceOrHash = scripts.some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s));
    const strictDynamic = hasNonceOrHash && scripts.includes("'strict-dynamic'");
    // Browsers ignore 'unsafe-inline' when a nonce or hash is present.
    if (scripts.includes("'unsafe-inline'") && !hasNonceOrHash) {
      problems.push("'unsafe-inline' allows injected scripts");
    }
    if (scripts.includes("'unsafe-eval'")) problems.push("'unsafe-eval' allows eval()");
    const broad = scripts.filter((s) => ['*', 'http:', 'https:', 'data:'].includes(s));
    if (broad.length && !strictDynamic) problems.push(`overly broad script source: ${broad.join(', ')}`);
  }
  if (!csp.has('base-uri')) problems.push('base-uri is missing (it does not fall back to default-src)');
  if (!csp.has('object-src') && !csp.has('default-src')) problems.push('object-src is missing');
  return problems;
}
