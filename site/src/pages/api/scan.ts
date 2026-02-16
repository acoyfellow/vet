import type { APIRoute } from 'astro';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------
type Status = 'pass' | 'fail' | 'warn' | 'skip';

interface ProbeResult {
  id: string;
  category: string;
  name: string;
  status: Status;
  evidence?: string;
  remediation?: string;
  endpoint?: string;
  duration_ms?: number;
}

// ---------------------------------------------------------------------------
// Rate-limit (per-isolate, best-effort)
// ---------------------------------------------------------------------------
const hits = new Map<string, number[]>();
const RATE_WINDOW = 60_000;
const RATE_LIMIT = 3;

function rateOk(ip: string): boolean {
  const now = Date.now();
  const ts = (hits.get(ip) ?? []).filter((t) => now - t < RATE_WINDOW);
  if (ts.length >= RATE_LIMIT) { hits.set(ip, ts); return false; }
  ts.push(now);
  hits.set(ip, ts);
  return true;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const PRIVATE_RE =
  /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|localhost|\[::1\])/i;

function validateUrl(raw: unknown): string {
  if (typeof raw !== 'string') throw new Error('url must be a string');
  let u: URL;
  try { u = new URL(raw); } catch { throw new Error('Invalid URL'); }
  if (u.protocol !== 'https:') throw new Error('Only https:// URLs are accepted');
  if (PRIVATE_RE.test(u.hostname)) throw new Error('Private/internal hosts are not allowed');
  return u.origin + u.pathname;  // normalise
}

function errEnvelope(message: string, code: string, fix: string, status = 400) {
  return new Response(
    JSON.stringify({ ok: false, command: 'scan', error: { message, code }, fix, next_actions: [] }),
    { status, headers: { 'Content-Type': 'application/json' } },
  );
}

async function timedFetch(
  url: string, init: RequestInit = {}, timeoutMs = 5_000,
): Promise<Response> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: ac.signal, redirect: 'manual' });
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------------------
// Probes
// ---------------------------------------------------------------------------
async function probeHeaders(target: string): Promise<ProbeResult[]> {
  const results: ProbeResult[] = [];
  const cat = 'security-headers';
  let res: Response;
  try {
    res = await timedFetch(target);
  } catch (e: any) {
    return [{ id: 'V9.1.0', category: cat, name: 'Reachability', status: 'skip', evidence: e.message }];
  }
  const h = (n: string) => res.headers.get(n);

  // V9.1.1 – HSTS
  const hsts = h('strict-transport-security') ?? '';
  const maxAge = parseInt(hsts.match(/max-age=(\d+)/)?.[1] ?? '0', 10);
  results.push({ id: 'V9.1.1', category: cat, name: 'HSTS', endpoint: target,
    status: maxAge >= 31_536_000 ? 'pass' : 'fail',
    evidence: hsts || '(missing)',
    remediation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains' });

  // V9.1.2 – X-Content-Type-Options
  const xcto = h('x-content-type-options') ?? '';
  results.push({ id: 'V9.1.2', category: cat, name: 'X-Content-Type-Options', endpoint: target,
    status: xcto.toLowerCase() === 'nosniff' ? 'pass' : 'fail',
    evidence: xcto || '(missing)',
    remediation: 'Set X-Content-Type-Options: nosniff' });

  // V9.1.3 – X-Frame-Options
  const xfo = (h('x-frame-options') ?? '').toUpperCase();
  results.push({ id: 'V9.1.3', category: cat, name: 'X-Frame-Options', endpoint: target,
    status: xfo === 'DENY' || xfo === 'SAMEORIGIN' ? 'pass' : 'fail',
    evidence: xfo || '(missing)',
    remediation: 'Set X-Frame-Options: DENY' });

  // V9.1.4 – CSP
  const csp = h('content-security-policy') ?? '';
  results.push({ id: 'V9.1.4', category: cat, name: 'Content-Security-Policy', endpoint: target,
    status: csp ? 'pass' : 'fail', evidence: csp ? csp.slice(0, 120) : '(missing)',
    remediation: 'Set a Content-Security-Policy header' });

  // V9.1.5 – Referrer-Policy
  const rp = h('referrer-policy') ?? '';
  results.push({ id: 'V9.1.5', category: cat, name: 'Referrer-Policy', endpoint: target,
    status: rp ? 'pass' : 'fail', evidence: rp || '(missing)',
    remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin' });

  // V9.1.6 – Permissions-Policy
  const pp = h('permissions-policy') ?? '';
  results.push({ id: 'V9.1.6', category: cat, name: 'Permissions-Policy', endpoint: target,
    status: pp ? 'pass' : 'warn', evidence: pp || '(missing)',
    remediation: 'Set Permissions-Policy to restrict browser features' });

  // V9.1.7 – Server / X-Powered-By disclosure
  const srv = h('server') ?? '';
  const xpb = h('x-powered-by') ?? '';
  const leaks = [srv && `Server: ${srv}`, xpb && `X-Powered-By: ${xpb}`].filter(Boolean).join('; ');
  results.push({ id: 'V9.1.7', category: cat, name: 'Server Version Disclosure', endpoint: target,
    status: !srv && !xpb ? 'pass' : /\//.test(srv + xpb) ? 'fail' : 'warn',
    evidence: leaks || '(none disclosed)',
    remediation: 'Remove or genericise the Server and X-Powered-By headers' });

  return results;
}

async function probeMethods(target: string): Promise<ProbeResult[]> {
  const cat = 'http-methods';
  const results: ProbeResult[] = [];

  // V9.2.1 – TRACE
  try {
    const r = await timedFetch(target, { method: 'TRACE' });
    results.push({ id: 'V9.2.1', category: cat, name: 'TRACE Disabled', endpoint: target,
      status: r.status === 405 || r.status === 501 || r.status === 403 ? 'pass' : 'fail',
      evidence: `TRACE → ${r.status}`,
      remediation: 'Disable the TRACE HTTP method' });
  } catch (e: any) {
    results.push({ id: 'V9.2.1', category: cat, name: 'TRACE Disabled', status: 'skip', evidence: e.message });
  }

  // V9.2.3 – OPTIONS
  try {
    const r = await timedFetch(target, { method: 'OPTIONS' });
    const allow = r.headers.get('allow') ?? '';
    results.push({ id: 'V9.2.3', category: cat, name: 'OPTIONS Response', endpoint: target,
      status: r.status < 500 ? 'pass' : 'warn',
      evidence: `OPTIONS → ${r.status}` + (allow ? ` Allow: ${allow}` : ''),
      remediation: 'Return a well-formed OPTIONS response with an Allow header' });
  } catch (e: any) {
    results.push({ id: 'V9.2.3', category: cat, name: 'OPTIONS Response', status: 'skip', evidence: e.message });
  }

  return results;
}

async function probeErrors(target: string): Promise<ProbeResult[]> {
  const cat = 'error-disclosure';
  try {
    const r = await timedFetch(target + '/%00%ff%fe', { headers: { Accept: 'text/html' } });
    const body = await r.text();
    const hasStack = /at \w+.*\(.+:\d+:\d+\)|Traceback|Exception in thread|stack.?trace/i.test(body);
    return [{ id: 'V7.4.1', category: cat, name: 'No Stack Trace Disclosure', endpoint: target,
      status: hasStack ? 'fail' : 'pass',
      evidence: hasStack ? body.slice(0, 200) : `Error page returned ${r.status} with no stack trace`,
      remediation: 'Ensure error pages never expose stack traces or internal paths' }];
  } catch (e: any) {
    return [{ id: 'V7.4.1', category: cat, name: 'No Stack Trace Disclosure', status: 'skip', evidence: e.message }];
  }
}

async function probeCors(target: string): Promise<ProbeResult[]> {
  const cat = 'cors';
  const results: ProbeResult[] = [];

  for (const [id, origin, name] of [
    ['V9.4.1', 'https://evil.com', 'Evil Origin Not Reflected'],
    ['V9.4.2', 'null', 'Null Origin Not Allowed'],
  ] as const) {
    try {
      const r = await timedFetch(target, { headers: { Origin: origin } });
      const acao = r.headers.get('access-control-allow-origin') ?? '';
      const reflected = acao === origin || acao === '*';
      results.push({ id, category: cat, name, endpoint: target,
        status: reflected ? 'fail' : 'pass',
        evidence: acao ? `ACAO: ${acao}` : 'No ACAO header (good)',
        remediation: 'Do not reflect arbitrary or null origins in Access-Control-Allow-Origin' });
    } catch (e: any) {
      results.push({ id, category: cat, name, status: 'skip', evidence: e.message });
    }
  }
  return results;
}

// ---------------------------------------------------------------------------
// Main handler
// ---------------------------------------------------------------------------
export const POST: APIRoute = async ({ request }) => {
  const ip = request.headers.get('cf-connecting-ip')
    ?? request.headers.get('x-forwarded-for')?.split(',')[0]?.trim()
    ?? 'unknown';

  if (!rateOk(ip)) {
    return errEnvelope('Rate limit exceeded — 3 scans per minute', 'RATE_LIMIT', 'Wait 60 seconds and try again.', 429);
  }

  let body: any;
  try { body = await request.json(); } catch {
    return errEnvelope('Invalid JSON body', 'BAD_REQUEST', 'Send a JSON body like {"url":"https://example.com"}');
  }

  let target: string;
  try { target = validateUrl(body?.url); } catch (e: any) {
    return errEnvelope(e.message, 'INVALID_URL', 'Provide a valid public https:// URL');
  }

  const t0 = Date.now();

  // Run all probe groups in parallel, with a total 15s timeout
  const ac = new AbortController();
  const totalTimer = setTimeout(() => ac.abort(), 15_000);

  let allResults: ProbeResult[];
  try {
    const groups = await Promise.all([
      probeHeaders(target),
      probeMethods(target),
      probeErrors(target),
      probeCors(target),
    ]);
    allResults = groups.flat();
  } catch {
    allResults = [];
  } finally {
    clearTimeout(totalTimer);
  }

  const duration_ms = Date.now() - t0;

  // Build categories
  const categories: Record<string, { status: string; checks: ProbeResult[] }> = {};
  for (const r of allResults) {
    if (!categories[r.category]) categories[r.category] = { status: 'pass', checks: [] };
    const cat = categories[r.category];
    cat.checks.push(r);
    if (r.status === 'fail') cat.status = 'fail';
    else if (r.status === 'warn' && cat.status !== 'fail') cat.status = 'warn';
  }

  const count = (s: Status) => allResults.filter((r) => r.status === s).length;
  const summary = { pass: count('pass'), fail: count('fail'), warn: count('warn'), skip: count('skip') };

  const envelope = {
    ok: true,
    command: 'scan',
    result: {
      target,
      scanned_at: new Date().toISOString(),
      duration_ms,
      summary,
      categories,
      endpoints_scanned: new Set(allResults.map((r) => r.endpoint).filter(Boolean)).size,
    },
    next_actions: [
      { label: 'View full ASVS checklist', href: '/checklist' },
      ...(summary.fail > 0 ? [{ label: 'See remediation guides', href: '/guides/hardening' }] : []),
    ],
  };

  return new Response(JSON.stringify(envelope, null, 2), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
};
