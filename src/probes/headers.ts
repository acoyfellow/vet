// vet – Security headers probe (ASVS V9.1.x)

import type { ProbeResult, ScanConfig } from '../types.ts';

const ALLOWED_REFERRER_POLICIES = new Set([
  'strict-origin-when-cross-origin',
  'no-referrer',
  'same-origin',
  'strict-origin',
]);

const AUTH_URL_PATTERNS = /auth|token|oauth|login/i;
const VERSION_REGEX = /\d+\.\d+/;

/** Run all V9.1.x security-header checks against every endpoint. */
export async function probeHeaders(
  config: ScanConfig,
  endpoints: string[],
): Promise<ProbeResult[]> {
  const results: ProbeResult[] = [];
  const timeout = config.timeout ?? 10_000;

  for (const endpoint of endpoints) {
    const t0 = performance.now();
    let headers: Headers;

    try {
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), timeout);
      const res = await fetch(endpoint, { method: 'GET', signal: ac.signal });
      clearTimeout(timer);
      headers = res.headers;
    } catch (err) {
      const duration_ms = Math.round(performance.now() - t0);
      const message =
        err instanceof Error ? err.message : String(err);
      results.push({
        id: 'V9.1.1',
        category: 'security_headers',
        name: 'Endpoint unreachable',
        status: 'skip',
        evidence: message,
        endpoint,
        duration_ms,
      });
      continue;
    }

    const duration_ms = Math.round(performance.now() - t0);

    // ── V9.1.1  HSTS present ───────────────────────────────────────────
    {
      const val = headers.get('strict-transport-security');
      if (!val) {
        results.push({
          id: 'V9.1.1',
          category: 'security_headers',
          name: 'HSTS present',
          status: 'fail',
          evidence: 'Header missing',
          remediation:
            'Add Strict-Transport-Security header with max-age>=31536000.',
          endpoint,
          duration_ms,
        });
      } else {
        const match = val.match(/max-age=(\d+)/i);
        const maxAge = match?.[1] ? parseInt(match[1], 10) : 0;
        const ok = maxAge >= 31_536_000;
        results.push({
          id: 'V9.1.1',
          category: 'security_headers',
          name: 'HSTS present',
          status: ok ? 'pass' : 'fail',
          evidence: val,
          remediation: ok
            ? undefined
            : 'Set Strict-Transport-Security max-age to at least 31536000.',
          endpoint,
          duration_ms,
        });
      }
    }

    // ── V9.1.2  X-Content-Type-Options ─────────────────────────────────
    {
      const val = headers.get('x-content-type-options');
      const ok = val?.toLowerCase() === 'nosniff';
      results.push({
        id: 'V9.1.2',
        category: 'security_headers',
        name: 'X-Content-Type-Options',
        status: ok ? 'pass' : 'fail',
        evidence: val ?? 'Header missing',
        remediation: ok
          ? undefined
          : 'Set X-Content-Type-Options: nosniff.',
        endpoint,
        duration_ms,
      });
    }

    // ── V9.1.3  X-Frame-Options ────────────────────────────────────────
    {
      const val = headers.get('x-frame-options');
      const upper = val?.toUpperCase();
      const ok = upper === 'DENY' || upper === 'SAMEORIGIN';
      results.push({
        id: 'V9.1.3',
        category: 'security_headers',
        name: 'X-Frame-Options',
        status: ok ? 'pass' : 'fail',
        evidence: val ?? 'Header missing',
        remediation: ok
          ? undefined
          : 'Set X-Frame-Options to DENY or SAMEORIGIN.',
        endpoint,
        duration_ms,
      });
    }

    // ── V9.1.4  Content-Security-Policy present ────────────────────────
    {
      const val = headers.get('content-security-policy');
      if (!val) {
        results.push({
          id: 'V9.1.4',
          category: 'security_headers',
          name: 'Content-Security-Policy present',
          status: 'fail',
          evidence: 'Header missing',
          remediation: 'Add a Content-Security-Policy header.',
          endpoint,
          duration_ms,
        });
      } else {
        const hasUnsafe =
          val.includes("'unsafe-inline'") || val.includes("'unsafe-eval'");
        results.push({
          id: 'V9.1.4',
          category: 'security_headers',
          name: 'Content-Security-Policy present',
          status: hasUnsafe ? 'fail' : 'pass',
          evidence: val,
          remediation: hasUnsafe
            ? "Remove 'unsafe-inline' and 'unsafe-eval' from Content-Security-Policy."
            : undefined,
          endpoint,
          duration_ms,
        });
      }
    }

    // ── V9.1.5  Referrer-Policy ────────────────────────────────────────
    {
      const val = headers.get('referrer-policy');
      const ok = !!val && ALLOWED_REFERRER_POLICIES.has(val.toLowerCase());
      results.push({
        id: 'V9.1.5',
        category: 'security_headers',
        name: 'Referrer-Policy',
        status: ok ? 'pass' : 'fail',
        evidence: val ?? 'Header missing',
        remediation: ok
          ? undefined
          : 'Set Referrer-Policy to strict-origin-when-cross-origin, no-referrer, same-origin, or strict-origin.',
        endpoint,
        duration_ms,
      });
    }

    // ── V9.1.6  Permissions-Policy present ─────────────────────────────
    {
      const val = headers.get('permissions-policy');
      const ok = !!val;
      results.push({
        id: 'V9.1.6',
        category: 'security_headers',
        name: 'Permissions-Policy present',
        status: ok ? 'pass' : 'fail',
        evidence: val ?? 'Header missing',
        remediation: ok
          ? undefined
          : 'Add a Permissions-Policy header to restrict browser features.',
        endpoint,
        duration_ms,
      });
    }

    // ── V9.1.7  No server version disclosure ───────────────────────────
    {
      const server = headers.get('server');
      const poweredBy = headers.get('x-powered-by');
      const serverLeaks = !!server && VERSION_REGEX.test(server);
      const poweredByPresent = !!poweredBy;
      const ok = !serverLeaks && !poweredByPresent;

      const parts: string[] = [];
      if (server) parts.push(`server: ${server}`);
      if (poweredBy) parts.push(`x-powered-by: ${poweredBy}`);
      const evidence =
        parts.length > 0 ? parts.join('; ') : 'No server/x-powered-by headers';

      const fixes: string[] = [];
      if (serverLeaks) fixes.push('Remove version numbers from the Server header.');
      if (poweredByPresent) fixes.push('Remove the X-Powered-By header entirely.');

      results.push({
        id: 'V9.1.7',
        category: 'security_headers',
        name: 'No server version disclosure',
        status: ok ? 'pass' : 'fail',
        evidence,
        remediation: ok ? undefined : fixes.join(' '),
        endpoint,
        duration_ms,
      });
    }

    // ── V9.1.8  Cache-Control on auth endpoints ────────────────────────
    if (AUTH_URL_PATTERNS.test(endpoint)) {
      const val = headers.get('cache-control');
      const ok = !!val && val.toLowerCase().includes('no-store');
      results.push({
        id: 'V9.1.8',
        category: 'security_headers',
        name: 'Cache-Control on auth endpoints',
        status: ok ? 'pass' : 'fail',
        evidence: val ?? 'Header missing',
        remediation: ok
          ? undefined
          : 'Set Cache-Control: no-store on authentication-related endpoints.',
        endpoint,
        duration_ms,
      });
    }
  }

  return results;
}
