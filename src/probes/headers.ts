// vet – Security headers probe (ASVS V9.1.x)

import type { ProbeResult, ScanConfig } from '../types.ts';
import { safeFetch } from '../utils.ts';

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
  try {
  const results: ProbeResult[] = [];
  const timeout = config.timeout ?? 10_000;

  for (const endpoint of endpoints) {
    const t0 = performance.now();
    const res = await safeFetch(endpoint, { method: 'GET', timeout });

    if (!res) {
      const duration_ms = Math.round(performance.now() - t0);
      results.push({
        id: 'V9.1.1',
        category: 'security_headers',
        name: 'Endpoint unreachable',
        status: 'skip',
        evidence: 'Endpoint unreachable',
        endpoint,
        duration_ms,
      });
      continue;
    }

    const headers = res.headers;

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
      const xfoOk = upper === 'DENY' || upper === 'SAMEORIGIN';

      // CSP frame-ancestors can substitute for X-Frame-Options
      let cspFrameAncestors: string | null = null;
      const cspVal = headers.get('content-security-policy');
      if (cspVal) {
        const faDirective = cspVal
          .split(';')
          .map(d => d.trim())
          .find(d => d.toLowerCase().startsWith('frame-ancestors'));
        if (faDirective) {
          cspFrameAncestors = faDirective;
        }
      }
      const cspCovers =
        !!cspFrameAncestors &&
        (/frame-ancestors\s+'none'/i.test(cspFrameAncestors) ||
         /frame-ancestors\s+'self'/i.test(cspFrameAncestors));

      let v913status: ProbeResult['status'];
      let v913evidence: string;
      let v913remediation: string | undefined;

      if (xfoOk) {
        v913status = 'pass';
        v913evidence = val!;
      } else if (cspCovers) {
        v913status = 'pass';
        v913evidence = `X-Frame-Options missing but CSP covers framing: ${cspFrameAncestors}`;
      } else {
        v913status = 'fail';
        v913evidence = val ?? 'Header missing';
        v913remediation = 'Set X-Frame-Options to DENY or SAMEORIGIN, or use CSP frame-ancestors.';
      }

      results.push({
        id: 'V9.1.3',
        category: 'security_headers',
        name: 'X-Frame-Options',
        status: v913status,
        evidence: v913evidence,
        remediation: v913remediation,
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
        const hasUnsafeEval = val.includes("'unsafe-eval'");
        // Only flag unsafe-inline in script-src or default-src, not style-src
        const directives = val.split(';').map(d => d.trim());
        const hasUnsafeInlineInScript = directives.some(d => {
          const lower = d.toLowerCase();
          return (lower.startsWith('script-src') || lower.startsWith('default-src')) &&
            lower.includes("'unsafe-inline'");
        });
        const isApiRoute = /\/api\//.test(endpoint);

        // unsafe-eval is always a fail; unsafe-inline in script-src is fail on API routes, warn otherwise
        let status: 'pass' | 'fail' | 'warn' = 'pass';
        let remediation: string | undefined;
        if (hasUnsafeEval || (hasUnsafeInlineInScript && isApiRoute)) {
          status = 'fail';
          remediation = hasUnsafeEval
            ? "Remove 'unsafe-eval' from Content-Security-Policy."
            : "Remove 'unsafe-inline' from script-src / default-src in Content-Security-Policy on API routes.";
        } else if (hasUnsafeInlineInScript) {
          status = 'warn';
          remediation =
            "Consider removing 'unsafe-inline' from script-src and using nonces or hashes instead.";
        }

        results.push({
          id: 'V9.1.4',
          category: 'security_headers',
          name: 'Content-Security-Policy present',
          status,
          evidence: val,
          remediation,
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

    // ── V9.1.6  Permissions-Policy restricts sensitive features ────────
    {
      const val = headers.get('permissions-policy');
      if (!val) {
        results.push({
          id: 'V9.1.6',
          category: 'security_headers',
          name: 'Permissions-Policy restricts sensitive features',
          status: 'fail',
          evidence: 'Header missing',
          remediation:
            'Add a Permissions-Policy header that restricts camera, microphone, and geolocation.',
          endpoint,
          duration_ms,
        });
      } else {
        const lower = val.toLowerCase();
        const restrictsCamera = /camera\s*=\s*\(\s*\)/.test(lower);
        const restrictsMicrophone = /microphone\s*=\s*\(\s*\)/.test(lower);
        const restrictsGeolocation = /geolocation\s*=\s*\(\s*\)/.test(lower);
        const allRestricted = restrictsCamera && restrictsMicrophone && restrictsGeolocation;

        const missing: string[] = [];
        if (!restrictsCamera) missing.push('camera');
        if (!restrictsMicrophone) missing.push('microphone');
        if (!restrictsGeolocation) missing.push('geolocation');

        results.push({
          id: 'V9.1.6',
          category: 'security_headers',
          name: 'Permissions-Policy restricts sensitive features',
          status: allRestricted ? 'pass' : 'warn',
          evidence: val,
          remediation: allRestricted
            ? undefined
            : `Permissions-Policy should restrict ${missing.join(', ')} — e.g. camera=(), microphone=(), geolocation=().`,
          endpoint,
          duration_ms,
        });
      }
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
  } catch (err) {
    return [{
      id: 'V9.1.0',
      category: 'security_headers',
      name: 'Security headers probe error',
      status: 'skip',
      evidence: err instanceof Error ? err.message : String(err),
      endpoint: endpoints[0] ?? config.target,
    }];
  }
}
