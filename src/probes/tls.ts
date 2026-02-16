// vet – TLS/SSL probe (ASVS V9.3.x)

import type { ProbeResult, ScanConfig } from '../types.ts';

const MIXED_CONTENT_RE = /(?:src|href|action)=["']http:\/\//gi;
const MIN_HSTS_MAX_AGE = 31_536_000; // 1 year in seconds

/** Run all V9.3.x TLS/SSL checks against the target host. */
export async function probeTls(
  config: ScanConfig,
  endpoints: string[],
): Promise<ProbeResult[]> {
  const results: ProbeResult[] = [];
  const timeout = config.timeout ?? 10_000;
  const target = config.target;

  let url: URL;
  try {
    url = new URL(target);
  } catch {
    results.push({
      id: 'V9.3.1',
      category: 'tls_ssl',
      name: 'HTTPS enforced',
      status: 'skip',
      evidence: `Invalid target URL: ${target}`,
      endpoint: target,
    });
    return results;
  }

  const rootUrl = `${url.protocol}//${url.host}/`;

  // ── V9.3.1  HTTPS enforced ────────────────────────────────────────────
  {
    const t0 = performance.now();
    const isHttps = url.protocol === 'https:';
    results.push({
      id: 'V9.3.1',
      category: 'tls_ssl',
      name: 'HTTPS enforced',
      status: isHttps ? 'pass' : 'fail',
      evidence: `Protocol: ${url.protocol}`,
      remediation: isHttps
        ? undefined
        : 'Use https:// for all API endpoints. Never serve over plain HTTP.',
      endpoint: target,
      duration_ms: Math.round(performance.now() - t0),
    });
  }

  // ── V9.3.2  TLS certificate valid ────────────────────────────────────
  {
    const t0 = performance.now();
    const httpsUrl = url.protocol === 'https:'
      ? rootUrl
      : `https://${url.host}/`;

    try {
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), timeout);
      await fetch(httpsUrl, { method: 'HEAD', signal: ac.signal });
      clearTimeout(timer);

      results.push({
        id: 'V9.3.2',
        category: 'tls_ssl',
        name: 'TLS certificate valid',
        status: 'pass',
        evidence: 'Certificate valid (TLS handshake succeeded)',
        endpoint: httpsUrl,
        duration_ms: Math.round(performance.now() - t0),
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const isCertError =
        /cert|ssl|tls|self.signed|unable to verify|expired/i.test(message);
      results.push({
        id: 'V9.3.2',
        category: 'tls_ssl',
        name: 'TLS certificate valid',
        status: isCertError ? 'fail' : 'skip',
        evidence: message,
        remediation: isCertError
          ? 'Install a valid TLS certificate from a trusted CA. Ensure it is not expired or self-signed.'
          : undefined,
        endpoint: httpsUrl,
        duration_ms: Math.round(performance.now() - t0),
      });
    }
  }

  // ── V9.3.3  HSTS enforced ────────────────────────────────────────────
  {
    const t0 = performance.now();
    const httpsUrl = url.protocol === 'https:'
      ? rootUrl
      : `https://${url.host}/`;

    try {
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), timeout);
      const res = await fetch(httpsUrl, { method: 'HEAD', signal: ac.signal });
      clearTimeout(timer);

      const hsts = res.headers.get('strict-transport-security');
      if (!hsts) {
        results.push({
          id: 'V9.3.3',
          category: 'tls_ssl',
          name: 'HSTS enforced',
          status: 'fail',
          evidence: 'Strict-Transport-Security header missing',
          remediation:
            'Add Strict-Transport-Security header with max-age>=31536000 and includeSubDomains.',
          endpoint: httpsUrl,
          duration_ms: Math.round(performance.now() - t0),
        });
      } else {
        const match = hsts.match(/max-age=(\d+)/i);
        const maxAge = match?.[1] ? parseInt(match[1], 10) : 0;
        const ok = !!match && maxAge >= MIN_HSTS_MAX_AGE;
        results.push({
          id: 'V9.3.3',
          category: 'tls_ssl',
          name: 'HSTS enforced',
          status: ok ? 'pass' : 'fail',
          evidence: hsts,
          remediation: ok
            ? undefined
            : `Set Strict-Transport-Security max-age to at least ${MIN_HSTS_MAX_AGE} (1 year).`,
          endpoint: httpsUrl,
          duration_ms: Math.round(performance.now() - t0),
        });
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      results.push({
        id: 'V9.3.3',
        category: 'tls_ssl',
        name: 'HSTS enforced',
        status: 'skip',
        evidence: message,
        endpoint: httpsUrl,
        duration_ms: Math.round(performance.now() - t0),
      });
    }
  }

  // ── V9.3.4  No mixed content indicators ──────────────────────────────
  {
    const t0 = performance.now();

    if (url.protocol !== 'https:') {
      results.push({
        id: 'V9.3.4',
        category: 'tls_ssl',
        name: 'No mixed content indicators',
        status: 'skip',
        evidence: 'Target is not HTTPS; mixed-content check not applicable',
        endpoint: rootUrl,
        duration_ms: Math.round(performance.now() - t0),
      });
    } else {
      try {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), timeout);
        const res = await fetch(rootUrl, { method: 'GET', signal: ac.signal });
        clearTimeout(timer);

        const contentType = res.headers.get('content-type') ?? '';
        if (!contentType.includes('text/html')) {
          results.push({
            id: 'V9.3.4',
            category: 'tls_ssl',
            name: 'No mixed content indicators',
            status: 'skip',
            evidence: `Content-Type is ${contentType || '(empty)'}, not text/html`,
            endpoint: rootUrl,
            duration_ms: Math.round(performance.now() - t0),
          });
        } else {
          const body = await res.text();
          const matches = body.match(MIXED_CONTENT_RE);
          const ok = !matches || matches.length === 0;
          results.push({
            id: 'V9.3.4',
            category: 'tls_ssl',
            name: 'No mixed content indicators',
            status: ok ? 'pass' : 'fail',
            evidence: ok
              ? 'No http:// references found in src/href/action attributes'
              : `Found ${matches!.length} mixed-content reference(s): ${matches!.slice(0, 3).join(', ')}`,
            remediation: ok
              ? undefined
              : 'Replace all http:// URLs in src, href, and action attributes with https:// or protocol-relative URLs.',
            endpoint: rootUrl,
            duration_ms: Math.round(performance.now() - t0),
          });
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        results.push({
          id: 'V9.3.4',
          category: 'tls_ssl',
          name: 'No mixed content indicators',
          status: 'skip',
          evidence: message,
          endpoint: rootUrl,
          duration_ms: Math.round(performance.now() - t0),
        });
      }
    }
  }

  // ── V9.3.5  HTTP redirects to HTTPS ──────────────────────────────────
  {
    const t0 = performance.now();

    if (url.protocol !== 'https:') {
      results.push({
        id: 'V9.3.5',
        category: 'tls_ssl',
        name: 'HTTP redirects to HTTPS',
        status: 'skip',
        evidence: 'Target is already HTTP; cannot verify redirect to HTTPS',
        endpoint: target,
        duration_ms: Math.round(performance.now() - t0),
      });
    } else {
      const httpUrl = `http://${url.host}/`;

      try {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), timeout);
        const res = await fetch(httpUrl, {
          method: 'HEAD',
          redirect: 'manual',
          signal: ac.signal,
        });
        clearTimeout(timer);

        const status = res.status;
        const location = res.headers.get('location') ?? '';
        const redirectsToHttps =
          (status === 301 || status === 302 || status === 307 || status === 308) &&
          location.startsWith('https://');

        if (redirectsToHttps) {
          results.push({
            id: 'V9.3.5',
            category: 'tls_ssl',
            name: 'HTTP redirects to HTTPS',
            status: 'pass',
            evidence: `${status} → ${location}`,
            endpoint: httpUrl,
            duration_ms: Math.round(performance.now() - t0),
          });
        } else {
          results.push({
            id: 'V9.3.5',
            category: 'tls_ssl',
            name: 'HTTP redirects to HTTPS',
            status: 'warn',
            evidence: location
              ? `${status} → ${location} (not HTTPS)`
              : `HTTP responded with ${status}, no redirect to HTTPS`,
            remediation:
              'Configure the server to redirect all HTTP requests to HTTPS with a 301 redirect.',
            endpoint: httpUrl,
            duration_ms: Math.round(performance.now() - t0),
          });
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        // Connection refused on port 80 is actually fine — means HTTP isn't served
        const connRefused = /connect|refused|ECONNREFUSED|ENOTFOUND/i.test(message);
        results.push({
          id: 'V9.3.5',
          category: 'tls_ssl',
          name: 'HTTP redirects to HTTPS',
          status: connRefused ? 'pass' : 'skip',
          evidence: connRefused
            ? 'HTTP port not open (no plaintext HTTP served)'
            : message,
          endpoint: `http://${url.host}/`,
          duration_ms: Math.round(performance.now() - t0),
        });
      }
    }
  }

  return results;
}
