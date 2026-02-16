// vet – TLS/SSL probe (ASVS V9.3.x)

import type { ProbeResult, ScanConfig } from '../types.ts';
import { safeFetch, safeFetchDetailed } from '../utils.ts';

const MIXED_CONTENT_RE = /(?:src|href|action)=["']http:\/\//gi;
const MIN_HSTS_MAX_AGE = 31_536_000; // 1 year in seconds

/** Run all V9.3.x TLS/SSL checks against the target host. */
export async function probeTls(
  config: ScanConfig,
  endpoints: string[],
): Promise<ProbeResult[]> {
  try {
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

  const rootUrl = `${url.protocol}//${url.host}`;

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
      : `https://${url.host}`;

    const certResult = await safeFetchDetailed(httpsUrl, { method: 'HEAD', timeout });

    if (certResult.response) {
      results.push({
        id: 'V9.3.2',
        category: 'tls_ssl',
        name: 'TLS certificate valid',
        status: 'pass',
        evidence: 'Certificate valid (TLS handshake succeeded)',
        endpoint: httpsUrl,
        duration_ms: Math.round(performance.now() - t0),
      });
    } else {
      const isCertError =
        /cert|ssl|tls|self.signed|unable to verify|expired/i.test(certResult.error);
      results.push({
        id: 'V9.3.2',
        category: 'tls_ssl',
        name: 'TLS certificate valid',
        status: isCertError ? 'fail' : 'skip',
        evidence: certResult.error,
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
      : `https://${url.host}`;

    const hstsRes = await safeFetch(httpsUrl, { method: 'HEAD', timeout });

    if (!hstsRes) {
      results.push({
        id: 'V9.3.3',
        category: 'tls_ssl',
        name: 'HSTS enforced',
        status: 'skip',
        evidence: 'Endpoint unreachable',
        endpoint: httpsUrl,
        duration_ms: Math.round(performance.now() - t0),
      });
    } else {
      const hsts = hstsRes.headers.get('strict-transport-security');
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
      const mixedRes = await safeFetch(rootUrl, { method: 'GET', timeout });

      if (!mixedRes) {
        results.push({
          id: 'V9.3.4',
          category: 'tls_ssl',
          name: 'No mixed content indicators',
          status: 'skip',
          evidence: 'Endpoint unreachable',
          endpoint: rootUrl,
          duration_ms: Math.round(performance.now() - t0),
        });
      } else {
        const contentType = mixedRes.headers.get('content-type') ?? '';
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
          const body = await mixedRes.text();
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
      }
    }
  }

  // ── V9.3.6  TLS 1.0 rejected ─────────────────────────────────────────
  {
    const t0 = performance.now();
    if (url.protocol !== 'https:') {
      results.push({
        id: 'V9.3.6',
        category: 'tls_ssl',
        name: 'TLS 1.0 rejected',
        status: 'skip',
        evidence: 'Target is not HTTPS',
        endpoint: target,
        duration_ms: Math.round(performance.now() - t0),
      });
    } else {
      try {
        const proc = Bun.spawn(
          ['timeout', '5', 'openssl', 's_client', '-connect', `${url.hostname}:443`, '-tls1'],
          { stdin: new Blob(['']), stdout: 'pipe', stderr: 'pipe' },
        );
        const exitCode = await proc.exited;
        const stdout = await new Response(proc.stdout).text();
        const stderr = await new Response(proc.stderr).text();
        const output = stdout + stderr;
        const connected = exitCode === 0 && /CONNECTED/.test(output) && !/error|alert/i.test(output);
        results.push({
          id: 'V9.3.6',
          category: 'tls_ssl',
          name: 'TLS 1.0 rejected',
          status: connected ? 'fail' : 'pass',
          evidence: connected
            ? 'Server accepted a TLS 1.0 connection'
            : 'Server rejected TLS 1.0 connection',
          remediation: connected
            ? 'Disable TLS 1.0 on the server. Only TLS 1.2+ should be supported.'
            : undefined,
          endpoint: target,
          duration_ms: Math.round(performance.now() - t0),
        });
      } catch {
        results.push({
          id: 'V9.3.6',
          category: 'tls_ssl',
          name: 'TLS 1.0 rejected',
          status: 'skip',
          evidence: 'openssl not available or command failed',
          endpoint: target,
          duration_ms: Math.round(performance.now() - t0),
        });
      }
    }
  }

  // ── V9.3.7  TLS 1.1 rejected ─────────────────────────────────────────
  {
    const t0 = performance.now();
    if (url.protocol !== 'https:') {
      results.push({
        id: 'V9.3.7',
        category: 'tls_ssl',
        name: 'TLS 1.1 rejected',
        status: 'skip',
        evidence: 'Target is not HTTPS',
        endpoint: target,
        duration_ms: Math.round(performance.now() - t0),
      });
    } else {
      try {
        const proc = Bun.spawn(
          ['timeout', '5', 'openssl', 's_client', '-connect', `${url.hostname}:443`, '-tls1_1'],
          { stdin: new Blob(['']), stdout: 'pipe', stderr: 'pipe' },
        );
        const exitCode = await proc.exited;
        const stdout = await new Response(proc.stdout).text();
        const stderr = await new Response(proc.stderr).text();
        const output = stdout + stderr;
        const connected = exitCode === 0 && /CONNECTED/.test(output) && !/error|alert/i.test(output);
        results.push({
          id: 'V9.3.7',
          category: 'tls_ssl',
          name: 'TLS 1.1 rejected',
          status: connected ? 'fail' : 'pass',
          evidence: connected
            ? 'Server accepted a TLS 1.1 connection'
            : 'Server rejected TLS 1.1 connection',
          remediation: connected
            ? 'Disable TLS 1.1 on the server. Only TLS 1.2+ should be supported.'
            : undefined,
          endpoint: target,
          duration_ms: Math.round(performance.now() - t0),
        });
      } catch {
        results.push({
          id: 'V9.3.7',
          category: 'tls_ssl',
          name: 'TLS 1.1 rejected',
          status: 'skip',
          evidence: 'openssl not available or command failed',
          endpoint: target,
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
      const redirectResult = await safeFetchDetailed(httpUrl, { method: 'HEAD', timeout });

      if (redirectResult.response) {
        const status = redirectResult.response.status;
        const location = redirectResult.response.headers.get('location') ?? '';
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
      } else {
        // Connection refused on port 80 is actually fine — means HTTP isn't served
        const connRefused = /connect|refused|ECONNREFUSED|ENOTFOUND/i.test(redirectResult.error);
        results.push({
          id: 'V9.3.5',
          category: 'tls_ssl',
          name: 'HTTP redirects to HTTPS',
          status: connRefused ? 'pass' : 'skip',
          evidence: connRefused
            ? 'HTTP port not open (no plaintext HTTP served)'
            : redirectResult.error,
          endpoint: `http://${url.host}/`,
          duration_ms: Math.round(performance.now() - t0),
        });
      }
    }
  }

  return results;
  } catch (err) {
    return [{
      id: 'V9.3.0',
      category: 'tls_ssl',
      name: 'TLS/SSL probe error',
      status: 'skip',
      evidence: err instanceof Error ? err.message : String(err),
      endpoint: config.target,
    }];
  }
}
