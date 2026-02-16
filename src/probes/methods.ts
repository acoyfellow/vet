// vet – HTTP method enforcement probe (ASVS V9.2.x)

import type { ProbeResult, ScanConfig } from '../types.ts';
import { safeFetch, bodyText } from '../utils.ts';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function isSuccess(status: number): boolean {
  return status >= 200 && status < 300;
}

function isRedirect(status: number): boolean {
  return status >= 300 && status < 400;
}

async function timedFetch(
  url: string,
  method: string,
  timeoutMs: number,
): Promise<{ status: number; headers: Headers; body: string } | null> {
  const res = await safeFetch(url, {
    method,
    // Don't follow redirects — we need the server's actual response to the method
    redirect: 'manual',
    timeout: timeoutMs,
  });
  if (!res) return null;
  const body = await bodyText(res);
  return { status: res.status, headers: res.headers, body };
}

// ---------------------------------------------------------------------------
// Individual checks
// ---------------------------------------------------------------------------

function checkTrace(
  endpoint: string,
  res: { status: number; headers: Headers } | null,
  durationMs: number,
): ProbeResult {
  if (!res) {
    return {
      id: 'V9.2.1',
      category: 'method_enforcement',
      name: 'TRACE method blocked',
      status: 'skip',
      evidence: 'Endpoint unreachable',
      remediation: 'Ensure the endpoint is accessible, then re-run the scan.',
      endpoint,
      duration_ms: durationMs,
    };
  }

  if (res.status === 405) {
    return {
      id: 'V9.2.1',
      category: 'method_enforcement',
      name: 'TRACE method blocked',
      status: 'pass',
      evidence: `HTTP ${res.status}`,
      endpoint,
      duration_ms: durationMs,
    };
  }

  if (isRedirect(res.status)) {
    return {
      id: 'V9.2.1',
      category: 'method_enforcement',
      name: 'TRACE method blocked',
      status: 'warn',
      evidence: `HTTP ${res.status}`,
      remediation:
        'The server responded with a redirect instead of 405. TRACE is not explicitly blocked — configure the server to reject it outright.',
      endpoint,
      duration_ms: durationMs,
    };
  }

  if (isSuccess(res.status)) {
    return {
      id: 'V9.2.1',
      category: 'method_enforcement',
      name: 'TRACE method blocked',
      status: 'fail',
      evidence: `HTTP ${res.status}`,
      remediation:
        'Disable the TRACE method on the server. In Nginx add "limit_except GET POST { deny all; }". In Apache use "TraceEnable Off".',
      endpoint,
      duration_ms: durationMs,
    };
  }

  // Any other non-success status (e.g. 501, 400) is acceptable
  return {
    id: 'V9.2.1',
    category: 'method_enforcement',
    name: 'TRACE method blocked',
    status: 'pass',
    evidence: `HTTP ${res.status}`,
    endpoint,
    duration_ms: durationMs,
  };
}

async function checkTrack(
  endpoint: string,
  res: { status: number; headers: Headers; body: string } | null,
  durationMs: number,
  timeoutMs: number,
): Promise<ProbeResult> {
  if (!res) {
    return {
      id: 'V9.2.2',
      category: 'method_enforcement',
      name: 'TRACK method blocked',
      status: 'skip',
      evidence: 'Endpoint unreachable',
      remediation: 'Ensure the endpoint is accessible, then re-run the scan.',
      endpoint,
      duration_ms: durationMs,
    };
  }

  if (res.status === 405) {
    return {
      id: 'V9.2.2',
      category: 'method_enforcement',
      name: 'TRACK method blocked',
      status: 'pass',
      evidence: `HTTP ${res.status}`,
      endpoint,
      duration_ms: durationMs,
    };
  }

  if (isRedirect(res.status)) {
    return {
      id: 'V9.2.2',
      category: 'method_enforcement',
      name: 'TRACK method blocked',
      status: 'warn',
      evidence: `HTTP ${res.status}`,
      remediation:
        'The server responded with a redirect instead of 405. TRACK is not explicitly blocked — configure the server to reject it outright.',
      endpoint,
      duration_ms: durationMs,
    };
  }

  if (isSuccess(res.status)) {
    const contentType = res.headers.get('content-type') ?? '';
    const isRealTrack = contentType.toLowerCase().startsWith('message/http');

    if (isRealTrack) {
      // Content-Type confirms the server genuinely supports TRACK
      return {
        id: 'V9.2.2',
        category: 'method_enforcement',
        name: 'TRACK method blocked',
        status: 'fail',
        evidence: `HTTP ${res.status}, Content-Type: ${contentType}`,
        remediation:
          'Disable the TRACK method on the server. Most modern servers do not support TRACK, but legacy IIS installations may. Ensure the verb is explicitly denied in request-filtering rules.',
        endpoint,
        duration_ms: durationMs,
      };
    }

    // 2xx but not message/http — CDNs (e.g. Cloudflare) often treat unknown
    // verbs as GET. Fetch a GET baseline and compare response bodies.
    const getRes = await timedFetch(endpoint, 'GET', timeoutMs);
    const bodiesMatch = getRes != null && getRes.body === res.body;

    if (bodiesMatch) {
      return {
        id: 'V9.2.2',
        category: 'method_enforcement',
        name: 'TRACK method blocked',
        status: 'warn',
        evidence: `HTTP ${res.status}; response body identical to GET — CDN/server likely treated TRACK as GET`,
        remediation:
          'The server returned 200 for TRACK but the response is identical to a normal GET, which usually means a CDN or reverse-proxy handled the unknown verb as GET. Consider configuring the origin or edge to reject unknown HTTP methods explicitly.',
        endpoint,
        duration_ms: durationMs,
      };
    }

    // 2xx, not message/http, but body differs from GET.
    // Check whether the body echoes back request content (like a real TRACE/TRACK would).
    const bodyLower = res.body.toLowerCase();
    const echosRequest = bodyLower.includes('track / ') || bodyLower.includes('track /');

    if (echosRequest) {
      // Server genuinely echoes the request — true TRACK behaviour
      return {
        id: 'V9.2.2',
        category: 'method_enforcement',
        name: 'TRACK method blocked',
        status: 'fail',
        evidence: `HTTP ${res.status}, Content-Type: ${contentType}; response echoes request`,
        remediation:
          'Disable the TRACK method on the server. Most modern servers do not support TRACK, but legacy IIS installations may. Ensure the verb is explicitly denied in request-filtering rules.',
        endpoint,
        duration_ms: durationMs,
      };
    }

    // 2xx but no echo — server accepted the verb but didn't act like TRACK
    return {
      id: 'V9.2.2',
      category: 'method_enforcement',
      name: 'TRACK method blocked',
      status: 'warn',
      evidence: `HTTP ${res.status}, Content-Type: ${contentType}; response does not echo request`,
      remediation:
        'The server returned 2xx for TRACK but did not echo the request body, so it is unlikely a genuine TRACK implementation. Consider rejecting unknown HTTP methods explicitly.',
      endpoint,
      duration_ms: durationMs,
    };
  }

  return {
    id: 'V9.2.2',
    category: 'method_enforcement',
    name: 'TRACK method blocked',
    status: 'pass',
    evidence: `HTTP ${res.status}`,
    endpoint,
    duration_ms: durationMs,
  };
}

function checkUnsupportedMethod(
  endpoint: string,
  res: { status: number; headers: Headers } | null,
  durationMs: number,
): ProbeResult {
  if (!res) {
    return {
      id: 'V9.2.3',
      category: 'method_enforcement',
      name: 'Unsupported methods return 405',
      status: 'skip',
      evidence: 'PROPFIND — Endpoint unreachable',
      remediation: 'Ensure the endpoint is accessible, then re-run the scan.',
      endpoint,
      duration_ms: durationMs,
    };
  }

  if (res.status === 405) {
    return {
      id: 'V9.2.3',
      category: 'method_enforcement',
      name: 'Unsupported methods return 405',
      status: 'pass',
      evidence: `PROPFIND → HTTP ${res.status}`,
      endpoint,
      duration_ms: durationMs,
    };
  }

  if (isSuccess(res.status)) {
    return {
      id: 'V9.2.3',
      category: 'method_enforcement',
      name: 'Unsupported methods return 405',
      status: 'warn',
      evidence: `PROPFIND → HTTP ${res.status}`,
      remediation:
        'Return 405 Method Not Allowed for HTTP methods that the endpoint does not support. Configure the router/framework to reject unhandled verbs explicitly.',
      endpoint,
      duration_ms: durationMs,
    };
  }

  // Non-success, non-405 (e.g. 400, 404, 501) is still acceptable
  return {
    id: 'V9.2.3',
    category: 'method_enforcement',
    name: 'Unsupported methods return 405',
    status: 'pass',
    evidence: `PROPFIND → HTTP ${res.status}`,
    endpoint,
    duration_ms: durationMs,
  };
}

function checkOptions(
  endpoint: string,
  res: { status: number; headers: Headers } | null,
  durationMs: number,
): ProbeResult {
  if (!res) {
    return {
      id: 'V9.2.4',
      category: 'method_enforcement',
      name: 'OPTIONS returns proper response',
      status: 'skip',
      evidence: 'Endpoint unreachable',
      remediation: 'Ensure the endpoint is accessible, then re-run the scan.',
      endpoint,
      duration_ms: durationMs,
    };
  }

  // 405 is fine — server explicitly rejects OPTIONS
  if (res.status === 405) {
    return {
      id: 'V9.2.4',
      category: 'method_enforcement',
      name: 'OPTIONS returns proper response',
      status: 'pass',
      evidence: `HTTP ${res.status}`,
      endpoint,
      duration_ms: durationMs,
    };
  }

  if (isSuccess(res.status)) {
    const allowMethods = res.headers.get('access-control-allow-methods');
    if (allowMethods) {
      // Valid CORS preflight response
      return {
        id: 'V9.2.4',
        category: 'method_enforcement',
        name: 'OPTIONS returns proper response',
        status: 'pass',
        evidence: `HTTP ${res.status}, Access-Control-Allow-Methods: ${allowMethods}`,
        endpoint,
        duration_ms: durationMs,
      };
    }

    // 200 but no CORS headers — ambiguous
    return {
      id: 'V9.2.4',
      category: 'method_enforcement',
      name: 'OPTIONS returns proper response',
      status: 'warn',
      evidence: `HTTP ${res.status}, no Access-Control-Allow-Methods header`,
      remediation:
        'If the endpoint supports CORS, return the Access-Control-Allow-Methods header in OPTIONS responses. Otherwise, return 405 to indicate that OPTIONS is not supported.',
      endpoint,
      duration_ms: durationMs,
    };
  }

  // Any other non-success code is acceptable
  return {
    id: 'V9.2.4',
    category: 'method_enforcement',
    name: 'OPTIONS returns proper response',
    status: 'pass',
    evidence: `HTTP ${res.status}`,
    endpoint,
    duration_ms: durationMs,
  };
}

// ---------------------------------------------------------------------------
// Main probe entry point
// ---------------------------------------------------------------------------

export async function probeMethods(
  config: ScanConfig,
  endpoints: string[],
): Promise<ProbeResult[]> {
  try {
    const timeoutMs = config.timeout ?? 10_000;
    const results: ProbeResult[] = [];

    for (const endpoint of endpoints) {
      // V9.2.1 — TRACE
      const traceStart = performance.now();
      const traceRes = await timedFetch(endpoint, 'TRACE', timeoutMs);
      const traceDuration = Math.round(performance.now() - traceStart);
      results.push(checkTrace(endpoint, traceRes, traceDuration));

      // V9.2.2 — TRACK
      const trackStart = performance.now();
      const trackRes = await timedFetch(endpoint, 'TRACK', timeoutMs);
      const trackDuration = Math.round(performance.now() - trackStart);
      results.push(await checkTrack(endpoint, trackRes, trackDuration, timeoutMs));

      // V9.2.3 — PROPFIND (WebDAV method — clearly unsupported by normal HTTP APIs)
      const propfindStart = performance.now();
      const propfindRes = await timedFetch(endpoint, 'PROPFIND', timeoutMs);
      const propfindDuration = Math.round(performance.now() - propfindStart);
      results.push(checkUnsupportedMethod(endpoint, propfindRes, propfindDuration));

      // V9.2.4 — OPTIONS
      const optionsStart = performance.now();
      const optionsRes = await timedFetch(endpoint, 'OPTIONS', timeoutMs);
      const optionsDuration = Math.round(performance.now() - optionsStart);
      results.push(checkOptions(endpoint, optionsRes, optionsDuration));
    }

    return results;
  } catch (err) {
    return [{
      id: 'V9.2.0',
      category: 'method_enforcement',
      name: 'Method enforcement probe error',
      status: 'skip',
      evidence: err instanceof Error ? err.message : String(err),
      endpoint: endpoints[0] ?? config.target,
    }];
  }
}
