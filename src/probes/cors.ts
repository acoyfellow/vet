// vet – CORS validation probe (ASVS V9.4.x)

import type { ProbeResult, ScanConfig } from '../types.ts';

const REMEDIATION =
  'Configure CORS to only allow trusted origins. Never reflect arbitrary Origin headers.';

/** Run all V9.4.x CORS checks against every endpoint. */
export async function probeCors(
  config: ScanConfig,
  endpoints: string[],
): Promise<ProbeResult[]> {
  const results: ProbeResult[] = [];
  const timeout = config.timeout ?? 10_000;

  for (const endpoint of endpoints) {
    // ── Fetch with evil origin ──────────────────────────────────────
    let evilHeaders: Headers | null = null;
    let evilDuration: number;
    {
      const t0 = performance.now();
      try {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), timeout);
        const res = await fetch(endpoint, {
          method: 'GET',
          headers: { Origin: 'https://evil.com' },
          signal: ac.signal,
        });
        clearTimeout(timer);
        evilHeaders = res.headers;
      } catch {
        // skip this endpoint entirely on network error
      }
      evilDuration = Math.round(performance.now() - t0);
    }

    if (!evilHeaders) {
      results.push({
        id: 'V9.4.1',
        category: 'cors',
        name: 'Evil origin not reflected',
        status: 'skip',
        evidence: 'Endpoint unreachable',
        endpoint,
        duration_ms: evilDuration,
      });
      continue;
    }

    const acao = evilHeaders.get('access-control-allow-origin');

    // ── V9.4.1  Evil origin not reflected ───────────────────────────
    {
      let status: ProbeResult['status'];
      let evidence: string;

      if (acao === 'https://evil.com') {
        status = 'fail';
        evidence = `ACAO reflects evil origin: ${acao}`;
      } else if (acao === '*') {
        status = 'warn';
        evidence = `ACAO is wildcard (*). Acceptable for public APIs, risky for auth endpoints.`;
      } else {
        status = 'pass';
        evidence = acao ? `ACAO: ${acao}` : 'No ACAO header returned';
      }

      results.push({
        id: 'V9.4.1',
        category: 'cors',
        name: 'Evil origin not reflected',
        status,
        evidence,
        remediation: status === 'pass' ? undefined : REMEDIATION,
        endpoint,
        duration_ms: evilDuration,
      });
    }

    // ── V9.4.2  Null origin not allowed ─────────────────────────────
    {
      const t0 = performance.now();
      let status: ProbeResult['status'] = 'skip';
      let evidence = 'Endpoint unreachable';

      try {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), timeout);
        const res = await fetch(endpoint, {
          method: 'GET',
          headers: { Origin: 'null' },
          signal: ac.signal,
        });
        clearTimeout(timer);

        const nullAcao = res.headers.get('access-control-allow-origin');
        if (nullAcao === 'null') {
          status = 'fail';
          evidence = 'ACAO reflects null origin: null';
        } else {
          status = 'pass';
          evidence = nullAcao
            ? `ACAO: ${nullAcao} (null not reflected)`
            : 'No ACAO header returned';
        }
      } catch {
        // keep skip status
      }

      const duration_ms = Math.round(performance.now() - t0);
      results.push({
        id: 'V9.4.2',
        category: 'cors',
        name: 'Null origin not allowed',
        status,
        evidence,
        remediation: status === 'fail' ? REMEDIATION : undefined,
        endpoint,
        duration_ms,
      });
    }

    // ── V9.4.3  Credentials not allowed with wildcard ───────────────
    {
      const acac = evilHeaders.get('access-control-allow-credentials');
      let status: ProbeResult['status'];
      let evidence: string;

      if (acao === '*' && acac?.toLowerCase() === 'true') {
        status = 'fail';
        evidence =
          'ACAO is wildcard (*) with Access-Control-Allow-Credentials: true. Browsers block this, but it indicates misconfiguration.';
      } else {
        status = 'pass';
        const parts: string[] = [];
        parts.push(`ACAO: ${acao ?? '(absent)'}`);
        parts.push(`ACAC: ${acac ?? '(absent)'}`);
        evidence = parts.join('; ');
      }

      results.push({
        id: 'V9.4.3',
        category: 'cors',
        name: 'Credentials not allowed with wildcard',
        status,
        evidence,
        remediation: status === 'fail' ? REMEDIATION : undefined,
        endpoint,
        duration_ms: evilDuration,
      });
    }

    // ── V9.4.4  CORS preflight validates methods ────────────────────
    {
      const t0 = performance.now();
      let status: ProbeResult['status'] = 'skip';
      let evidence = 'Endpoint unreachable';

      try {
        const ac = new AbortController();
        const timer = setTimeout(() => ac.abort(), timeout);
        const res = await fetch(endpoint, {
          method: 'OPTIONS',
          headers: {
            Origin: 'https://evil.com',
            'Access-Control-Request-Method': 'DELETE',
          },
          signal: ac.signal,
        });
        clearTimeout(timer);

        const acam = res.headers.get('access-control-allow-methods');
        const preflightAcao = res.headers.get('access-control-allow-origin');

        if (!acam && !preflightAcao) {
          status = 'pass';
          evidence = 'No CORS headers on preflight response (CORS not enabled).';
        } else if (acam && /\bDELETE\b/i.test(acam)) {
          status = 'warn';
          evidence = `Preflight allows DELETE from evil origin. ACAM: ${acam}`;
        } else {
          status = 'pass';
          evidence = acam
            ? `ACAM: ${acam} (DELETE not allowed)`
            : `ACAO present (${preflightAcao}) but no ACAM header`;
        }
      } catch {
        // keep skip status
      }

      const duration_ms = Math.round(performance.now() - t0);
      results.push({
        id: 'V9.4.4',
        category: 'cors',
        name: 'CORS preflight validates methods',
        status,
        evidence,
        remediation: status === 'warn' ? REMEDIATION : undefined,
        endpoint,
        duration_ms,
      });
    }
  }

  return results;
}
