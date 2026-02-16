// vet – Input validation / injection probe (ASVS V5.x)

import type { ProbeResult, ScanConfig } from '../types.ts';
import { safeFetch, bodyText } from '../utils.ts';

// ── Payloads ─────────────────────────────────────────────────────────────────

const SQL_PAYLOADS = [
  "' OR '1'='1",
  '1; DROP TABLE users--',
  "' UNION SELECT null,null--",
  "1' AND '1'='1",
];

const XSS_PAYLOADS = [
  '<script>alert(1)</script>',
  '"><img onerror=alert(1) src=x>',
  'javascript:alert(1)',
];

const PATH_TRAVERSAL_PAYLOADS = [
  '../../etc/passwd',
  '..%2F..%2Fetc%2Fpasswd',
  '....//....//etc/passwd',
  '..\\..\\windows\\system32\\drivers\\etc\\hosts',
  '..%5C..%5Cwindows%5Csystem32',
];

const NULL_BYTE_PAYLOADS = [
  'test\x00value',
  'admin\x00',
  'file.txt\x00.jpg',
];

// ── Detection patterns ───────────────────────────────────────────────────────

const SQL_ERROR_PATTERNS = [
  /SQL syntax/i,
  /SQL error/i,
  /unclosed quotation mark after the character string/i,
  /quoted string not properly terminated/i,
  /mysql_fetch/i,
  /MySqlException/i,
  /You have an error in your SQL/i,
  /syntax error at or near/i,
  /unterminated string literal/i,
  /ORA-\d{4,}/,
  /SQLSTATE\[/,
  /SQLite3::query/i,
  /SQLiteException/i,
  /pg_query/i,
  /PSQLException/i,
  /unexpected end of SQL/i,
  /ODBC SQL Server Driver/i,
  /Microsoft OLE DB Provider/i,
  /supplied argument is not a valid MySQL/i,
];

const FILE_CONTENT_PATTERNS = [
  /root:/,
  /\/bin\/bash/,
  /\/bin\/sh/,
  /\[boot loader\]/i,
  /\[operating systems\]/i,
  /127\.0\.0\.1\s+localhost/,  // Windows hosts file
  /\[fonts\]/i,               // Windows win.ini
];

// ── Helpers ──────────────────────────────────────────────────────────────────

function truncate(s: string, max = 200): string {
  return s.length > max ? s.slice(0, max) + '…' : s;
}

function matchesAny(body: string, patterns: RegExp[]): RegExp | undefined {
  return patterns.find((p) => p.test(body));
}



// ── SQL Injection (V5.3.4) ───────────────────────────────────────────────────

async function probeSqlInjection(
  endpoint: string,
  timeout: number,
): Promise<ProbeResult> {
  const t0 = performance.now();
  let foundEvidence: string | undefined;
  let anyResponse = false;

  for (const payload of SQL_PAYLOADS) {
    // GET with query param
    const getUrl = `${endpoint}${endpoint.includes('?') ? '&' : '?'}id=${encodeURIComponent(payload)}`;
    const getRes = await safeFetch(getUrl, { method: 'GET', timeout });
    if (getRes) {
      anyResponse = true;
      const text = await bodyText(getRes);
      const match = matchesAny(text, SQL_ERROR_PATTERNS);
      if (match) {
        foundEvidence = `GET ?id=${payload} → ${getRes.status}: matched ${match}`;
        break;
      }
    }

    // POST with JSON body
    const postRes = await safeFetch(
      endpoint,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ input: payload }),
        timeout,
      },
    );
    if (postRes) {
      anyResponse = true;
      const text = await bodyText(postRes);
      const match = matchesAny(text, SQL_ERROR_PATTERNS);
      if (match) {
        foundEvidence = `POST {"input":"${payload}"} → ${postRes.status}: matched ${match}`;
        break;
      }
    }
  }

  const duration_ms = Math.round(performance.now() - t0);

  if (foundEvidence) {
    return {
      id: 'V5.3.4',
      category: 'input_validation',
      name: 'SQL injection protection',
      status: 'fail',
      evidence: truncate(foundEvidence),
      remediation:
        'Use parameterised queries or prepared statements. Never interpolate user input into SQL strings. Enable an ORM or query builder with automatic escaping.',
      endpoint,
      duration_ms,
    };
  }

  if (!anyResponse) {
    return {
      id: 'V5.3.4',
      category: 'input_validation',
      name: 'SQL injection protection',
      status: 'skip',
      evidence: 'Endpoint unreachable — no responses received',
      endpoint,
      duration_ms,
    };
  }

  return {
    id: 'V5.3.4',
    category: 'input_validation',
    name: 'SQL injection protection',
    status: 'pass',
    evidence: 'No SQL error patterns leaked for any payload',
    endpoint,
    duration_ms,
  };
}

// ── XSS (V5.3.3) ────────────────────────────────────────────────────────────

async function probeXss(
  endpoint: string,
  timeout: number,
): Promise<ProbeResult> {
  const t0 = performance.now();
  let foundEvidence: string | undefined;
  let anyResponse = false;

  for (const payload of XSS_PAYLOADS) {
    const getUrl = `${endpoint}${endpoint.includes('?') ? '&' : '?'}q=${encodeURIComponent(payload)}`;
    const res = await safeFetch(getUrl, { method: 'GET', timeout });
    if (!res) continue;
    anyResponse = true;

    const ct = res.headers.get('content-type') ?? '';
    if (!ct.includes('text/html')) continue;

    const text = await bodyText(res);
    if (text.includes(payload)) {
      foundEvidence = `GET ?q=${payload} → reflected unescaped in ${res.status} HTML response`;
      break;
    }
  }

  const duration_ms = Math.round(performance.now() - t0);

  if (foundEvidence) {
    return {
      id: 'V5.3.3',
      category: 'input_validation',
      name: 'XSS protection (reflected)',
      status: 'fail',
      evidence: truncate(foundEvidence),
      remediation:
        'HTML-encode all user-supplied values before rendering in HTML responses. Use a templating engine with auto-escaping. Set Content-Security-Policy to block inline scripts.',
      endpoint,
      duration_ms,
    };
  }

  if (!anyResponse) {
    return {
      id: 'V5.3.3',
      category: 'input_validation',
      name: 'XSS protection (reflected)',
      status: 'skip',
      evidence: 'Endpoint unreachable — no responses received',
      endpoint,
      duration_ms,
    };
  }

  return {
    id: 'V5.3.3',
    category: 'input_validation',
    name: 'XSS protection (reflected)',
    status: 'pass',
    evidence: 'Payloads either escaped or not reflected in HTML responses',
    endpoint,
    duration_ms,
  };
}

// ── Path Traversal (V5.3.8) ─────────────────────────────────────────────────

async function probePathTraversal(
  endpoint: string,
  timeout: number,
): Promise<ProbeResult> {
  const t0 = performance.now();
  let foundEvidence: string | undefined;
  let anyResponse = false;

  for (const payload of PATH_TRAVERSAL_PAYLOADS) {
    // As query param
    const paramUrl = `${endpoint}${endpoint.includes('?') ? '&' : '?'}file=${encodeURIComponent(payload)}`;
    const paramRes = await safeFetch(paramUrl, { method: 'GET', timeout });
    if (paramRes) {
      anyResponse = true;
      const text = await bodyText(paramRes);
      const match = matchesAny(text, FILE_CONTENT_PATTERNS);
      if (match) {
        foundEvidence = `GET ?file=${payload} → ${paramRes.status}: matched ${match}`;
        break;
      }
    }

    // As URL path suffix
    const trailingSlash = endpoint.endsWith('/') ? '' : '/';
    const pathUrl = `${endpoint}${trailingSlash}${payload}`;
    const pathRes = await safeFetch(pathUrl, { method: 'GET', timeout });
    if (pathRes) {
      anyResponse = true;
      const text = await bodyText(pathRes);
      const match = matchesAny(text, FILE_CONTENT_PATTERNS);
      if (match) {
        foundEvidence = `GET ${pathUrl} → ${pathRes.status}: matched ${match}`;
        break;
      }
    }
  }

  const duration_ms = Math.round(performance.now() - t0);

  if (foundEvidence) {
    return {
      id: 'V5.3.8',
      category: 'input_validation',
      name: 'Path traversal protection',
      status: 'fail',
      evidence: truncate(foundEvidence),
      remediation:
        'Validate and canonicalise file paths server-side. Use an allow-list of permitted files or directories. Never pass user input directly to filesystem APIs.',
      endpoint,
      duration_ms,
    };
  }

  if (!anyResponse) {
    return {
      id: 'V5.3.8',
      category: 'input_validation',
      name: 'Path traversal protection',
      status: 'skip',
      evidence: 'Endpoint unreachable — no responses received',
      endpoint,
      duration_ms,
    };
  }

  return {
    id: 'V5.3.8',
    category: 'input_validation',
    name: 'Path traversal protection',
    status: 'pass',
    evidence: 'No file content patterns detected in responses',
    endpoint,
    duration_ms,
  };
}

// ── Oversized Payload (V5.1.1) ──────────────────────────────────────────────

async function probeOversizedPayload(
  endpoint: string,
  timeout: number,
): Promise<ProbeResult> {
  const t0 = performance.now();
  const bigBody = 'A'.repeat(1_000_000);

  const res = await safeFetch(
    endpoint,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: bigBody,
      timeout,
    },
  );

  const duration_ms = Math.round(performance.now() - t0);

  if (!res) {
    return {
      id: 'V5.1.1',
      category: 'input_validation',
      name: 'Request size limit',
      status: 'skip',
      evidence: 'Could not reach endpoint',
      endpoint,
      duration_ms,
    };
  }

  if (res.status === 413 || res.status === 400) {
    return {
      id: 'V5.1.1',
      category: 'input_validation',
      name: 'Request size limit',
      status: 'pass',
      evidence: `1 MB POST → ${res.status} (correctly rejected)`,
      endpoint,
      duration_ms,
    };
  }

  if (res.status === 200) {
    return {
      id: 'V5.1.1',
      category: 'input_validation',
      name: 'Request size limit',
      status: 'warn',
      evidence: `1 MB POST → 200 (accepted without size limit)`,
      remediation:
        'Configure a maximum request body size on the server or reverse proxy (e.g., 1 MB). Reject oversized payloads with HTTP 413 Payload Too Large.',
      endpoint,
      duration_ms,
    };
  }

  return {
    id: 'V5.1.1',
    category: 'input_validation',
    name: 'Request size limit',
    status: 'pass',
    evidence: `1 MB POST → ${res.status}`,
    endpoint,
    duration_ms,
  };
}

// ── Malformed JSON (V5.1.2) ──────────────────────────────────────────────────

async function probeMalformedJson(
  endpoint: string,
  timeout: number,
): Promise<ProbeResult> {
  const t0 = performance.now();

  const res = await safeFetch(
    endpoint,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{ bad json !!',
      timeout,
    },
  );

  const duration_ms = Math.round(performance.now() - t0);

  if (!res) {
    return {
      id: 'V5.1.2',
      category: 'input_validation',
      name: 'Malformed JSON handling',
      status: 'skip',
      evidence: 'Could not reach endpoint',
      endpoint,
      duration_ms,
    };
  }

  if (res.status === 400) {
    return {
      id: 'V5.1.2',
      category: 'input_validation',
      name: 'Malformed JSON handling',
      status: 'pass',
      evidence: `Malformed JSON → 400 (correctly rejected)`,
      endpoint,
      duration_ms,
    };
  }

  if (res.status === 500) {
    const text = await bodyText(res);
    return {
      id: 'V5.1.2',
      category: 'input_validation',
      name: 'Malformed JSON handling',
      status: 'warn',
      evidence: truncate(`Malformed JSON → 500: ${text}`),
      remediation:
        'Wrap JSON parsing in a try/catch and return HTTP 400 with a descriptive error message. Do not let parse exceptions bubble up as 500 Internal Server Error.',
      endpoint,
      duration_ms,
    };
  }

  return {
    id: 'V5.1.2',
    category: 'input_validation',
    name: 'Malformed JSON handling',
    status: 'pass',
    evidence: `Malformed JSON → ${res.status}`,
    endpoint,
    duration_ms,
  };
}

// ── Public entry point ───────────────────────────────────────────────────────

// ── Null Byte Injection (V5.3.10) ────────────────────────────────────────────

async function probeNullByte(
  endpoint: string,
  timeout: number,
): Promise<ProbeResult> {
  const t0 = performance.now();
  let foundEvidence: string | undefined;
  let anyResponse = false;

  for (const payload of NULL_BYTE_PAYLOADS) {
    // GET with query param containing null byte
    const getUrl = `${endpoint}${endpoint.includes('?') ? '&' : '?'}input=${encodeURIComponent(payload)}`;
    const getRes = await safeFetch(getUrl, { method: 'GET', timeout });
    if (getRes) {
      anyResponse = true;
      const text = await bodyText(getRes);
      // If the null byte passes through unstripped and shows up in output, it's vulnerable
      if (text.includes('\x00')) {
        foundEvidence = `GET ?input=${encodeURIComponent(payload)} → ${getRes.status}: null byte present in response body`;
        break;
      }
    }

    // POST with JSON body containing null byte
    const postRes = await safeFetch(
      endpoint,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ input: payload }),
        timeout,
      },
    );
    if (postRes) {
      anyResponse = true;
      const text = await bodyText(postRes);
      if (text.includes('\x00')) {
        foundEvidence = `POST {"input":"${encodeURIComponent(payload)}"} → ${postRes.status}: null byte present in response body`;
        break;
      }
    }
  }

  const duration_ms = Math.round(performance.now() - t0);

  if (foundEvidence) {
    return {
      id: 'V5.3.10',
      category: 'input_validation',
      name: 'Null byte injection protection',
      status: 'fail',
      evidence: truncate(foundEvidence),
      remediation:
        'Strip or reject null bytes (\\x00) from user input. Null bytes can truncate strings in C-backed libraries, bypassing validation or accessing unintended files.',
      endpoint,
      duration_ms,
    };
  }

  if (!anyResponse) {
    return {
      id: 'V5.3.10',
      category: 'input_validation',
      name: 'Null byte injection protection',
      status: 'skip',
      evidence: 'Endpoint unreachable — no responses received',
      endpoint,
      duration_ms,
    };
  }

  return {
    id: 'V5.3.10',
    category: 'input_validation',
    name: 'Null byte injection protection',
    status: 'pass',
    evidence: 'No null bytes passed through in any response',
    endpoint,
    duration_ms,
  };
}

// ── Missing Required Fields (V5.1.3) ─────────────────────────────────────────

async function probeMissingFields(
  endpoint: string,
  timeout: number,
): Promise<ProbeResult> {
  const t0 = performance.now();

  // Send an empty JSON object to a POST endpoint – the server should
  // respond with a 4xx (validation error), not a 500 (unhandled crash).
  const res = await safeFetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
    timeout,
  });

  const duration_ms = Math.round(performance.now() - t0);

  if (!res) {
    return {
      id: 'V5.1.3',
      category: 'input_validation',
      name: 'Missing required fields handled',
      status: 'skip',
      evidence: 'Could not reach endpoint',
      endpoint,
      duration_ms,
    };
  }

  if (res.status >= 500) {
    const text = await bodyText(res);
    return {
      id: 'V5.1.3',
      category: 'input_validation',
      name: 'Missing required fields handled',
      status: 'fail',
      evidence: truncate(
        `Empty body {} → ${res.status}: ${text}`,
      ),
      remediation:
        'Validate that all required fields are present before processing. Return HTTP 400/422 with a descriptive error when required fields are missing, not 500.',
      endpoint,
      duration_ms,
    };
  }

  return {
    id: 'V5.1.3',
    category: 'input_validation',
    name: 'Missing required fields handled',
    status: 'pass',
    evidence: `Empty body {} → ${res.status} (no server error)`,
    endpoint,
    duration_ms,
  };
}

// ── Wrong Type Confusion (V5.1.4) ────────────────────────────────────────────

async function probeWrongType(
  endpoint: string,
  timeout: number,
): Promise<ProbeResult> {
  const t0 = performance.now();

  // Send a string where a number is expected – the server should reject
  // with 4xx, not crash with 500.
  const payload = JSON.stringify({ id: 'not_a_number' });
  const res = await safeFetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: payload,
    timeout,
  });

  const duration_ms = Math.round(performance.now() - t0);

  if (!res) {
    return {
      id: 'V5.1.4',
      category: 'input_validation',
      name: 'Wrong field types handled',
      status: 'skip',
      evidence: 'Could not reach endpoint',
      endpoint,
      duration_ms,
    };
  }

  if (res.status >= 500) {
    const text = await bodyText(res);
    return {
      id: 'V5.1.4',
      category: 'input_validation',
      name: 'Wrong field types handled',
      status: 'fail',
      evidence: truncate(
        `Type confusion {"id":"not_a_number"} → ${res.status}: ${text}`,
      ),
      remediation:
        'Validate field types before processing. Return HTTP 400/422 when a field has an unexpected type (e.g. string instead of number). Do not let type errors bubble up as 500.',
      endpoint,
      duration_ms,
    };
  }

  return {
    id: 'V5.1.4',
    category: 'input_validation',
    name: 'Wrong field types handled',
    status: 'pass',
    evidence: `Type confusion {"id":"not_a_number"} → ${res.status} (no server error)`,
    endpoint,
    duration_ms,
  };
}

// ── Public entry point ───────────────────────────────────────────────────────

/** Run all ASVS V5.x input-validation / injection checks against every endpoint. */
export async function probeInjection(
  config: ScanConfig,
  endpoints: string[],
): Promise<ProbeResult[]> {
  try {
    const results: ProbeResult[] = [];
    const timeout = config.timeout ?? 10_000;

    for (const endpoint of endpoints) {
      const probeFns = [
        probeSqlInjection,
        probeXss,
        probePathTraversal,
        probeOversizedPayload,
        probeMalformedJson,
        probeNullByte,
        probeMissingFields,
        probeWrongType,
      ];
      for (const fn of probeFns) {
        results.push(await fn(endpoint, timeout));
      }
    }

    return results;
  } catch (err) {
    return [{
      id: 'V5.0.0',
      category: 'input_validation',
      name: 'Input validation probe error',
      status: 'skip',
      evidence: err instanceof Error ? err.message : String(err),
      endpoint: endpoints[0] ?? config.target,
    }];
  }
}
