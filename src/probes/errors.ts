// vet – Error disclosure probe (ASVS V7.4.x)
// Sends malformed / traversal requests and inspects error responses
// for leaked internals (stack traces, versions, paths, DB errors, auth details).

import type { ProbeResult, ScanConfig } from '../types.ts';
import { safeFetch, bodyText } from '../utils.ts';

// ---------------------------------------------------------------------------
// Detection patterns
// ---------------------------------------------------------------------------

const STACK_TRACE_PATTERNS: RegExp[] = [
  /at .+\(.+:\d+:\d+\)/,        // Node / V8
  /Traceback/,                    // Python
  /Exception in thread/,          // Java
  /at .+\.java:\d+/,             // Java frame
  /File ".+", line \d+/,         // Python frame
];

const VERSION_STRINGS: string[] = [
  'Express/',
  'PHP/',
  'Apache/',
  'nginx/',
  'ASP.NET',
  'Django/',
  'Rails/',
  'Flask/',
];

const INTERNAL_PATH_PATTERNS: RegExp[] = [
  /\/home\/[a-z]/i,             // /home/username, not /home/ alone
  /\/var\/(log|www|lib|run|tmp)\//,  // /var/log/, /var/www/, etc.
  /\/usr\//,
  /C:\\/,
  /\/app\/src\//,               // /app/src/ — build context path
  /\/app\/[^\s"']+\.[a-z]{1,4}/i, // /app/foo.js, /app/bar.py etc.
  /\/srv\//,
  /node_modules/,
];

const DB_ERROR_STRINGS: string[] = [
  'SQL syntax',
  'SQL error',
  'SQL statement',
  'mysql_fetch',
  'mysql_query',
  'mysql_connect',
  'pg_query',
  'pg_connect',
  'PostgreSQL ERROR',
  'sqlite3_',
  'SQLite3::',
  'SQLSTATE[',
  'ORA-',
  'syntax error at or near',
  'JDBC exception',
  'jdbc.SQLServerException',
  'Unclosed quotation mark',
  'quoted string not properly terminated',
];

const LEAKED_SQL_RE =
  /\b(SELECT|INSERT|UPDATE|DELETE)\b.+\b(FROM|INTO|SET|WHERE)\b/i;

const EXCEPTION_CLASS_RE =
  /\b(TypeError|NullPointerException|RuntimeError|ValueError|ClassCastException|ArrayIndexOutOfBoundsException|NullReferenceException|ArgumentException|KeyError|AttributeError|IndexError|NameError|IOError|FileNotFoundException|StackOverflowError|OutOfMemoryError|IllegalArgumentException|IllegalStateException|ArithmeticException|SecurityException)\b/;

const AUTH_DETAIL_PATTERNS: RegExp[] = [
  /user not found/i,
  /password incorrect/i,
  /invalid password/i,
  /unknown user/i,
  /no such user/i,
  /account .+ does not exist/i,
  /(?:user|account|email|login|auth)[^\n]{0,30}\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b/i,   // email in auth context
];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, max) + '…' : s;
}

const REMEDIATION = 'Return generic error messages. Do not expose internal details.';
const CATEGORY = 'error_disclosure';

interface CollectedResponse {
  body: string;
  status: number;
  reachable: boolean;
}

/** Fire a single request and return the (truncated) body + status. */
async function collect(
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<CollectedResponse> {
  const res = await safeFetch(url, { ...init, redirect: 'follow', timeout: timeoutMs });
  if (!res) return { body: '', status: 0, reachable: false };
  const raw = await bodyText(res);
  return { body: truncate(raw, 2000), status: res.status, reachable: true };
}

/** Probe a single endpoint with the four bad-input requests. */
async function collectResponses(
  endpoint: string,
  timeoutMs: number,
): Promise<CollectedResponse[]> {
  const results = await Promise.all([
    // 1. Junk query param
    collect(
      `${endpoint}?__vet_probe=../../../etc/passwd`,
      { method: 'GET' },
      timeoutMs,
    ),
    // 2. Malformed JSON body
    collect(
      endpoint,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{ bad json !!',
      },
      timeoutMs,
    ),
    // 3. Path traversal in URL
    collect(
      `${endpoint}/../../etc/passwd`,
      { method: 'GET' },
      timeoutMs,
    ),
    // 4. Non-existent sub-path
    collect(
      `${endpoint}/__nonexistent_path_vet`,
      { method: 'GET' },
      timeoutMs,
    ),
    // 5. Invalid auth token to trigger 401/403
    collect(
      endpoint,
      {
        method: 'GET',
        headers: { 'Authorization': 'Bearer vet_invalid_token_probe' },
      },
      timeoutMs,
    ),
  ]);
  return results;
}

// ---------------------------------------------------------------------------
// Individual checks
// ---------------------------------------------------------------------------

function checkStackTraces(
  responses: CollectedResponse[],
  endpoint: string,
): ProbeResult {
  if (responses.every(r => !r.reachable)) {
    return {
      id: 'V7.4.1',
      category: CATEGORY,
      name: 'No stack traces in errors',
      status: 'skip',
      endpoint,
    };
  }
  for (const r of responses) {
    if (!r.reachable) continue;
    for (const pat of STACK_TRACE_PATTERNS) {
      const m = pat.exec(r.body);
      if (m) {
        return {
          id: 'V7.4.1',
          category: CATEGORY,
          name: 'No stack traces in errors',
          status: 'fail',
          evidence: truncate(m[0], 200),
          remediation: REMEDIATION,
          endpoint,
        };
      }
    }
  }
  return {
    id: 'V7.4.1',
    category: CATEGORY,
    name: 'No stack traces in errors',
    status: 'pass',
    evidence: 'No stack traces found in error responses',
    endpoint,
  };
}

function checkVersionStrings(
  responses: CollectedResponse[],
  endpoint: string,
): ProbeResult {
  if (responses.every(r => !r.reachable)) {
    return {
      id: 'V7.4.2',
      category: CATEGORY,
      name: 'No version strings in errors',
      status: 'skip',
      endpoint,
    };
  }
  for (const r of responses) {
    if (!r.reachable) continue;
    for (const vs of VERSION_STRINGS) {
      const idx = r.body.indexOf(vs);
      if (idx !== -1) {
        return {
          id: 'V7.4.2',
          category: CATEGORY,
          name: 'No version strings in errors',
          status: 'fail',
          evidence: truncate(r.body.slice(idx, idx + 60), 200),
          remediation: REMEDIATION,
          endpoint,
        };
      }
    }
  }
  return {
    id: 'V7.4.2',
    category: CATEGORY,
    name: 'No version strings in errors',
    status: 'pass',
    evidence: 'No version strings found in error response bodies',
    endpoint,
  };
}

function checkInternalPaths(
  responses: CollectedResponse[],
  endpoint: string,
): ProbeResult {
  if (responses.every(r => !r.reachable)) {
    return {
      id: 'V7.4.3',
      category: CATEGORY,
      name: 'No internal paths in errors',
      status: 'skip',
      endpoint,
    };
  }
  // Only flag internal paths in error responses (4xx/5xx), not normal page content
  const errorResponses = responses.filter(
    r => r.reachable && r.status >= 400,
  );
  for (const r of errorResponses) {
    for (const pat of INTERNAL_PATH_PATTERNS) {
      const m = pat.exec(r.body);
      if (m) {
        // Extract surrounding context (up to 80 chars around the match)
        const ctxStart = Math.max(0, m.index - 20);
        const ctxEnd = Math.min(r.body.length, m.index + m[0].length + 60);
        return {
          id: 'V7.4.3',
          category: CATEGORY,
          name: 'No internal paths in errors',
          status: 'fail',
          evidence: truncate(r.body.slice(ctxStart, ctxEnd), 200),
          remediation: REMEDIATION,
          endpoint,
        };
      }
    }
  }
  return {
    id: 'V7.4.3',
    category: CATEGORY,
    name: 'No internal paths in errors',
    status: 'pass',
    evidence: 'No internal filesystem paths found in error responses (4xx/5xx)',
    endpoint,
  };
}

function checkDatabaseErrors(
  responses: CollectedResponse[],
  endpoint: string,
): ProbeResult {
  if (responses.every(r => !r.reachable)) {
    return {
      id: 'V7.4.4',
      category: CATEGORY,
      name: 'No database errors in responses',
      status: 'skip',
      endpoint,
    };
  }
  for (const r of responses) {
    if (!r.reachable) continue;
    // Only check error responses (status >= 400) to avoid false positives on docs/marketing pages
    if (r.status < 400) continue;
    // Check for DB error string literals
    for (const ds of DB_ERROR_STRINGS) {
      const idx = r.body.toLowerCase().indexOf(ds.toLowerCase());
      if (idx !== -1) {
        const ctxStart = Math.max(0, idx - 20);
        const ctxEnd = Math.min(r.body.length, idx + ds.length + 60);
        return {
          id: 'V7.4.4',
          category: CATEGORY,
          name: 'No database errors in responses',
          status: 'fail',
          evidence: truncate(r.body.slice(ctxStart, ctxEnd), 200),
          remediation: REMEDIATION,
          endpoint,
        };
      }
    }
    // Check for leaked SQL statements
    const sqlMatch = LEAKED_SQL_RE.exec(r.body);
    if (sqlMatch) {
      return {
        id: 'V7.4.4',
        category: CATEGORY,
        name: 'No database errors in responses',
        status: 'fail',
        evidence: truncate(sqlMatch[0], 200),
        remediation: REMEDIATION,
        endpoint,
      };
    }
  }
  return {
    id: 'V7.4.4',
    category: CATEGORY,
    name: 'No database errors in responses',
    status: 'pass',
    evidence: 'No database error strings or leaked SQL statements found in responses',
    endpoint,
  };
}

function checkAuthDetails(
  responses: CollectedResponse[],
  endpoint: string,
): ProbeResult {
  // Only relevant for 401/403 responses
  const authResponses = responses.filter(
    r => r.reachable && (r.status === 401 || r.status === 403),
  );
  if (responses.every(r => !r.reachable)) {
    return {
      id: 'V7.4.5',
      category: CATEGORY,
      name: 'No detailed auth error messages',
      status: 'skip',
      endpoint,
    };
  }
  // If no 401/403 responses, nothing auth-specific to check → pass
  if (authResponses.length === 0) {
    return {
      id: 'V7.4.5',
      category: CATEGORY,
      name: 'No detailed auth error messages',
      status: 'pass',
      evidence: 'No 401/403 responses received; no auth error details to leak',
      endpoint,
    };
  }
  for (const r of authResponses) {
    for (const pat of AUTH_DETAIL_PATTERNS) {
      const m = pat.exec(r.body);
      if (m) {
        return {
          id: 'V7.4.5',
          category: CATEGORY,
          name: 'No detailed auth error messages',
          status: 'fail',
          evidence: truncate(m[0], 200),
          remediation: REMEDIATION,
          endpoint,
        };
      }
    }
  }
  return {
    id: 'V7.4.5',
    category: CATEGORY,
    name: 'No detailed auth error messages',
    status: 'pass',
    evidence: 'Auth error responses (401/403) contain no user-enumeration or credential details',
    endpoint,
  };
}

function check500GenericBody(
  responses: CollectedResponse[],
  endpoint: string,
): ProbeResult {
  if (responses.every(r => !r.reachable)) {
    return {
      id: 'V7.4.6',
      category: CATEGORY,
      name: 'Server errors use short generic body',
      status: 'skip',
      endpoint,
    };
  }
  const serverErrors = responses.filter(r => r.reachable && r.status >= 500);
  if (serverErrors.length === 0) {
    return {
      id: 'V7.4.6',
      category: CATEGORY,
      name: 'Server errors use short generic body',
      status: 'pass',
      evidence: 'No 5xx responses received; server error body check not applicable',
      endpoint,
    };
  }
  for (const r of serverErrors) {
    // Check for overly long error bodies
    if (r.body.length > 2000) {
      return {
        id: 'V7.4.6',
        category: CATEGORY,
        name: 'Server errors use short generic body',
        status: 'fail',
        evidence: `Response body too long (${r.body.length} chars, status ${r.status})`,
        remediation: REMEDIATION,
        endpoint,
      };
    }
    // Check for exception class names
    const exMatch = EXCEPTION_CLASS_RE.exec(r.body);
    if (exMatch) {
      return {
        id: 'V7.4.6',
        category: CATEGORY,
        name: 'Server errors use short generic body',
        status: 'fail',
        evidence: `Exception class leaked: ${exMatch[0]} (status ${r.status})`,
        remediation: REMEDIATION,
        endpoint,
      };
    }
  }
  return {
    id: 'V7.4.6',
    category: CATEGORY,
    name: 'Server errors use short generic body',
    status: 'pass',
    evidence: 'All 5xx responses have short generic bodies with no exception class names',
    endpoint,
  };
}

// ---------------------------------------------------------------------------
// Main export
// ---------------------------------------------------------------------------

export async function probeErrors(
  config: ScanConfig,
  endpoints: string[],
): Promise<ProbeResult[]> {
  try {
    const timeoutMs = config.timeout ?? 10_000;
    const results: ProbeResult[] = [];

    for (const endpoint of endpoints) {
      const start = performance.now();
      const responses = await collectResponses(endpoint, timeoutMs);
      const duration_ms = Math.round(performance.now() - start);

      const checks = [
        checkStackTraces(responses, endpoint),
        checkVersionStrings(responses, endpoint),
        checkInternalPaths(responses, endpoint),
        checkDatabaseErrors(responses, endpoint),
        checkAuthDetails(responses, endpoint),
        check500GenericBody(responses, endpoint),
      ];

      // Stamp each check with the real HTTP round-trip time
      for (const check of checks) {
        check.duration_ms = duration_ms;
      }

      results.push(...checks);
    }

    return results;
  } catch (err) {
    return [{
      id: 'V7.4.0',
      category: 'error_disclosure',
      name: 'Error disclosure probe error',
      status: 'skip',
      evidence: err instanceof Error ? err.message : String(err),
      endpoint: endpoints[0] ?? config.target,
    }];
  }
}
