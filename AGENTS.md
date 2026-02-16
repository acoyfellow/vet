# sniff

CASA Tier 2 / OWASP ASVS Level 2 security scanner. One CLI command, full compliance report.

## What this is

A CLI tool that replicates what a CASA Tier 2 assessor does: OWASP ZAP-style automated probing + manual checklist verification, outputting a structured report mapped to ASVS controls. Built for developers who need to pass Google's CASA audit for OAuth apps with sensitive scopes (Gmail write, Calendar, etc.).

The person who built inbox.dog (an OAuth proxy for Gmail) went through the actual CASA Tier 2 audit with TAC Security (~$550, weeks of back-and-forth). This tool automates what that assessor tested.

## Tech stack

- **Bun** — runtime
- **Effect** — type-safe error handling, services, concurrency
- **Effect CLI** (`@effect/cli`) — CLI framework
- Build: `bun build src/cli.ts --compile --outfile sniff`
- Install: `~/.bun/bin/sniff`
- Zero external scanning dependencies — just `fetch`, timing measurements, TLS inspection

## CLI interface

```bash
# Basic scan (unauthenticated — headers, TLS, errors, methods)
sniff https://example.com

# Full scan with OpenAPI spec for endpoint discovery
sniff https://example.com --openapi https://example.com/openapi.json

# OAuth-aware scan (tests auth flows, rate limits, token handling)
sniff https://example.com --client-id id_xxx --client-secret sk_xxx

# Output formats
sniff https://example.com --format json    # machine-readable (default)
sniff https://example.com --format summary  # pass/fail counts only

# Scan specific categories
sniff https://example.com --only headers,tls,errors

# Verbose (show each probe as it runs)
sniff https://example.com --verbose
```

All output is JSON (per AGENTS.md CLI design skill). No plain text, no ANSI colors.

## Response envelope

```typescript
// Success
{
  ok: true,
  command: "scan",
  result: {
    target: "https://example.com",
    scanned_at: "2026-02-13T...",
    duration_ms: 12340,
    summary: { pass: 42, fail: 3, warn: 5, skip: 2 },
    categories: { ... },
    endpoints_scanned: 12
  },
  next_actions: [
    { command: "sniff https://example.com --only V2", description: "Re-scan failed auth checks" },
    { command: "sniff https://example.com --verbose --only headers", description: "Debug header issues" }
  ]
}

// Error
{
  ok: false,
  command: "scan",
  error: { message: "Target unreachable", code: "CONNECTION_FAILED" },
  fix: "Check the URL is correct and the server is running",
  next_actions: []
}
```

## Scan categories (mapped to OWASP ASVS)

Each category produces an array of checks with `id`, `name`, `status` (pass/fail/warn/skip), `evidence`, and optional `remediation`.

### 1. V9 — Security Headers
For every discovered endpoint, check response headers:
- `Strict-Transport-Security` (HSTS, max-age ≥ 31536000)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY` or `SAMEORIGIN`
- `Content-Security-Policy` (present, no `unsafe-inline` on API routes)
- `Referrer-Policy` (strict-origin-when-cross-origin or stricter)
- `Permissions-Policy` (restricts camera, microphone, geolocation)
- No `X-Powered-By` or `Server` version disclosure
- `Cache-Control: no-store` on token/auth endpoints

### 2. V9 — HTTP Method Enforcement
- `TRACE` on all endpoints → must return 405
- `TRACK` on all endpoints → must return 405
- Unsupported methods → must return 405 (not 404 or 200)
- `OPTIONS` → proper CORS preflight or 405

### 3. V7 — Error Disclosure
Probe with bad inputs and inspect responses:
- No stack traces in error bodies
- No framework/language version strings
- No internal file paths (`/home/`, `/var/`, `C:\`)
- No database error messages
- No SQL in error responses
- Generic auth failures (not "user X not found")
- 500 errors return generic message, not exception detail

### 4. V5 — Input Validation
For each endpoint that accepts input:
- SQL injection payloads (`'; DROP TABLE--`, `1 OR 1=1`, `UNION SELECT`)
- XSS payloads (`<script>alert(1)</script>`, `"><img onerror=alert(1)>`)
- Path traversal (`../../etc/passwd`, `..\..\windows\system32`)
- Oversized payloads (1MB body)
- Malformed JSON (`{ bad json`, truncated bodies)
- Missing required fields
- Wrong types (string where number expected)
- Null bytes in strings (`\x00`)

### 5. V2 — Authentication (requires --client-id/--client-secret)
OAuth-specific probes:
- State parameter replay (reuse consumed state)
- Auth code replay (reuse consumed code)
- Auth code cross-client (code from client A, exchanged by client B)
- Expired state (if TTL is known or discoverable)
- `redirect_uri` mismatch (send unregistered URI)
- `redirect_uri` with query params (open redirect attempt)
- Missing `client_secret` (omit entirely)
- PKCE `code_verifier` mismatch (wrong verifier for challenge)
- Timing analysis on secret comparison (measure N requests, compute variance)

### 6. V13 — Rate Limiting
For each rate-limited endpoint:
- Exceed limit, verify 429 response
- Check 429 response body is structured (not HTML error page)
- Verify limit resets after window

### 7. TLS/SSL
- TLS 1.2+ only (attempt TLS 1.0/1.1 connection)
- Certificate validity and chain
- HSTS header cross-check
- No mixed content (if landing page scanned)

### 8. V9 — CORS
For each CORS-enabled route:
- `Origin: https://evil.com` → should not be reflected with credentials
- `Origin: null` → should not be allowed
- Verify allowed methods match endpoint spec
- No wildcard on routes that accept credentials

### 9. V10 — Webhook Security (requires webhook URL + known signature scheme)
- Missing signature header → rejected
- Invalid signature → rejected  
- Old timestamp → rejected (replay)
- Modified payload → rejected

### 10. V8 — Data Protection
- Tokens never in redirect URLs (inspect Location headers)
- Tokens never in error messages
- Deletion endpoints actually delete (create → delete → GET → 404)

## Architecture

```
src/
├── cli.ts                 # Entry point, Effect CLI definition
├── scanner.ts             # Main scan orchestrator
├── discovery.ts           # Endpoint discovery (OpenAPI, well-known, crawl)
├── probes/
│   ├── headers.ts         # V9 security headers
│   ├── methods.ts         # V9 HTTP method enforcement
│   ├── errors.ts          # V7 error disclosure
│   ├── injection.ts       # V5 input validation (SQLi, XSS, path traversal)
│   ├── auth.ts            # V2 authentication flows
│   ├── rate-limit.ts      # V13 rate limiting
│   ├── tls.ts             # TLS/SSL checks
│   ├── cors.ts            # V9 CORS
│   ├── webhooks.ts        # V10 webhook security
│   └── data-protection.ts # V8 tokens in URLs, deletion
├── report.ts              # Report generation + ASVS mapping
├── types.ts               # Shared types (ProbeResult, ScanConfig, etc.)
└── payloads.ts            # Injection payloads, test vectors
```

## Key types

```typescript
interface ProbeResult {
  id: string;           // ASVS control ID (e.g., "V9.1.1")
  category: string;     // Category name (e.g., "security_headers")
  name: string;         // Human-readable check name
  status: 'pass' | 'fail' | 'warn' | 'skip';
  evidence?: string;    // What was found (header value, response snippet)
  remediation?: string; // How to fix (if fail/warn)
  endpoint?: string;    // Which endpoint was probed
  duration_ms?: number; // How long the probe took
}

interface ScanConfig {
  target: string;
  openapi?: string;
  clientId?: string;
  clientSecret?: string;
  categories?: string[];  // Filter to specific categories
  verbose?: boolean;
  timeout?: number;       // Per-probe timeout in ms
  concurrency?: number;   // Max concurrent probes
}

interface ScanReport {
  target: string;
  scanned_at: string;
  duration_ms: number;
  summary: { pass: number; fail: number; warn: number; skip: number };
  categories: Record<string, {
    status: 'pass' | 'fail' | 'warn';
    checks: ProbeResult[];
  }>;
  endpoints_scanned: number;
}
```

## Probe implementation pattern

Each probe file exports an Effect that takes ScanConfig and returns ProbeResult[]:

```typescript
import { Effect } from 'effect';
import type { ProbeResult, ScanConfig } from '../types';

export const probeHeaders = (
  config: ScanConfig,
  endpoints: string[]
): Effect.Effect<ProbeResult[], never, never> =>
  Effect.gen(function* () {
    const results: ProbeResult[] = [];

    for (const endpoint of endpoints) {
      const response = yield* Effect.tryPromise({
        try: () => fetch(endpoint, { method: 'GET' }),
        catch: () => null,
      });

      if (!response) {
        results.push({
          id: 'V9.1.1',
          category: 'security_headers',
          name: 'HSTS present',
          status: 'skip',
          endpoint,
          evidence: 'Endpoint unreachable',
        });
        continue;
      }

      // Check HSTS
      const hsts = response.headers.get('strict-transport-security');
      results.push({
        id: 'V9.1.1',
        category: 'security_headers',
        name: 'HSTS present',
        status: hsts && hsts.includes('max-age=') ? 'pass' : 'fail',
        endpoint,
        evidence: hsts ?? 'Header missing',
        remediation: hsts ? undefined : 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains',
      });

      // ... more header checks
    }

    return results;
  });
```

## Discovery strategy

1. **OpenAPI spec** (if `--openapi` provided) — parse all paths + methods
2. **Well-known endpoints** — `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`
3. **Common paths** — `/health`, `/api/`, `/oauth/`, `/webhooks/`, `/.well-known/`
4. **Sitemap** — `/sitemap.xml` if it exists
5. **Robots.txt** — `/robots.txt` disallow entries (interesting targets)

## Execution order

1. Discovery (find all endpoints)
2. Passive probes in parallel (headers, TLS, CORS, methods, error disclosure)
3. Active probes sequentially (injection, auth flows, rate limiting)
4. Aggregate results
5. Output report

Passive probes are safe to run in parallel because they don't mutate state. Active probes (injection, auth flows) run sequentially to avoid triggering rate limits or corrupting state.

## What this is NOT

- Not a WAF/firewall
- Not a continuous monitoring tool
- Not a replacement for a human assessor (CASA still requires lab verification)
- Not a port scanner or network-level tool

It's the automated half of what the assessor does. You run this, fix everything it finds, then the human assessor's job becomes "verify the tool's output" instead of "find everything from scratch."

## MVP scope (v0.1)

Ship these first — they cover 80% of what the assessor checks:
1. Security headers (V9)
2. HTTP method enforcement (V9)
3. Error disclosure (V7)
4. TLS/SSL basic checks
5. CORS validation (V9)
6. Input validation / injection (V5)

Add later (require auth credentials):
7. OAuth flow probes (V2)
8. Rate limiting (V13)
9. Webhook security (V10)
10. Data protection (V8)

## Build & install

```bash
cd /home/exedev/sniff
bun install
bun build src/cli.ts --compile --outfile sniff
cp sniff ~/.bun/bin/sniff

# Usage
sniff https://inbox.dog
sniff https://inbox.dog --openapi https://inbox.dog/openapi.json --verbose
```
