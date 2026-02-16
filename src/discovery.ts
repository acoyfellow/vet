import type { ScanConfig } from './types.ts';
import { safeFetch } from './utils.ts';

const COMMON_PATHS = [
  '/',
  '/health',
  '/api',
  '/api/v1',
  '/login',
  '/oauth/token',
  '/oauth/authorize',
  '/webhooks',
];

const WELL_KNOWN_PATHS = [
  '/.well-known/openid-configuration',
  '/.well-known/oauth-authorization-server',
];

/** Keys in OpenID/OAuth well-known JSON that contain endpoint URLs. */
const WELL_KNOWN_ENDPOINT_KEYS = [
  'authorization_endpoint',
  'token_endpoint',
  'userinfo_endpoint',
  'revocation_endpoint',
  'introspection_endpoint',
  'registration_endpoint',
  'jwks_uri',
  'end_session_endpoint',
  'device_authorization_endpoint',
];

export async function discoverEndpoints(config: ScanConfig): Promise<string[]> {
  const base = config.target.replace(/\/$/, '');
  const found: Set<string> = new Set();
  const timeout = config.timeout ?? 10000;

  // Always include the base URL
  found.add(base);

  // Probe common paths
  const probes = COMMON_PATHS.map(async (path) => {
    const url = base + path;
    const res = await safeFetch(url, { method: 'HEAD', timeout });
    if (res && ((res.status >= 200 && res.status < 400) || res.status === 405)) {
      found.add(url.replace(/\/$/, ''));
    } else if (!res && config.verbose) {
      console.error(`[discovery] probe ${url}: unreachable`);
    }
  });

  await Promise.all(probes);

  // Probe well-known endpoints and parse their JSON for endpoint URLs
  const wellKnownProbes = WELL_KNOWN_PATHS.map(async (path) => {
    const url = base + path;
    const res = await safeFetch(url, { timeout });
    if (res && res.ok) {
      found.add(url.replace(/\/$/, ''));
      try {
        const json = await res.json() as Record<string, unknown>;
        for (const key of WELL_KNOWN_ENDPOINT_KEYS) {
          const val = json[key];
          if (typeof val === 'string' && val.startsWith('http')) {
            found.add(val.replace(/\/$/, ''));
          }
        }
      } catch {
        // Non-JSON response, just keep the URL we found
      }
    } else if (!res && config.verbose) {
      console.error(`[discovery] well-known ${url}: unreachable`);
    }
  });

  await Promise.all(wellKnownProbes);

  // If OpenAPI spec provided, parse it
  if (config.openapi) {
    const res = await safeFetch(config.openapi, { timeout });
    if (res && res.ok) {
      try {
        const spec = await res.json() as { paths?: Record<string, unknown> };
        if (spec.paths) {
          for (const path of Object.keys(spec.paths)) {
            found.add((base + path).replace(/\/$/, ''));
          }
        }
      } catch {
        if (config.verbose) console.error(`[discovery] OpenAPI ${config.openapi}: invalid JSON`);
      }
    } else if (config.verbose) {
      console.error(`[discovery] OpenAPI ${config.openapi}: ${res ? `status ${res.status}` : 'unreachable'}`);
    }
  }

  // Parse robots.txt for disallowed paths
  const robotsRes = await safeFetch(base + '/robots.txt', { timeout });
  if (robotsRes && robotsRes.ok) {
    try {
      const text = await robotsRes.text();
      const lines = text.split('\n');
      for (const line of lines) {
        const disallow = line.match(/^Disallow:\s*(.+)/i);
        if (disallow?.[1]) {
          const path = disallow[1].trim();
          if (path !== '/' && path.length > 1) {
            found.add((base + path).replace(/\/$/, ''));
          }
        }
        const sitemapMatch = line.match(/^Sitemap:\s*(.+)/i);
        if (sitemapMatch?.[1]) {
          const sitemapUrl = sitemapMatch[1].trim();
          await parseSitemap(sitemapUrl, base, timeout, found, config);
        }
      }
    } catch {
      // Body read failed, skip
    }
  }

  // Probe /sitemap.xml directly as well
  await parseSitemap(base + '/sitemap.xml', base, timeout, found, config);

  return [...found];
}

/** Fetch and parse a sitemap XML, extracting <loc> URLs that belong to base. */
async function parseSitemap(
  url: string,
  base: string,
  timeout: number,
  found: Set<string>,
  config: ScanConfig,
): Promise<void> {
  const res = await safeFetch(url, { timeout });
  if (!res || !res.ok) return;
  try {
    const xml = await res.text();
    const locRegex = /<loc>\s*(.*?)\s*<\/loc>/gi;
    let m: RegExpExecArray | null;
    while ((m = locRegex.exec(xml)) !== null) {
      const loc = m[1]?.trim();
      if (loc && loc.startsWith(base)) {
        found.add(loc.replace(/\/$/, ''));
      }
    }
  } catch {
    if (config.verbose) console.error(`[discovery] sitemap ${url}: body read failed`);
  }
}
