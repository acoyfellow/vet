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

  // Always include the base URL
  found.add(base);

  // Probe common paths
  const timeout = config.timeout ?? 10000;
  const probes = COMMON_PATHS.map(async (path) => {
    const url = base + path;
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeout);
      const res = await fetch(url, {
        method: 'HEAD',
        signal: controller.signal,
        redirect: 'manual',
      });
      clearTimeout(timer);
      if ((res.status >= 200 && res.status < 400) || res.status === 405) {
        found.add(url.replace(/\/$/, ''));
      }
    } catch (err) {
      if (config.verbose) console.error(`[discovery] probe ${url}: ${err instanceof Error ? err.message : err}`);
    }
  });

  await Promise.all(probes);

  // Probe well-known endpoints and parse their JSON for endpoint URLs
  const wellKnownProbes = WELL_KNOWN_PATHS.map(async (path) => {
    const url = base + path;
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeout);
      const res = await fetch(url, {
        signal: controller.signal,
        redirect: 'manual',
      });
      clearTimeout(timer);
      if (res.ok) {
        found.add(url.replace(/\/$/, ''));
        const json = await res.json() as Record<string, unknown>;
        for (const key of WELL_KNOWN_ENDPOINT_KEYS) {
          const val = json[key];
          if (typeof val === 'string' && val.startsWith('http')) {
            found.add(val.replace(/\/$/, ''));
          }
        }
      }
    } catch (err) {
      if (config.verbose) console.error(`[discovery] well-known ${url}: ${err instanceof Error ? err.message : err}`);
    }
  });

  await Promise.all(wellKnownProbes);

  // If OpenAPI spec provided, parse it
  if (config.openapi) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeout);
      const res = await fetch(config.openapi, { signal: controller.signal });
      clearTimeout(timer);
      const spec = await res.json() as { paths?: Record<string, unknown> };
      if (spec.paths) {
        for (const path of Object.keys(spec.paths)) {
          found.add((base + path).replace(/\/$/, ''));
        }
      }
    } catch (err) {
      if (config.verbose) console.error(`[discovery] OpenAPI ${config.openapi}: ${err instanceof Error ? err.message : err}`);
    }
  }

  // Parse robots.txt for disallowed paths
  const robotsUrl = base + '/robots.txt';
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    const res = await fetch(robotsUrl, { signal: controller.signal });
    clearTimeout(timer);
    if (res.ok) {
      const text = await res.text();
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
    }
  } catch (err) {
    if (config.verbose) console.error(`[discovery] robots.txt: ${err instanceof Error ? err.message : err}`);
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
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    const res = await fetch(url, { signal: controller.signal, redirect: 'manual' });
    clearTimeout(timer);
    if (!res.ok) return;
    const xml = await res.text();
    const locRegex = /<loc>\s*(.*?)\s*<\/loc>/gi;
    let m: RegExpExecArray | null;
    while ((m = locRegex.exec(xml)) !== null) {
      const loc = m[1]?.trim();
      if (loc && loc.startsWith(base)) {
        found.add(loc.replace(/\/$/, ''));
      }
    }
  } catch (err) {
    if (config.verbose) console.error(`[discovery] sitemap ${url}: ${err instanceof Error ? err.message : err}`);
  }
}
