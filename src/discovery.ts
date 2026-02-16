import type { ScanConfig } from './types.ts';

const COMMON_PATHS = [
  '/',
  '/health',
  '/api',
  '/api/v1',
  '/.well-known/openid-configuration',
  '/.well-known/oauth-authorization-server',
  '/sitemap.xml',
  '/login',
  '/oauth/token',
  '/oauth/authorize',
  '/webhooks',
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
    } catch {
      // endpoint doesn't exist or unreachable
    }
  });

  await Promise.all(probes);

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
    } catch {
      // OpenAPI spec unreachable or invalid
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
        const match = line.match(/^Disallow:\s*(.+)/i);
        if (match?.[1]) {
          const path = match[1].trim();
          if (path !== '/' && path.length > 1) {
            found.add((base + path).replace(/\/$/, ''));
          }
        }
      }
    }
  } catch {
    // robots.txt not available
  }

  return [...found];
}
