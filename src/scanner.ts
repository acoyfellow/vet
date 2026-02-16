import type { ScanConfig, ScanReport, ProbeResult } from './types.ts';
import { discoverEndpoints } from './discovery.ts';
import { safeFetch } from './utils.ts';
import { probeHeaders } from './probes/headers.ts';
import { probeMethods } from './probes/methods.ts';
import { probeErrors } from './probes/errors.ts';
import { probeTls } from './probes/tls.ts';
import { probeCors } from './probes/cors.ts';
import { probeInjection } from './probes/injection.ts';

type ProbeEntry = {
  name: string;
  category: string;
  fn: (config: ScanConfig, endpoints: string[]) => Promise<ProbeResult[]>;
  passive: boolean;
};

const ALL_PROBES: ProbeEntry[] = [
  { name: 'headers', category: 'security_headers', fn: probeHeaders, passive: true },
  { name: 'methods', category: 'method_enforcement', fn: probeMethods, passive: true },
  { name: 'errors', category: 'error_disclosure', fn: probeErrors, passive: true },
  { name: 'tls', category: 'tls_ssl', fn: probeTls, passive: true },
  { name: 'cors', category: 'cors', fn: probeCors, passive: true },
  { name: 'injection', category: 'input_validation', fn: probeInjection, passive: false },
];

export async function scan(config: ScanConfig): Promise<ScanReport> {
  const start = performance.now();

  // 0. Connectivity pre-check
  const precheck = await safeFetch(config.target, { timeout: config.timeout ?? 10000 });
  if (!precheck) {
    throw new Error(`Target unreachable: ${config.target}`);
  }

  // 1. Discover endpoints
  if (config.verbose) {
    process.stderr.write(`Discovering endpoints for ${config.target}...\n`);
  }
  const endpoints = await discoverEndpoints(config);
  if (config.verbose) {
    process.stderr.write(`Found ${endpoints.length} endpoints\n`);
  }

  // 2. Filter probes by category if --only specified
  let probes = ALL_PROBES;
  if (config.categories && config.categories.length > 0) {
    const only = new Set(config.categories.map((c) => c.toLowerCase()));
    const validNames = new Set(ALL_PROBES.flatMap((p) => [p.name, p.category]));
    const invalid = [...only].filter((c) => !validNames.has(c));
    if (invalid.length > 0) {
      process.stderr.write(
        `Warning: unknown categories: ${invalid.join(', ')}. Valid: ${ALL_PROBES.map((p) => p.name).join(', ')}\n`
      );
    }
    probes = probes.filter(
      (p) => only.has(p.name) || only.has(p.category)
    );
    if (probes.length === 0) {
      process.stderr.write(
        `No matching probe categories. Valid names: ${ALL_PROBES.map((p) => p.name).join(', ')}\n`
      );
    }
  }

  // 3. Run passive probes in parallel
  const passiveProbes = probes.filter((p) => p.passive);
  const activeProbes = probes.filter((p) => !p.passive);

  if (config.verbose) {
    process.stderr.write(`Running ${passiveProbes.length} passive probes in parallel...\n`);
  }

  const passiveResults = await Promise.all(
    passiveProbes.map(async (probe) => {
      if (config.verbose) {
        process.stderr.write(`  [${probe.name}] starting...\n`);
      }
      const results = await probe.fn(config, endpoints);
      if (config.verbose) {
        process.stderr.write(`  [${probe.name}] done (${results.length} checks)\n`);
      }
      return results;
    })
  );

  // 4. Run active probes sequentially
  const activeResults: ProbeResult[][] = [];
  for (const probe of activeProbes) {
    if (config.verbose) {
      process.stderr.write(`Running active probe: ${probe.name}...\n`);
    }
    const results = await probe.fn(config, endpoints);
    if (config.verbose) {
      process.stderr.write(`  [${probe.name}] done (${results.length} checks)\n`);
    }
    activeResults.push(results);
  }

  // 5. Aggregate
  const allResults = [...passiveResults.flat(), ...activeResults.flat()];

  const summary = { pass: 0, fail: 0, warn: 0, skip: 0 };
  const categories: ScanReport['categories'] = {};

  for (const result of allResults) {
    summary[result.status]++;

    if (!categories[result.category]) {
      categories[result.category] = { status: 'pass', checks: [] };
    }
    const cat = categories[result.category]!;
    cat.checks.push(result);

    // Category status: fail > warn > skip > pass
    if (result.status === 'fail') {
      cat.status = 'fail';
    } else if (result.status === 'warn' && cat.status !== 'fail') {
      cat.status = 'warn';
    }
  }

  // If all checks in a category are 'skip', mark the category as 'warn'
  // (a fully-skipped category shouldn't show as 'pass')
  for (const cat of Object.values(categories)) {
    if (cat.checks.length > 0 && cat.checks.every((c) => c.status === 'skip')) {
      cat.status = 'warn';
    }
  }

  // Count unique endpoints: union of discovered endpoints and actually-probed endpoints,
  // normalized by stripping trailing slashes to avoid duplicates.
  const normalize = (url: string) => url.replace(/\/+$/, '');
  const uniqueEndpoints = new Set<string>(
    endpoints.map(normalize)
  );
  for (const result of allResults) {
    if (result.endpoint) {
      uniqueEndpoints.add(normalize(result.endpoint));
    }
  }

  const duration_ms = Math.round(performance.now() - start);

  return {
    target: config.target,
    scanned_at: new Date().toISOString(),
    duration_ms,
    summary,
    categories,
    endpoints_scanned: uniqueEndpoints.size,
  };
}
