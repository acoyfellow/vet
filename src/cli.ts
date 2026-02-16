import { Command, Options, Args } from '@effect/cli';
import { NodeContext, NodeRuntime } from '@effect/platform-node';
import { Effect, Console } from 'effect';
import { scan } from './scanner.ts';
import type { Envelope, ScanConfig } from './types.ts';

const target = Args.text({ name: 'target' }).pipe(
  Args.withDescription('Target URL to scan (e.g., https://example.com)')
);

const openapi = Options.text('openapi').pipe(
  Options.withDescription('OpenAPI spec URL for endpoint discovery'),
  Options.optional
);

const clientId = Options.text('client-id').pipe(
  Options.withDescription('OAuth client ID for auth flow testing'),
  Options.optional
);

const clientSecret = Options.text('client-secret').pipe(
  Options.withDescription('OAuth client secret for auth flow testing'),
  Options.optional
);

const only = Options.text('only').pipe(
  Options.withDescription('Comma-separated list of categories to scan (e.g., headers,tls,errors)'),
  Options.optional
);

const verbose = Options.boolean('verbose').pipe(
  Options.withDescription('Show progress as probes run'),
  Options.withDefault(false)
);

const format = Options.text('format').pipe(
  Options.withDescription('Output format: json (default) or summary'),
  Options.withDefault('json')
);

const timeout = Options.integer('timeout').pipe(
  Options.withDescription('Per-probe timeout in milliseconds'),
  Options.withDefault(10000)
);

const scanCommand = Command.make(
  'scan',
  { target, openapi, clientId, clientSecret, only, verbose, format, timeout },
  (args) =>
    Effect.gen(function* () {
      const config: ScanConfig = {
        target: args.target,
        openapi: args.openapi._tag === 'Some' ? args.openapi.value : undefined,
        clientId: args.clientId._tag === 'Some' ? args.clientId.value : undefined,
        clientSecret: args.clientSecret._tag === 'Some' ? args.clientSecret.value : undefined,
        categories: args.only._tag === 'Some' ? args.only.value.split(',').map((s: string) => s.trim()) : undefined,
        verbose: args.verbose,
        timeout: args.timeout,
      };

      // Validate target URL
      try {
        new URL(config.target);
      } catch {
        const envelope: Envelope = {
          ok: false,
          command: 'scan',
          error: { message: `Invalid URL: ${config.target}`, code: 'INVALID_URL' },
          fix: 'Provide a valid URL starting with https:// or http://',
          next_actions: [],
        };
        yield* Console.log(JSON.stringify(envelope, null, 2));
        return;
      }

      const scanResult = yield* Effect.tryPromise({
        try: () => scan(config),
        catch: (err) => err instanceof Error ? err : new Error(String(err)),
      }).pipe(Effect.either);

      if (scanResult._tag === 'Left') {
        const err = scanResult.left;
        const isUnreachable = err.message.includes('unreachable');
        const envelope: Envelope = {
          ok: false,
          command: 'scan',
          error: {
            message: err.message,
            code: isUnreachable ? 'TARGET_UNREACHABLE' : 'SCAN_FAILED',
          },
          fix: isUnreachable
            ? 'Check the URL is correct and the server is running. Ensure HTTPS is supported.'
            : 'Check the target URL and try again',
          next_actions: [
            { command: `vet scan ${config.target} --verbose`, description: 'Re-run with verbose output for debugging' },
          ],
        };
        yield* Console.log(JSON.stringify(envelope, null, 2));
        return;
      }

      const report = scanResult.right;

      {
        if (args.format === 'summary') {
          const envelope: Envelope = {
            ok: true,
            command: 'scan',
            result: report,
            next_actions: buildNextActions(config, report),
          };
          // Summary mode: still JSON but trimmed
          const summary = {
            ok: true,
            command: 'scan',
            result: {
              target: report.target,
              scanned_at: report.scanned_at,
              duration_ms: report.duration_ms,
              summary: report.summary,
              endpoints_scanned: report.endpoints_scanned,
              category_statuses: Object.fromEntries(
                Object.entries(report.categories).map(([k, v]) => [k, v.status])
              ),
            },
            next_actions: envelope.next_actions,
          };
          yield* Console.log(JSON.stringify(summary, null, 2));
        } else {
          const envelope: Envelope = {
            ok: true,
            command: 'scan',
            result: report,
            next_actions: buildNextActions(config, report),
          };
          yield* Console.log(JSON.stringify(envelope, null, 2));
        }
      }
    })
);

function buildNextActions(
  config: ScanConfig,
  report: { summary: { fail: number; warn: number }; categories: Record<string, { status: string }> }
): Array<{ command: string; description: string }> {
  const actions: Array<{ command: string; description: string }> = [];

  // Suggest re-scanning failed categories
  const failedCats = Object.entries(report.categories)
    .filter(([, v]) => v.status === 'fail')
    .map(([k]) => k);

  if (failedCats.length > 0) {
    actions.push({
      command: `vet scan ${config.target} --only ${failedCats.join(',')} --verbose`,
      description: `Re-scan ${failedCats.length} failing categories with verbose output`,
    });
  }

  if (!config.verbose) {
    actions.push({
      command: `vet scan ${config.target} --verbose`,
      description: 'Run again with verbose output to see each probe',
    });
  }

  if (report.summary.fail === 0 && report.summary.warn === 0) {
    actions.push({
      command: `vet scan ${config.target} --format summary`,
      description: 'All checks passed! Get a compact summary.',
    });
  }

  return actions;
}

const command = Command.make('vet', {}, () =>
  Effect.gen(function* () {
    const info = {
      ok: true,
      command: 'vet',
      result: {
        name: 'vet',
        version: '0.1.0',
        description: 'CASA Tier 2 / OWASP ASVS security scanner',
        commands: [
          {
            name: 'scan',
            usage: 'vet scan <url> [options]',
            description: 'Run security scan against target URL',
            options: [
              '--openapi <url>     OpenAPI spec URL',
              '--client-id <id>    OAuth client ID',
              '--client-secret <s> OAuth client secret',
              '--only <cats>       Comma-separated categories',
              '--verbose           Show progress',
              '--format <fmt>      json or summary',
              '--timeout <ms>      Per-probe timeout',
            ],
          },
        ],
      },
      next_actions: [
        { command: 'vet scan https://example.com', description: 'Scan a target' },
        { command: 'vet scan https://example.com --verbose', description: 'Scan with progress output' },
      ],
    };
    yield* Console.log(JSON.stringify(info, null, 2));
  })
).pipe(Command.withSubcommands([scanCommand]));

const cli = Command.run(command, {
  name: 'vet',
  version: '0.1.0',
});

// Allow `vet https://example.com` as shorthand for `vet scan https://example.com`
const args = [...process.argv];
const firstNonFlag = args.slice(2).find((a) => !a.startsWith('-'));
if (firstNonFlag && /^https?:\/\//i.test(firstNonFlag) && !args.includes('scan')) {
  args.splice(2, 0, 'scan');
}

cli(args).pipe(Effect.provide(NodeContext.layer), NodeRuntime.runMain);
