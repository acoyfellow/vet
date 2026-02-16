// vet – API security scanner types

export interface ProbeResult {
  id: string;           // ASVS control ID (e.g., "V9.1.1")
  category: string;     // Category name (e.g., "security_headers")
  name: string;         // Human-readable check name
  status: 'pass' | 'fail' | 'warn' | 'skip';
  evidence?: string;    // What was found (header value, response snippet)
  remediation?: string; // How to fix (if fail/warn)
  endpoint?: string;    // Which endpoint was probed
  duration_ms?: number; // How long the probe took
}

export interface ScanConfig {
  target: string;
  openapi?: string;
  clientId?: string;
  clientSecret?: string;
  categories?: string[];  // Filter to specific categories
  verbose?: boolean;
  timeout?: number;       // Per-probe timeout in ms (default 10000)
  concurrency?: number;   // Max concurrent probes (default 10)
}

export interface ScanReport {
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

// JSON envelope types

export interface SuccessEnvelope {
  ok: true;
  command: string;
  result: ScanReport;
  next_actions: Array<{ command: string; description: string }>;
}

export interface ErrorEnvelope {
  ok: false;
  command: string;
  error: { message: string; code: string };
  fix: string;
  next_actions: Array<{ command: string; description: string }>;
}

export type Envelope = SuccessEnvelope | ErrorEnvelope;

// Probe function signature – each category module exports one of these
export type ProbeFn = (config: ScanConfig, endpoints: string[]) => Promise<ProbeResult[]>;
