import type { ProbeResult } from '../types';

/** Mirrors `crates/zhub-core/src/engine.rs::PROBE_DEGRADED_MS`. */
export const PROBE_DEGRADED_MS = 3_000;

export type ServiceHealthKind = 'ok' | 'degraded' | 'fail' | 'pending';

export interface ServiceProbeSummary {
  health: ServiceHealthKind;
  representative: ProbeResult | null;
  throughputKbps: number | null;
  udpOk: boolean | null;
  failedCount: number;
  totalCount: number;
}

export function isProbeFailed(p: ProbeResult): boolean {
  return !p.ok || p.failure_stage === 'isp_redirect';
}

export function isProbeDegraded(p: ProbeResult): boolean {
  return !isProbeFailed(p) && p.ms >= PROBE_DEGRADED_MS;
}

export function isRedirectProbe(p: ProbeResult | null): boolean {
  if (!p || !isProbeFailed(p)) return false;
  return (
    p.failure_stage.toLowerCase().includes('redirect') ||
    p.error.toLowerCase().includes('redirect') ||
    p.detail.toLowerCase().includes('redirect')
  );
}

export function probeHostname(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return rawUrl;
  }
}

export function summarizeServiceProbes(probes: ProbeResult[]): ServiceProbeSummary {
  if (!probes || probes.length === 0) {
    return {
      health: 'pending',
      representative: null,
      throughputKbps: null,
      udpOk: null,
      failedCount: 0,
      totalCount: 0,
    };
  }

  let throughputKbps: number | null = null;
  let udpOk: boolean | null = null;
  for (const p of probes) {
    if (throughputKbps === null && p.ok && p.throughput_kbps !== null && p.throughput_kbps !== undefined) {
      throughputKbps = p.throughput_kbps;
    }
    if (udpOk === null && p.udp_ok !== null && p.udp_ok !== undefined) {
      udpOk = p.udp_ok;
    }
  }

  const failed = probes.filter(isProbeFailed);
  if (failed.length > 0) {
    const redir = failed.find((p) => p.failure_stage === 'isp_redirect');
    const slowestFailed = failed.reduce((best, cur) => (cur.ms > best.ms ? cur : best), failed[0]);
    return {
      health: 'fail',
      representative: redir ?? slowestFailed,
      throughputKbps,
      udpOk,
      failedCount: failed.length,
      totalCount: probes.length,
    };
  }

  const slowest = probes.reduce((best, cur) => (cur.ms > best.ms ? cur : best), probes[0]);
  const health: ServiceHealthKind = slowest.ms >= PROBE_DEGRADED_MS ? 'degraded' : 'ok';

  return {
    health,
    representative: slowest,
    throughputKbps,
    udpOk,
    failedCount: 0,
    totalCount: probes.length,
  };
}
