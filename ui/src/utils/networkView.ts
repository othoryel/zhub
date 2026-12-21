import type { DiagnosticItem, SubscriptionMeta } from '../types';

export type Target =
  { kind: 'site'; host: string; url: string } | { kind: 'endpoint'; host: string; port: number | null };

export function parseTarget(value: string): Target | null {
  const raw = value.trim();
  if (!raw || /\s/.test(raw) || (/^[a-z][\w+.-]*:\/\//i.test(raw) && !/^https?:\/\//i.test(raw))) return null;
  const explicitUrl = /^https?:\/\//i.test(raw) || /[/?#]/.test(raw);
  const ipv6 = !explicitUrl && !raw.startsWith('[') && raw.split(':').length > 2;
  const address = ipv6 ? '[' + raw + ']' : raw;
  try {
    const url = new URL(/^https?:\/\//i.test(raw) ? raw : 'https://' + address);
    if (!url.hostname || url.username || url.password || url.port === '0') return null;
    const host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
    const portText = address.match(/:(\d+)$/)?.[1];
    if (!explicitUrl && (portText || host.includes(':') || /^\d+\.\d+\.\d+\.\d+$/.test(host))) {
      return { kind: 'endpoint', host, port: portText ? Number(portText) : null };
    }
    if (!explicitUrl && (!host.includes('.') || raw.endsWith(':'))) return null;
    url.hash = '';
    return { kind: 'site', host, url: url.href };
  } catch {
    return null;
  }
}

export function stageText(item: DiagnosticItem, ru: boolean): string {
  const detail = item.detail.trim();
  if (item.ok && (!detail || ['Not reached', 'Timing unavailable'].includes(detail))) {
    return ru ? 'Без замера' : 'Not timed';
  }
  if (item.severity === 'info' || detail === 'Not reached') return ru ? 'Пропущено' : 'Skipped';
  if (!item.ok) return ru ? 'Ошибка' : 'Failed';
  return ru ? detail.replace(/ ms$/, ' мс') : detail;
}

export function trafficInfo(meta?: SubscriptionMeta) {
  const limit = meta?.total;
  if (!limit || limit <= 0) return null;
  const remaining = Math.min(limit, Math.max(0, limit - (meta.upload ?? 0) - (meta.download ?? 0)));
  return { remaining, percent: (100 * remaining) / limit };
}
