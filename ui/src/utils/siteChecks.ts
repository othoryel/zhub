import type { ProbeResult, SiteDoctorReport } from '../types';
import { parseTarget } from './networkView.ts';

export function customHost(raw: string): string | null {
  const address = parseTarget(raw.trim().replace(/^\*\./, ''));
  if (address?.kind !== 'site' || !address.host.includes('.') || /^\d+\.\d+\.\d+\.\d+$/.test(address.host))
    return null;
  if (
    address.host.length > 253 ||
    !address.host.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
  )
    return null;
  return address.host;
}

export function endpointState(probe: ProbeResult) {
  if (probe.failure_stage === 'isp_redirect') return 'err';
  if (probe.status != null && probe.status >= 500) return 'err';
  if (probe.status != null && probe.status >= 400) return 'warn';
  return probe.ok ? 'ok' : 'err';
}

export function reportState(report: SiteDoctorReport) {
  if (['network_down', 'broken'].includes(report.verdict)) return 'err';
  if (report.verdict !== 'healthy' || report.related?.some((p) => endpointState(p) !== 'ok')) return 'warn';
  return 'ok';
}

export function endpointLabel(url: string, ru: boolean) {
  const u = new URL(url);
  const h = u.hostname;
  if (h === 'store.epicgames.com') return ru?'Магазин':'Store';
  if (h === 'dev.epicgames.com') return ru?'Разработчики':'Developers';
  if (h === 'youtube.googleapis.com') return 'YouTube Data API';
  if (h === 'youtubei.googleapis.com') return ru ? 'Внутренний API' : 'Internal API';
  if (h === 'm.youtube.com') return ru ? 'Мобильный сайт' : 'Mobile site';
  if (h.endsWith('.googlevideo.com')) return ru ? 'Видеосервер' : 'Video server';
  if (h.endsWith('.ytimg.com')) return ru ? 'Миниатюры' : 'Thumbnails';
  if (h.includes('status.')) return ru ? 'Статус сервиса' : 'Service status';
  if (/^(api[s]?\.|youtubei\.)/.test(h) || u.pathname.startsWith('/api/') || h.endsWith('.googleapis.com'))
    return 'API';
  if (h.startsWith('www.')) return ru ? 'Основной сайт' : 'Website';
  if (h.includes('cdn') || h.includes('static') || h.includes('twimg.')) return 'CDN';
  return ru ? 'Сервис' : 'Service';
}
