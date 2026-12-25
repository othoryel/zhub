import type { ResolvedLang } from '../i18n';
import type { AppState, WarpRouting } from '../types';
import presets from '../../../assets/warp-presets.json';

export function warpServiceNames(routing?: WarpRouting | null): string {
  return routing?.services.map((id) => presets.services[id]?.name ?? id).join(', ') ?? '';
}

export function activeWarpServices(state: AppState): string {
  if (state.mode !== 'vpn' && state.mode !== 'combined') return '';
  return warpServiceNames(state.profiles.find((p) => p.id === state.active_profile)?.warp_routing);
}

// Profile generation owns the warp- prefix. User-visible names can be changed.
export function isGeneratedWarp(id?: string | null): boolean {
  return id?.startsWith('warp-') === true;
}

export function warpStatus(lang: ResolvedLang, transport?: string | null) {
  const ru = lang === 'ru';
  const protocol = transport === 'h3' ? 'HTTP/3 · QUIC' : transport === 'h2' ? 'HTTP/2 · TCP' : '';
  const started = protocol ? 'WARP · MASQUE' : transport === 'reconnecting'
    ? (ru ? 'Переподключение WARP' : 'Reconnecting WARP') : ru ? 'Клиент запущен' : 'Client started';
  const unverified = protocol ? (ru ? 'Туннель проверен · ' : 'Tunnel verified · ') + protocol : ru ? 'Туннель WARP не проверен' : 'WARP tunnel not verified';
  return {
    started,
    unverified,
    active: `${started}. ${unverified}.`,
    ping: ru ? 'ICMP — пинг IP сервера. WG — время последнего ответа WireGuard, если ICMP недоступен.'
      : 'ICMP measures server latency. WG shows the last WireGuard response time if ICMP is blocked.',
    missing: ru ? 'Для подключения WARP установите sing-box в разделе «Компоненты VPN».'
      : 'To connect WARP, install sing-box under VPN components.',
    created: ru ? 'Профиль Cloudflare WARP создан.' : 'Cloudflare WARP profile created.',
  };
}
