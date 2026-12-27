import type { AppRouteRule, AppState } from '../types';

export type HomeMode = 'zapret' | 'vpn' | 'combined';

export function acceptsCombined(kind: string, nativeOnly?: boolean | null): boolean {
  const format = kind.toLowerCase();
  if (nativeOnly === true) return false;
  // Old/unknown summaries must not advertise imported AWG as compatible.
  return format !== 'amneziawg' || nativeOnly === false;
}

export function missingComponent(kind: string, caps: AppState['capabilities'], nativeOnly?: boolean | null): string | null {
  switch (kind.trim().toLowerCase()) {
    case 'amneziawg':
      if (nativeOnly === true) return caps.amneziawg_found ? null : 'AmneziaWG';
      return (caps.singbox_found || caps.amneziawg_found) ? null : 'sing-box';
    default: return caps.singbox_found ? null : 'sing-box';
  }
}

export function missingSingbox(state: AppState | null, mode: string, id?: string): boolean {
  if (!state || state.capabilities.singbox_found) return false;
  if (mode === 'combined') return true;
  if (mode === 'zapret') {
    return state.combined_default_route === 'direct' || state.combined_rules.some((r) => r.route === 'direct')
      || (state.domain_rules ?? []).some((r) => r.route === 'direct');
  }
  return mode === 'vpn' && state.profiles.some(
    (p) => p.id === id && missingComponent(p.kind, state.capabilities, p.native_only) === 'sing-box',
  );
}

export function processKey(value: string, linux: boolean, _combined = false): string {
  const clean = value.trim();
  if (linux) return clean.startsWith('/') ? clean : clean.replace(/\.exe$/i, '');
  return clean.replaceAll('/', '\\').toLowerCase();
}

export const PROTECTED_PROCESSES = [
  'zhub',
  'zhub-daemon',
  'sing-box',
  'winws',
  'winws2',
  'nfqws',
  'nfqws2',
] as const;

export function isProtectedProcess(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  const base = trimmed.split(/[\\/]/).pop() ?? trimmed;
  const stem = base.replace(/\.exe$/i, '').toLowerCase();
  return (PROTECTED_PROCESSES as readonly string[]).includes(stem);
}

export function validProcess(raw: string, linux: boolean): boolean {
  const name = raw.trim();
  if (!name || name === '.' || name === '..' || new TextEncoder().encode(name).length > 512 ||
    /[?*"\p{Cc}]/u.test(name) || /[\\/]$/.test(name)) return false;
  if (!/[\\/:]/.test(name)) return true;
  return linux ? name.startsWith('/') : /^(?:[a-z]:[\\/]|\\\\)/i.test(name);
}

export function splitRules(rules: AppRouteRule[], fallback: string) {
  const exceptions = rules.filter((r) => r.route !== fallback);
  return { exceptions, other: fallback === 'vpn' ? 'Zapret' : 'VPN', main: fallback === 'vpn' ? 'VPN' : 'Zapret' };
}

// The system daemon and the desktop manager have independent revision counters.
// A delayed reply from an old manager must not revive its connection status.
export function acceptState(current: AppState | null, next: AppState, sourceEvent = false): boolean {
  if (!current) return true;
  if (next.platform === 'linux' && current.capabilities.daemon_connected !== next.capabilities.daemon_connected) {
    return sourceEvent;
  }
  return next.revision >= current.revision;
}


export function normalizeDomainRule(raw: string): string | null {
  let value = raw.trim();
  if (value.startsWith('*.')) value = value.slice(2);
  while (value.endsWith('.')) value = value.slice(0, -1);
  if (!value) return null;
  if (value.startsWith('[') && value.endsWith(']')) {
    try { return new URL(`http://${value}/`).hostname.slice(1, -1).toLowerCase(); }
    catch { return null; }
  }
  if ((value.match(/:/g) ?? []).length >= 2) {
    try { return new URL(`http://[${value}]/`).hostname.slice(1, -1).toLowerCase(); }
    catch { return null; }
  }
  if (/^[0-9.]+$/.test(value)) {
    const parts = value.split('.');
    if (parts.length !== 4 || parts.some((x) => !/^(0|[1-9][0-9]*)$/.test(x) || Number(x) > 255)) return null;
    return parts.map((x) => String(Number(x))).join('.');
  }
  if (!/^[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+$/u.test(value)) return null;
  if (value.split('.').some((label) => label.startsWith('-') || label.endsWith('-'))) return null;
  let host: string;
  try { host = new URL(`http://${value}/`).hostname.toLowerCase(); } catch { return null; }
  if (host.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(host)) return null;
  return host;
}

export function validDomain(raw: string): boolean {
  return normalizeDomainRule(raw) !== null;
}
