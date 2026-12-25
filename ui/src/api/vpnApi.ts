import { invoke, isTauri } from '@tauri-apps/api/core';
import type {
  AppState,
  CaptureSessionStatus,
  DeviceIdentity,
  ImportVpnResult,
  LocalProfilePreview,
  SubProxyCreateResult,
  SubProxyStatus,
  SubProxySyncPayload,
} from '../types';
import {
  nowSec,
  mockState,
  setRunningCombinedRules,
  mockPolicyKey,
  cloneState,
  bumpAndEmit,
  sleep,
} from './mockState';

export const vpnApi = {
  async previewLocalVpnProfile(text: string): Promise<LocalProfilePreview> {
    if (isTauri()) return invoke<LocalProfilePreview>('preview_local_vpn_profile', { text });
    // Browser preview cannot run the actual native parser. Do not certify a
    // configuration using a looser synthetic parser.
    throw new Error('Desktop profile validation required');
  },

  async importVpnProfiles(text: string, name: string | null): Promise<ImportVpnResult> {
    if (isTauri()) return invoke<ImportVpnResult>('import_vpn_profiles', { text, name });
    const lines = text.split(/\r?\n/);
    const added: string[] = [];
    const rejected: string[] = [];
    for (const [index, rawLine] of lines.entries()) {
      const line = rawLine.trim();
      if (!line) continue;
      if (/^(vless|vmess|trojan|ss):\/\//i.test(line)) {
        const kind = line.split('://')[0].toLowerCase();
        mockState.profiles.push({
          id: `vpn-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          name: name?.trim() || `${kind.toUpperCase()} profile ${mockState.profiles.length + 1}`,
          kind,
          server: 'imported.example.net',
          port: 443,
          ping: null,
        });
        added.push(line);
      } else {
        rejected.push(`Line ${index + 1}: unrecognized profile`);
      }
    }
    const state = bumpAndEmit({ name: 'vpn', detail: `Imported ${added.length} VPN profiles`, ok: added.length > 0 });
    return { added: added.length, rejected, state };
  },

  async fetchVpnSubscription(url: string): Promise<ImportVpnResult> {
    if (isTauri()) return invoke<ImportVpnResult>('fetch_vpn_subscription', { url });
    await sleep(300);
    let host = 'subscription.example.net';
    try {
      host = new URL(url).hostname || host;
    } catch {
      // keep fallback host
    }
    const subId = `sub_${Date.now().toString(36)}`;
    mockState.profiles.push({
      id: `vpn-sub-${Date.now()}`,
      name: 'Subscription · Finland',
      kind: 'vless',
      server: `fi-hel-01.${host}`,
      port: 443,
      ping: { ok: true, ms: 46, error: '', tested_at: nowSec() },
      source_group: host,
      subscription_id: subId,
      source_host: host,
    });
    const state = bumpAndEmit({ name: 'vpn', detail: `Fetched subscription from ${host}`, ok: true });
    return { added: 1, rejected: [], state };
  },

  async pickVpnImportFile(): Promise<{ name: string; text: string } | null> {
    if (isTauri()) return invoke<{ name: string; text: string } | null>('pick_vpn_import_file');
    return null;
  },

  async importVpnSmart(text: string, name?: string | null): Promise<ImportVpnResult> {
    if (isTauri()) return invoke<ImportVpnResult>('import_vpn_smart', { text, name: name ?? null });
    await sleep(220);
    const trimmed = text.trim();
    if (!trimmed) {
      return { added: 0, rejected: [], state: cloneState() };
    }

    const customGroup = name?.trim() || null;
    const rejected: string[] = [];
    let added = 0;

    // Detect multi-line config files (WireGuard/AWG, OpenVPN, JSON, Clash YAML)
    if (/^[ \t]*\[Interface\][ \t]*(?:#.*)?$/im.test(trimmed) && /^[ \t]*\[Peer\][ \t]*(?:#.*)?$/im.test(trimmed)) {
      const isAwg = /^[ \t]*(?:Jc|Jmin|Jmax|S[1-4]|H[1-4]|I[1-5])[ \t]*=/im.test(trimmed);
      const endpoint = trimmed.match(/^[ \t]*Endpoint[ \t]*=[ \t]*([^\s#@/?\\]+)[ \t]*(?:#.*)?$/im)?.[1];
      let peer: URL;
      try {
        peer = new URL('udp://' + (endpoint ?? ''));
        if (!peer.hostname || !Number(peer.port)) throw new Error();
      } catch {
        return { added: 0, rejected: ['Invalid or missing Peer Endpoint'], state: cloneState() };
      }
      mockState.profiles.push({
        id: `vpn-cfg-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        name: customGroup || (isAwg ? 'AmneziaWG Config' : 'WireGuard Config'),
        kind: isAwg ? 'amneziawg' : 'wireguard',
        server: peer.hostname.replace(/^\[|\]$/g, ''),
        port: Number(peer.port),
        ping: null,
        source_group: customGroup,
        subscription_id: null,
        source_host: null,
      });
      added += 1;
    } else if (/^\s*client\b/m.test(trimmed) && /^\s*remote\s+/m.test(trimmed)) {
      const remoteMatch = trimmed.match(/^\s*remote\s+(\S+)(?:\s+(\d+))?/m);
      mockState.profiles.push({
        id: `vpn-ovpn-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        name: customGroup || 'OpenVPN Profile',
        kind: 'openvpn',
        server: remoteMatch?.[1] || 'ovpn.imported.net',
        port: remoteMatch?.[2] ? parseInt(remoteMatch[2], 10) : 1194,
        ping: null,
        source_group: customGroup,
        subscription_id: null,
        source_host: null,
      });
      added += 1;
    } else if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      mockState.profiles.push({
        id: `vpn-json-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        name: customGroup || 'JSON Outbound',
        kind: 'vless',
        server: 'json.imported.net',
        port: 443,
        ping: null,
        source_group: customGroup,
        subscription_id: null,
        source_host: null,
      });
      added += 1;
    } else if (/^\s*proxies\s*:/m.test(trimmed)) {
      mockState.profiles.push({
        id: `vpn-clash-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        name: customGroup || 'Clash Node 1',
        kind: 'trojan',
        server: 'clash.imported.net',
        port: 443,
        ping: null,
        source_group: customGroup,
        subscription_id: null,
        source_host: null,
      });
      added += 1;
    } else {
      const lines = text.split(/\r?\n/);
      const subPattern =
        /^(https:\/\/(?!.*@)|happ:\/\/add\/|v2raytun:\/\/|hiddify:\/\/|clash:\/\/|sub:\/\/|streisand:\/\/|v2rayng:\/\/)/i;
      const uriPattern =
        /^(vless|vmess|trojan|ss|hy2|hysteria2|hysteria|tuic|anytls|wg|wireguard|awg|vpn|socks5|socks|http|https|ssh):\/\//i;

      for (const [index, rawLine] of lines.entries()) {
        const line = rawLine.trim();
        if (!line) continue;
        if (/^happ:\/\/crypt/i.test(line)) {
          rejected.push(`Line ${index + 1}: unsupported encrypted profile link`);
          continue;
        }
        if (subPattern.test(line)) {
          let host = 'sub.example.net';
          try {
            const inner = line.replace(/^(happ:\/\/add\/|v2raytun:\/\/import\/|hiddify:\/\/import\/|sub:\/\/)/i, '');
            host = new URL(inner.startsWith('http') ? inner : line).hostname || host;
          } catch {
            // keep fallback host
          }
          const subId = `sub_${Date.now().toString(36)}_${Math.floor(Math.random() * 999)}`;
          const groupTitle = customGroup || host;
          mockState.profiles.push(
            {
              id: `vpn-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
              name: `${groupTitle} · Germany`,
              kind: 'vless',
              server: `de-01.${host}`,
              port: 443,
              ping: { ok: true, ms: 44, error: '', tested_at: nowSec() },
              source_group: groupTitle,
              subscription_id: subId,
              source_host: host,
            },
            {
              id: `vpn-${Date.now() + 1}-${Math.floor(Math.random() * 10000)}`,
              name: `${groupTitle} · Netherlands`,
              kind: 'hy2',
              server: `nl-01.${host}`,
              port: 8443,
              ping: { ok: true, ms: 58, error: '', tested_at: nowSec() },
              source_group: groupTitle,
              subscription_id: subId,
              source_host: host,
            },
          );
          added += 2;
        } else if (uriPattern.test(line)) {
          const rawScheme = line.split('://')[0].toLowerCase();
          const kind = rawScheme === 'hysteria2' ? 'hy2' : rawScheme === 'wg' ? 'wireguard' : rawScheme;
          const hashIdx = line.indexOf('#');
          // URLSearchParams decodes malformed UTF-8 lossily, like the native label parser.
          // Preserve literal + and &; a display fragment is not a form query.
          const remark = hashIdx < 0 ? '' : (new URLSearchParams(
            'label=' + line.slice(hashIdx + 1).replace(/\+/g, '%2B').replace(/&/g, '%26'),
          ).get('label') ?? '').trim();
          mockState.profiles.push({
            id: `vpn-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
            name: remark || `${kind.toUpperCase()} · Node ${mockState.profiles.length + 1}`,
            kind,
            server: 'imported.example.net',
            port: 443,
            ping: null,
            source_group: customGroup,
            subscription_id: null,
            source_host: null,
          });
          added += 1;
        } else {
          rejected.push(`Line ${index + 1}: unrecognized profile`);
        }
      }
    }

    const state = bumpAndEmit({
      name: 'vpn',
      detail: `Smart-imported ${added} VPN profile(s)`,
      ok: added > 0,
    });
    return { added, rejected, state };
  },

  async refreshVpnSubscription(subscriptionId: string): Promise<ImportVpnResult> {
    if (isTauri()) {
      return invoke<ImportVpnResult>('refresh_vpn_subscription', {
        subscription_id: subscriptionId,
      });
    }
    await sleep(350);
    const matching = mockState.profiles.filter((p) => p.subscription_id === subscriptionId);
    if (matching.length === 0) {
      throw new Error(`Subscription ${subscriptionId} not found`);
    }
    for (const prof of matching) {
      prof.ping = {
        ok: true,
        ms: Math.round(32 + Math.random() * 65),
        error: '',
        tested_at: nowSec(),
      };
    }
    const state = bumpAndEmit({
      name: 'vpn',
      detail: `Refreshed subscription ${matching[0].source_group || subscriptionId} (${matching.length} nodes)`,
      ok: true,
    });
    return { added: matching.length, rejected: [], state };
  },

  async subProxyStatus(): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_status');
    }
    return { running: false, port: 17890, allow_lan: false, lan_ip: null, entries: [], spoof_enabled: false, spoof_identity: null };
  },

  async subProxyCreate(
    url: string,
    customHwid?: string | null,
    name?: string | null,
  ): Promise<SubProxyCreateResult> {
    if (isTauri()) {
      return invoke<SubProxyCreateResult>('sub_proxy_create', {
        url,
        custom_hwid: customHwid || null,
        name: name || null,
      });
    }
    const id = Math.random().toString(16).slice(2, 18);
    const hwid = customHwid?.trim() || crypto.randomUUID();
    const entry = {
      id,
      name: name?.trim() || 'Demo Sub',
      source_host: 'example.com',
      hwid,
      local_url: `http://127.0.0.1:17890/sub/${id}`,
      lan_url: null,
      created_at: nowSec(),
      request_count: 0,
    };
    return {
      entry,
      status: { running: true, port: 17890, allow_lan: false, lan_ip: null, entries: [entry], spoof_enabled: false, spoof_identity: null },
    };
  },

  async subProxyUpdateHwid(id: string, customHwid?: string | null): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_update_hwid', {
        id,
        custom_hwid: customHwid || null,
      });
    }
    return { running: false, port: 17890, allow_lan: false, lan_ip: null, entries: [], spoof_enabled: false, spoof_identity: null };
  },

  async subProxyDelete(id: string): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_delete', { id });
    }
    return { running: false, port: 17890, allow_lan: false, lan_ip: null, entries: [], spoof_enabled: false, spoof_identity: null };
  },

  async subProxySetAllowLan(allowLan: boolean): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_set_allow_lan', { allow_lan: allowLan });
    }
    return {
      running: false,
      port: 17890,
      allow_lan: allowLan,
      lan_ip: null,
      entries: [],
      spoof_enabled: false,
      spoof_identity: null,
    };
  },

  async subProxySyncPayload(id: string): Promise<SubProxySyncPayload> {
    if (isTauri()) {
      return invoke<SubProxySyncPayload>('sub_proxy_sync_payload', { id });
    }
    return { sync_uri: `zhub-sync://v1?data=demo`, name: 'Demo', hwid: 'demo' };
  },

  async subProxyStartCapture(): Promise<CaptureSessionStatus> {
    if (isTauri()) {
      return invoke<CaptureSessionStatus>('sub_proxy_start_capture');
    }
    return {
      active: false,
      capture_url: null,
      lan_ip: null,
      port: null,
      expires_at: null,
      captured: null,
      last_browser_hit: null,
    };
  },

  async subProxyCaptureStatus(): Promise<CaptureSessionStatus> {
    if (isTauri()) {
      return invoke<CaptureSessionStatus>('sub_proxy_capture_status');
    }
    return {
      active: false,
      capture_url: null,
      lan_ip: null,
      port: null,
      expires_at: null,
      captured: null,
      last_browser_hit: null,
    };
  },

  async subProxyStopCapture(): Promise<CaptureSessionStatus> {
    if (isTauri()) {
      return invoke<CaptureSessionStatus>('sub_proxy_stop_capture');
    }
    return {
      active: false,
      capture_url: null,
      lan_ip: null,
      port: null,
      expires_at: null,
      captured: null,
      last_browser_hit: null,
    };
  },

  async subProxySetSpoofIdentity(
    identity: DeviceIdentity,
    enabled: boolean,
  ): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_set_spoof_identity', { identity, enabled });
    }
    return {
      running: false,
      port: 17890,
      allow_lan: false,
      lan_ip: null,
      entries: [],
      spoof_enabled: enabled,
      spoof_identity: identity,
    };
  },

  async subProxySetSpoofEnabled(enabled: boolean): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_set_spoof_enabled', { enabled });
    }
    return {
      running: false,
      port: 17890,
      allow_lan: false,
      lan_ip: null,
      entries: [],
      spoof_enabled: enabled,
      spoof_identity: null,
    };
  },

  async subProxyClearSpoofIdentity(): Promise<SubProxyStatus> {
    if (isTauri()) {
      return invoke<SubProxyStatus>('sub_proxy_clear_spoof_identity');
    }
    return {
      running: false,
      port: 17890,
      allow_lan: false,
      lan_ip: null,
      entries: [],
      spoof_enabled: false,
      spoof_identity: null,
    };
  },

  async deleteVpnGroup(groupKey: string): Promise<AppState> {
    if (isTauri()) {
      return invoke<AppState>('delete_vpn_group', { group_key: groupKey });
    }
    const before = mockState.profiles.length;
    mockState.profiles = mockState.profiles.filter((p) => {
      if (groupKey.startsWith('sub:')) {
        return p.subscription_id !== groupKey.slice(4);
      }
      if (groupKey.startsWith('group:')) {
        return Boolean(p.subscription_id) || p.source_group !== groupKey.slice(6);
      }
      if (groupKey === 'manual') {
        return Boolean(p.subscription_id) || Boolean(p.source_group);
      }
      return true;
    });
    if (
      mockState.active_profile &&
      !mockState.profiles.some((p) => p.id === mockState.active_profile)
    ) {
      mockState.active_profile = null;
      mockState.mode = 'off';
      mockState.zapret_active = false;
      mockState.combined_pending = false;
    }
    if (!mockState.profiles.some((p) => p.id === mockState.combined_profile)) mockState.combined_profile = null;
    const removed = before - mockState.profiles.length;
    return bumpAndEmit({
      name: 'vpn',
      detail: `Deleted VPN group ${groupKey} (${removed} profile(s))`,
      ok: true,
    });
  },

  async installSingbox(): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('install_singbox');
    await sleep(400);
    mockState.capabilities.singbox_found = true;
    mockState.capabilities.vpn = true;
    return bumpAndEmit({ name: 'vpn', detail: 'Installed official sing-box', ok: true });
  },

  async connectVpn(id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('connect_vpn', { id });
    mockState.active_profile = id;
    mockState.combined_pending = false;
    mockState.mode = 'vpn';
    mockState.tunnel_started_at = nowSec();
    setRunningCombinedRules(mockPolicyKey());
    mockState.zapret_active = false;
    return bumpAndEmit({ name: 'vpn', detail: `Connected VPN profile ${id}`, ok: true });
  },

  async pingVpnBatch(ids: string[]): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('ping_vpn_batch', { ids });
    throw new Error('ICMP is available only in the desktop app.');
  },

  async pingVpn(id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('ping_vpn', { id });
    throw new Error('ICMP is available only in the desktop app.');
  },

  async deleteVpn(id: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('delete_vpn', { id });
    mockState.profiles = mockState.profiles.filter((p) => p.id !== id);
    if (mockState.combined_profile === id) mockState.combined_profile = null;
    if (mockState.active_profile === id) {
      mockState.active_profile = null;
      mockState.zapret_active = false;
      mockState.combined_pending = false;
      mockState.mode = 'off';
    }
    return bumpAndEmit({ name: 'vpn', detail: `Deleted VPN profile ${id}`, ok: true });
  },

  async exportEncryptedBackup(passphrase: string): Promise<string> {
    if (isTauri()) return invoke<string>('export_encrypted_backup', { passphrase });
    throw new Error('Backups are available in the ZHub desktop app.');
  },

  async importEncryptedBackup(base64_blob: string, passphrase: string): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('import_encrypted_backup', { base64_blob, passphrase });
    throw new Error('Backups are available in the ZHub desktop app.');
  },

  async generateWarpProfile(
    format: 'wireguard' | 'amneziawg' | 'masque-accepted' = 'amneziawg',
    options?: import('../types').WarpGeneratorOptions,
  ): Promise<AppState> {
    if (isTauri()) return invoke<AppState>('generate_warp_profile', { format, options: options ?? null });
    await sleep(300);
    if (format === 'masque-accepted') throw new Error('MASQUE requires the desktop app');
    const baseName = format === 'wireguard' ? 'Cloudflare WARP' : 'Cloudflare WARP (AmneziaWG)';
    const names = new Set(mockState.profiles.map((p) => p.name));
    let name = baseName;
    for (let n = 2; names.has(name); n++) name = `${baseName} (${n})`;
    let n = mockState.profiles.length + 1;
    while (mockState.profiles.some((p) => p.id === `warp-mock-${n}`)) n++;
    mockState.profiles = [
      ...mockState.profiles,
      {
        id: `warp-mock-${n}`,
        name,
        // The exposed built-in WireGuard and AmneziaWG formats both produce
        // a managed WireGuard endpoint in the desktop backend. Native .conf
        // imports are a separate format, not a matching profile by name.
        kind: 'wireguard',
        server: '188.114.96.1',
        port: 2408,
        ping: null,
        source_group: 'Cloudflare WARP',
      },
    ];
    return bumpAndEmit({
      name: 'vpn',
      detail: `Generated ${name} profile`,
      ok: true,
    });
  },

};
