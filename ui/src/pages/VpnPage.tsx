import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronDown,
  Copy,
  Download,
  FileUp,
  Link2,
  Loader2,
  Power,
  RefreshCw,
  Shield,
  Trash2,
  X,
} from 'lucide-react';
import { Hint } from '../components/Hint';
import { acceptsCombined } from '../utils/routing';
import { VpnComponents } from '../components/VpnComponents';
import { api } from '../api';
import { t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { VpnProfileSummary } from '../types';

type SortMode = 'source' | 'ping';

const COLLAPSED_GROUPS_STORAGE_KEY = 'zhub.vpn.collapsed_groups';

interface ProfileGroup {
  key: string;
  title: string;
  sourceHost: string | null;
  isSubscription: boolean;
  subscriptionId: string | null;
  profiles: VpnProfileSummary[];
}

function loadCollapsedGroups(): string[] {
  try {
    const raw = window.localStorage.getItem(COLLAPSED_GROUPS_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((item): item is string => typeof item === 'string');
    }
  } catch {
    // ignore storage errors
  }
  return [];
}

function saveCollapsedGroups(keys: string[]): void {
  try {
    window.localStorage.setItem(COLLAPSED_GROUPS_STORAGE_KEY, JSON.stringify(keys));
  } catch {
    // ignore storage errors
  }
}

function formatProtocolBadge(kind: string): string {
  const k = kind.trim().toLowerCase();
  switch (k) {
    case 'vless':
      return 'VLESS';
    case 'vmess':
      return 'VMESS';
    case 'trojan':
      return 'TROJAN';
    case 'ss':
    case 'shadowsocks':
      return 'SS';
    case 'hy2':
    case 'hysteria2':
      return 'HY2';
    case 'hy1':
    case 'hysteria':
    case 'hysteria1':
      return 'HY1';
    case 'tuic':
      return 'TUIC';
    case 'anytls':
      return 'ANYTLS';
    case 'wg':
    case 'wireguard':
      return 'WG';
    case 'awg':
    case 'amneziawg':
      return 'AWG';
    case 'ovpn':
    case 'openvpn':
      return 'OVPN';
    case 'socks':
    case 'socks5':
      return 'SOCKS';
    case 'http':
    case 'https':
      return 'HTTP';
    case 'ssh':
      return 'SSH';
    default:
      return k ? k.toUpperCase() : 'VPN';
  }
}

function vpnCopy(lang: ResolvedLang, isLinux: boolean) {
  switch (lang) {
    case 'ru':
      return {
        importPlaceholder:
          'Вставьте HTTPS-подписку, happ://add/…, v2raytun://…, hiddify://…, ссылки vless:// / hy2:// / tuic:// / ss:// / wg:// / vpn://, JSON, Clash YAML, .conf, .ovpn или Base64…',
        importNamePlaceholder: 'Название группы / профиля (необязательно)',
        fromFile: 'Из файла',
        rejectedTitle: 'Отклонённые строки',
        dismiss: 'Скрыть',
        disconnect: 'Отключить',
        installSingbox: 'Установить sing-box',
        downloadAwg: isLinux ? 'amneziawg-tools' : 'Скачать AmneziaWG',
        downloadAwgTitle: isLinux
          ? 'Требуется awg-quick: установите amneziawg-tools и amneziawg-dkms (AUR на Arch Linux) или соберите из релизов'
          : undefined,
        openvpnHintArch: 'Не найден: sudo pacman -S openvpn',
        openvpnHintOther: 'Не найден: установите пакет openvpn',
        daemonWarnTitle: 'Для TUN и AmneziaWG нужен zhub-daemon.service',
        daemonWarnDesc:
          'Без прав root или активной службы zhub-daemon.service невозможно создавать сетевой интерфейс TUN и подключать профили AmneziaWG / OpenVPN.',
        daemonReconnect: 'Переподключить',
        formatsHint:
          'Поддерживаются: HTTPS-подписки, happ://add/…, v2raytun://, hiddify://, clash://, sub://, vless, vmess, trojan, ss, hy2, hysteria, tuic, anytls, wg/awg (.conf), vpn://, socks5, http(s), ssh, OpenVPN (.ovpn), JSON, Clash YAML и Base64.',
        happNote:
          'Примечание: открытые ссылки happ://add/… импортируются напрямую; зашифрованные happ://crypt* защищены ключом приложения Happ и не могут быть расшифрованы внешним клиентом.',
        profilesCount: 'Профили',
        sortSource: 'По источнику',
        sortPing: 'По пингу',
        collapseAll: 'Свернуть все',
        expandAll: 'Развернуть все',
        manualGroup: 'Добавленные вручную',
        subFallback: 'HTTPS-подписка',
        serversUnit: 'серв.',
        refreshSub: 'Обновить',
        pingGroup: 'Пинг',
        deleteGroup: 'Удалить группу',
        confirmDelete: 'Удалить?',
        subRefreshed: (count: number) => `Подписка обновлена · ${count} серв.`,
        fileReadError: 'Не удалось прочитать файл',
      };
    default:
      return {
        importPlaceholder:
          'Paste HTTPS subscription, happ://add/…, v2raytun://…, hiddify://…, vless:// / hy2:// / tuic:// / ss:// / wg:// / vpn:// links, JSON, Clash YAML, .conf, .ovpn, or Base64…',
        importNamePlaceholder: 'Group / profile name (optional)',
        fromFile: 'From file',
        rejectedTitle: 'Rejected lines',
        dismiss: 'Dismiss',
        disconnect: 'Disconnect',
        installSingbox: 'Install sing-box',
        downloadAwg: isLinux ? 'amneziawg-tools' : 'Download AmneziaWG',
        downloadAwgTitle: isLinux
          ? 'Requires awg-quick: install amneziawg-tools and amneziawg-dkms (AUR on Arch Linux) or grab a release'
          : undefined,
        openvpnHintArch: 'Missing: sudo pacman -S openvpn',
        openvpnHintOther: 'Missing: install openvpn via your package manager',
        daemonWarnTitle: 'TUN and AmneziaWG require zhub-daemon.service',
        daemonWarnDesc:
          'Without root privileges or an active zhub-daemon.service, zhub cannot create TUN interfaces or connect AmneziaWG / OpenVPN tunnels.',
        daemonReconnect: 'Reconnect',
        formatsHint:
          'Supports HTTPS subscriptions, happ://add/…, v2raytun://, hiddify://, clash://, sub://, vless, vmess, trojan, ss, hy2, hysteria, tuic, anytls, wg/awg (.conf), vpn://, socks5, http(s), ssh, OpenVPN (.ovpn), JSON, Clash YAML, and Base64.',
        happNote:
          'Note: plain happ://add/… links import directly; encrypted happ://crypt* links are locked to the Happ app and cannot be decrypted by external clients.',
        profilesCount: 'Profiles',
        sortSource: 'By source',
        sortPing: 'By ping',
        collapseAll: 'Collapse all',
        expandAll: 'Expand all',
        manualGroup: 'Manual profiles',
        subFallback: 'HTTPS subscription',
        serversUnit: 'srv.',
        refreshSub: 'Refresh',
        pingGroup: 'Ping',
        deleteGroup: 'Delete group',
        confirmDelete: 'Delete?',
        subRefreshed: (count: number) => `Subscription refreshed · ${count} servers`,
        fileReadError: 'Failed to read file',
      };
  }
}

export function VpnPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const applyState = useZhubStore((s) => s.applyState);
  const showToast = useZhubStore((s) => s.showToast);
  const connectVpn = useZhubStore((s) => s.connectVpn);
  const connectCombined = useZhubStore((s) => s.connectCombined);
  const pingVpn = useZhubStore((s) => s.pingVpn);
  const deleteVpn = useZhubStore((s) => s.deleteVpn);
  const deleteVpnGroup = useZhubStore((s) => s.deleteVpnGroup);
  const setMode = useZhubStore((s) => s.setMode);
  const reconnectDaemon = useZhubStore((s) => s.reconnectDaemon);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const confirmTimerRef = useRef<number | null>(null);

  const [importText, setImportText] = useState('');
  const [importName, setImportName] = useState('');
  const [importing, setImporting] = useState(false);
  const [reconnectingDaemon, setReconnectingDaemon] = useState(false);
  const [copiedDaemonCmd, setCopiedDaemonCmd] = useState(false);
  const [rejectedLines, setRejectedLines] = useState<string[]>([]);

  const [sortMode, setSortMode] = useState<SortMode>('source');
  const [collapsedGroups, setCollapsedGroups] = useState<string[]>(() => loadCollapsedGroups());

  const [pingingIds, setPingingIds] = useState<Record<string, boolean>>({});
  const [pingingGroupKey, setPingingGroupKey] = useState<string | null>(null);
  const [refreshingSubId, setRefreshingSubId] = useState<string | null>(null);
  const [deletingGroupKey, setDeletingGroupKey] = useState<string | null>(null);
  const [confirmDeleteGroupKey, setConfirmDeleteGroupKey] = useState<string | null>(null);
  const [connectingId, setConnectingId] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      if (confirmTimerRef.current !== null) {
        window.clearTimeout(confirmTimerRef.current);
      }
    };
  }, []);

  const [componentsOpen,setComponentsOpen]=useState(false);
  const isLinux = state?.platform === 'linux';
  const copy = vpnCopy(lang, isLinux);
  const profiles = state?.profiles ?? [];

  const groups = useMemo<ProfileGroup[]>(() => {
    const map = new Map<string, ProfileGroup>();
    for (const prof of profiles) {
      let key: string;
      let title: string;
      let sourceHost: string | null = null;
      let isSubscription = false;
      let subscriptionId: string | null = null;

      if (prof.subscription_id) {
        key = `sub:${prof.subscription_id}`;
        title = prof.source_group?.trim() || prof.source_host?.trim() || copy.subFallback;
        sourceHost =
          prof.source_host?.trim() && prof.source_host.trim() !== title
            ? prof.source_host.trim()
            : null;
        isSubscription = true;
        subscriptionId = prof.subscription_id;
      } else if (prof.source_group?.trim()) {
        const grp = prof.source_group.trim();
        key = `group:${grp}`;
        title = grp;
      } else {
        key = 'manual';
        title = copy.manualGroup;
      }

      const existing = map.get(key);
      if (existing) {
        existing.profiles.push(prof);
      } else {
        map.set(key, {
          key,
          title,
          sourceHost,
          isSubscription,
          subscriptionId,
          profiles: [prof],
        });
      }
    }

    const result = Array.from(map.values());
    if (sortMode === 'ping') {
      for (const group of result) {
        group.profiles = [...group.profiles].sort((a, b) => {
          const aOk = Boolean(a.ping?.ok && a.ping.ms !== null);
          const bOk = Boolean(b.ping?.ok && b.ping.ms !== null);
          if (aOk && bOk) {
            return (a.ping!.ms as number) - (b.ping!.ms as number);
          }
          if (aOk) return -1;
          if (bOk) return 1;
          return 0;
        });
      }
    }
    return result;
  }, [profiles, sortMode, copy.manualGroup, copy.subFallback]);

  if (!state) return null;

  const collapsedSet = new Set(collapsedGroups);
  const allCollapsed =
    groups.length > 0 && groups.every((group) => collapsedSet.has(group.key));

  const updateCollapsed = (next: string[]) => {
    setCollapsedGroups(next);
    saveCollapsedGroups(next);
  };

  const toggleGroup = (groupKey: string) => {
    if (collapsedSet.has(groupKey)) {
      updateCollapsed(collapsedGroups.filter((k) => k !== groupKey));
    } else {
      updateCollapsed([...collapsedGroups, groupKey]);
    }
  };

  const toggleCollapseAll = () => {
    if (allCollapsed) {
      updateCollapsed([]);
    } else {
      updateCollapsed(groups.map((g) => g.key));
    }
  };

  const handleImport = async () => {
    const raw = importText.trim();
    if (!raw) return;
    setImporting(true);
    try {
      const res = await api.importVpnSmart(raw, importName.trim() || null);
      applyState(res.state);
      setImportText('');
      setImportName('');
      setRejectedLines(res.rejected);
      const msg =
        res.rejected.length > 0
          ? `${t(lang, 'vpn.imported', { added: res.added })} · ${t(lang, 'vpn.rejected', { count: res.rejected.length })}`
          : t(lang, 'vpn.imported', { added: res.added });
      showToast(msg, res.added > 0 ? 'ok' : 'error');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setImporting(false);
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const content = await file.text();
      setImportText(content);
      if (!importName.trim()) {
        const stem = file.name.replace(/\.[^.]+$/, '').trim();
        if (stem) setImportName(stem);
      }
    } catch {
      showToast(copy.fileReadError, 'error');
    }
  };

  const handlePing = async (id: string) => {
    setPingingIds((prev) => ({ ...prev, [id]: true }));
    try {
      await pingVpn(id);
    } finally {
      setPingingIds((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
    }
  };

  const handlePingGroup = async (group: ProfileGroup) => {
    if (pingingGroupKey) return;
    setPingingGroupKey(group.key);
    try {
      const ids = group.profiles.map((p) => p.id);
      const batchSize = 4;
      for (let i = 0; i < ids.length; i += batchSize) {
        const batch = ids.slice(i, i + batchSize);
        setPingingIds((prev) => {
          const next = { ...prev };
          for (const id of batch) next[id] = true;
          return next;
        });
        await Promise.allSettled(
          batch.map(async (id) => {
            try {
              await pingVpn(id);
            } finally {
              setPingingIds((prev) => {
                const next = { ...prev };
                delete next[id];
                return next;
              });
            }
          }),
        );
      }
    } finally {
      setPingingGroupKey(null);
    }
  };

  const handleRefreshSubscription = async (subscriptionId: string) => {
    if (refreshingSubId) return;
    setRefreshingSubId(subscriptionId);
    try {
      const res = await api.refreshVpnSubscription(subscriptionId);
      applyState(res.state);
      setRejectedLines(res.rejected);
      showToast(copy.subRefreshed(res.added), 'ok');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setRefreshingSubId(null);
    }
  };

  const handleDeleteGroupClick = async (groupKey: string) => {
    if (confirmDeleteGroupKey !== groupKey) {
      setConfirmDeleteGroupKey(groupKey);
      if (confirmTimerRef.current !== null) {
        window.clearTimeout(confirmTimerRef.current);
      }
      confirmTimerRef.current = window.setTimeout(() => {
        setConfirmDeleteGroupKey(null);
        confirmTimerRef.current = null;
      }, 4000);
      return;
    }

    if (confirmTimerRef.current !== null) {
      window.clearTimeout(confirmTimerRef.current);
      confirmTimerRef.current = null;
    }
    setConfirmDeleteGroupKey(null);
    setDeletingGroupKey(groupKey);
    try {
      await deleteVpnGroup(groupKey);
      if (collapsedSet.has(groupKey)) {
        updateCollapsed(collapsedGroups.filter((k) => k !== groupKey));
      }
    } finally {
      setDeletingGroupKey(null);
    }
  };

  const handleToggleConnect = async (id: string, isConnected: boolean) => {
    setConnectingId(id);
    try {
      if (isConnected) {
        await setMode(state?.mode==='combined' ? 'zapret' : 'off');
      } else if (state?.mode === 'combined' || state?.mode==='zapret') {
        await connectCombined(id);
      } else {
        await connectVpn(id);
      }
    } finally {
      setConnectingId(null);
    }
  };

  const daemonCmd = 'sudo systemctl enable --now zhub-daemon.socket';
  const needsLinuxDaemon =
    isLinux && !state.capabilities.is_admin && !state.capabilities.daemon_connected;

  const handleReconnectDaemon = async () => {
    setReconnectingDaemon(true);
    try {
      await reconnectDaemon();
    } finally {
      setReconnectingDaemon(false);
    }
  };

  const handleCopyDaemonCmd = async () => {
    try {
      await navigator.clipboard.writeText(daemonCmd);
      setCopiedDaemonCmd(true);
      window.setTimeout(() => setCopiedDaemonCmd(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[20px] font-medium tracking-[-0.015em] text-[var(--text-primary)] leading-tight">
          {t(lang, 'vpn.title')}
        </h1>

        <button type="button" className="btn-secondary" aria-expanded={componentsOpen} onClick={()=>setComponentsOpen(!componentsOpen)}>
          {lang==='ru'?'Компоненты VPN':'VPN components'}
        </button>
      </div>
      {componentsOpen && <VpnComponents/>}

      {needsLinuxDaemon && (
        <div
          role="alert"
          className="surface-card border-[var(--status-warn)]/35 bg-[var(--status-warn-soft)]/55 px-4 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
        >
          <div className="flex items-start gap-2.5 min-w-0 flex-1">
            <AlertTriangle
              className="w-4 h-4 text-[var(--status-warn)] shrink-0 mt-0.5"
              strokeWidth={1.6}
            />
            <div className="min-w-0 space-y-1.5">
              <div className="text-[13px] font-medium text-[var(--text-primary)]">
                {copy.daemonWarnTitle}
              </div>
              <p className="text-[12px] text-[var(--text-secondary)] leading-snug">
                {copy.daemonWarnDesc}
              </p>
              <div className="inline-flex flex-wrap items-center gap-1.5 px-2.5 py-1 rounded-[7px] border border-[var(--border-subtle)] bg-[var(--bg-input)]">
                <code className="font-mono text-[11.5px] text-[var(--text-primary)]">
                  {daemonCmd}
                </code>
                <button
                  type="button"
                  onClick={() => void handleCopyDaemonCmd()}
                  aria-label={t(lang, 'common.copy')}
                  className="p-0.5 rounded text-[var(--text-tertiary)] hover:text-[var(--text-primary)] transition-colors"
                >
                  {copiedDaemonCmd ? (
                    <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" strokeWidth={1.6} />
                  ) : (
                    <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                  )}
                </button>
              </div>
            </div>
          </div>

          <button
            type="button"
            disabled={reconnectingDaemon}
            onClick={() => void handleReconnectDaemon()}
            className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px] shrink-0"
          >
            {reconnectingDaemon ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
            ) : (
              <RefreshCw className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
            )}
            <span>{copy.daemonReconnect}</span>
          </button>
        </div>
      )}

      {/* Unified Smart Import Card */}
      <section data-snow-surface="true" className="surface-card p-5 space-y-3.5">
        <div className="flex items-center gap-2 text-[14px] font-medium text-[var(--text-primary)]">
          <Link2 className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
          <span>{t(lang, 'vpn.importTitle')}</span>
          <Hint text={copy.formatsHint + ' ' + copy.happNote}/>
        </div>

        <textarea
          rows={3}
          value={importText}
          onChange={(e) => setImportText(e.target.value)}
          placeholder={lang === 'ru' ? 'Ссылка на подписку, ключ или конфигурация' : 'Subscription URL, key or configuration'}
          spellCheck={false}
          autoComplete="off"
          className="input-field font-mono text-[12.5px] resize-y"
        />

        <div className="flex flex-wrap items-center gap-2.5">
          <input
            type="text"
            value={importName}
            onChange={(e) => setImportName(e.target.value)}
            placeholder={copy.importNamePlaceholder}
            spellCheck={false}
            autoComplete="off"
            className="input-field flex-1 min-w-[200px]"
          />

          <input
            ref={fileInputRef}
            type="file"
            accept=".conf,.ovpn,.json,.yaml,.yml,.txt"
            onChange={(e) => void handleFileChange(e)}
            className="hidden"
          />

          <button
            type="button"
            disabled={importing}
            onClick={() => fileInputRef.current?.click()}
            className="btn-secondary shrink-0"
          >
            <FileUp className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
            <span>{copy.fromFile}</span>
          </button>

          <button
            type="button"
            disabled={!importText.trim() || importing}
            onClick={() => void handleImport()}
            className="btn-primary shrink-0"
          >
            {importing ? (
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />
            ) : (
              <Download className="w-4 h-4" strokeWidth={1.6} />
            )}
            <span>{t(lang, 'vpn.importBtn')}</span>
          </button>
        </div>

        {rejectedLines.length > 0 && (
          <div className="pt-3 border-t border-[var(--border-subtle)] flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle
                className="w-4 h-4 text-[var(--status-warn)] shrink-0 mt-0.5"
                strokeWidth={1.6}
              />
              <div className="min-w-0 space-y-1">
                <div className="text-[12.5px] font-medium text-[var(--text-primary)] tabular-nums">
                  {copy.rejectedTitle}: {rejectedLines.length}
                </div>
                <div className="space-y-0.5 font-mono text-[11.5px] text-[var(--text-tertiary)]">
                  {rejectedLines.slice(0, 3).map((line, i) => (
                    <div key={i} className="truncate">
                      {line}
                    </div>
                  ))}
                  {rejectedLines.length > 3 && (
                    <div className="text-[var(--text-muted)]">
                      +{rejectedLines.length - 3}
                    </div>
                  )}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setRejectedLines([])}
              aria-label={copy.dismiss}
              className="p-1 rounded-md text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors shrink-0"
            >
              <X className="w-3.5 h-3.5" strokeWidth={1.6} />
            </button>
          </div>
        )}
      </section>

      {/* Profile List Toolbar & Grouped Accordions */}
      {state.profiles.length === 0 ? (
        <section data-snow-surface="true" className="surface-card overflow-hidden">
          <div className="py-12 px-6 text-center">
            <Shield
              className="w-7 h-7 text-[var(--text-muted)] mx-auto mb-2.5"
              strokeWidth={1.6}
            />
            <div className="text-[13.5px] text-[var(--text-secondary)]">
              {t(lang, 'vpn.noProfiles')}
            </div>
          </div>
        </section>
      ) : (
        <div className="space-y-3">
          {/* Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 px-0.5">
            <div className="text-[13px] font-medium text-[var(--text-secondary)] tabular-nums">
              {copy.profilesCount} · {state.profiles.length}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div
                role="group"
                aria-label={copy.profilesCount}
                className="inline-flex items-center p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5"
              >
                <button
                  type="button"
                  onClick={() => setSortMode('source')}
                  className={`min-w-[106px] px-2.5 py-1 rounded-[7px] text-[12px] font-medium text-center transition-colors ${
                    sortMode === 'source'
                      ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {copy.sortSource}
                </button>
                <button
                  type="button"
                  onClick={() => setSortMode('ping')}
                  className={`min-w-[92px] px-2.5 py-1 rounded-[7px] text-[12px] font-medium text-center transition-colors ${
                    sortMode === 'ping'
                      ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {copy.sortPing}
                </button>
              </div>

              {groups.length >= 2 && (
                <button
                  type="button"
                  onClick={toggleCollapseAll}
                  className="btn-secondary !min-h-[30px] !px-2.5 !text-[12px] min-w-[116px] justify-center"
                >
                  <span>{allCollapsed ? copy.expandAll : copy.collapseAll}</span>
                </button>
              )}
            </div>
          </div>

          {/* Group Accordions */}
          {groups.map((group) => {
            const isCollapsed = collapsedSet.has(group.key);
            const hasConnected =
              (state.mode === 'vpn' || state.mode === 'combined') &&
              Boolean(state.active_profile) &&
              group.profiles.some((p) => p.id === state.active_profile);
            const isRefreshing =
              Boolean(group.subscriptionId) && refreshingSubId === group.subscriptionId;
            const isPingingGroup = pingingGroupKey === group.key;
            const isDeletingGroup = deletingGroupKey === group.key;
            const isConfirmingDelete = confirmDeleteGroupKey === group.key;

            return (
              <section
                key={group.key}
                data-snow-surface="true"
                className="surface-card overflow-hidden"
              >
                {/* Accordion Header */}
                <div
                  role="button"
                  tabIndex={0}
                  aria-expanded={!isCollapsed}
                  onClick={() => toggleGroup(group.key)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      toggleGroup(group.key);
                    }
                  }}
                  className="px-4 py-3 flex flex-wrap items-center justify-between gap-2.5 cursor-pointer select-none hover:bg-[var(--bg-hover)] transition-colors focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
                >
                  <div className="flex items-center gap-2.5 min-w-0 flex-1">
                    <ChevronDown
                      className={`w-4 h-4 text-[var(--text-secondary)] shrink-0 transition-transform duration-150 ${
                        isCollapsed ? '-rotate-90' : 'rotate-0'
                      }`}
                      strokeWidth={1.6}
                    />

                    {hasConnected && (
                      <span
                        className="w-2 h-2 rounded-full shrink-0 animate-pulse"
                        style={{ backgroundColor: 'var(--status-ok)' }}
                      />
                    )}

                    <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                      {group.title}
                    </span>

                    <span className="tag-mono tabular-nums shrink-0">
                      {group.profiles.length} {copy.serversUnit}
                    </span>

                    {group.isSubscription && group.sourceHost && (
                      <span className="tag-mono truncate max-w-[200px] hidden sm:inline-flex">
                        {group.sourceHost}
                      </span>
                    )}
                  </div>

                  {/* Right-aligned group actions */}
                  <div
                    className="flex items-center gap-1.5 shrink-0"
                    onClick={(e) => e.stopPropagation()}
                    onKeyDown={(e) => e.stopPropagation()}
                  >
                    {group.isSubscription && group.subscriptionId && (
                      <button
                        type="button"
                        disabled={Boolean(refreshingSubId)}
                        onClick={() => void handleRefreshSubscription(group.subscriptionId!)}
                        className="btn-secondary !min-h-[28px] !px-2.5 !text-[12px]"
                        title={copy.refreshSub}
                      >
                        <RefreshCw
                          className={`w-3.5 h-3.5 text-[var(--text-secondary)] ${
                            isRefreshing ? 'animate-spin' : ''
                          }`}
                          strokeWidth={1.6}
                        />
                        <span>{copy.refreshSub}</span>
                      </button>
                    )}

                    <button
                      type="button"
                      disabled={Boolean(pingingGroupKey)}
                      onClick={() => void handlePingGroup(group)}
                      className="btn-secondary !min-h-[28px] !px-2.5 !text-[12px]"
                      title={copy.pingGroup}
                    >
                      {isPingingGroup ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                      ) : (
                        <Activity
                          className="w-3.5 h-3.5 text-[var(--text-secondary)]"
                          strokeWidth={1.6}
                        />
                      )}
                      <span>{copy.pingGroup}</span>
                    </button>

                    <button
                      type="button"
                      disabled={isDeletingGroup}
                      onClick={() => void handleDeleteGroupClick(group.key)}
                      aria-label={copy.deleteGroup}
                      title={isConfirmingDelete ? copy.confirmDelete : copy.deleteGroup}
                      className={
                        isConfirmingDelete
                          ? 'inline-flex items-center gap-1 min-h-[28px] px-2.5 rounded-[8px] text-[12px] font-medium bg-[var(--status-err-soft)] text-[var(--status-err)] transition-colors'
                          : 'p-1.5 rounded-[8px] text-[var(--text-muted)] hover:text-[var(--status-err)] hover:bg-[var(--status-err-soft)] transition-colors'
                      }
                    >
                      {isDeletingGroup ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                      ) : (
                        <Trash2 className="w-3.5 h-3.5" strokeWidth={1.6} />
                      )}
                      {isConfirmingDelete && <span>{copy.confirmDelete}</span>}
                    </button>
                  </div>
                </div>

                {/* Collapsible Profile Rows */}
                {!isCollapsed && (
                  <div className="border-t border-[var(--border-subtle)] divide-y divide-[var(--border-subtle)]">
                    {group.profiles.map((prof) => {
                      const isConnected =
                        (state.mode === 'vpn' || state.mode === 'combined') && state.active_profile === prof.id;
                      const isPinging = Boolean(pingingIds[prof.id]);
                      const isConnecting = connectingId === prof.id;
                      const unsupported = (state.mode === 'combined' || state.mode === 'zapret') && !acceptsCombined(prof.kind);

                      return (
                        <div
                          key={prof.id}
                          className={`px-4 py-3 flex flex-wrap items-center justify-between gap-3 transition-colors ${
                            isConnected
                              ? 'bg-[var(--accent-soft)]'
                              : 'hover:bg-[var(--bg-hover)]'
                          }`}
                        >
                          <div className="flex items-center gap-3 min-w-0 flex-1">
                            <span
                              className="w-2 h-2 rounded-full shrink-0"
                              style={{
                                backgroundColor: isConnected
                                  ? 'var(--status-ok)'
                                  : 'var(--border-strong)',
                              }}
                            />

                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-2 min-w-0">
                                <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                                  {prof.name}
                                </span>
                                <span className="tag-mono shrink-0">
                                  {formatProtocolBadge(prof.kind)}
                                </span>
                              </div>
                              <div className="text-[12px] font-mono text-[var(--text-tertiary)] tabular-nums truncate mt-0.5">
                                {prof.server}
                                {prof.port ? `:${prof.port}` : ''}
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            <span
                              className={`font-mono text-[12px] tabular-nums w-[64px] text-right shrink-0 ${
                                prof.ping
                                  ? prof.ping.ok && prof.ping.ms !== null
                                    ? prof.ping.ms < 120
                                      ? 'text-[var(--status-ok)]'
                                      : 'text-[var(--status-warn)]'
                                    : 'text-[var(--status-err)]'
                                  : 'text-[var(--text-muted)]'
                              }`}
                              title={prof.ping?.error || undefined}
                            >
                              {prof.ping
                                ? prof.ping.ok && prof.ping.ms !== null
                                  ? `${prof.ping.ms} ${t(lang, 'common.ms')}`
                                  : t(lang, 'common.error')
                                : '—'}
                            </span>

                            <button
                              type="button"
                              disabled={isPinging}
                              onClick={() => void handlePing(prof.id)}
                              className="btn-secondary !min-h-[32px] !px-2.5 !text-[12.5px] min-w-[78px] justify-center shrink-0"
                            >
                              {isPinging ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                              ) : (
                                <Activity
                                  className="w-3.5 h-3.5 text-[var(--text-secondary)]"
                                  strokeWidth={1.6}
                                />
                              )}
                              <span>{t(lang, 'vpn.ping')}</span>
                            </button>

                            <button
                              type="button"
                              disabled={Boolean(connectingId) || unsupported}
                              title={unsupported ? t(lang, 'combined.profileHelp') : undefined}
                              onClick={() => void handleToggleConnect(prof.id, isConnected)}
                              className={
                                isConnected
                                  ? 'btn-secondary !min-h-[32px] !px-3 !text-[12.5px] min-w-[120px] justify-center shrink-0'
                                  : 'btn-primary !min-h-[32px] !px-3 !text-[12.5px] min-w-[120px] justify-center shrink-0'
                              }
                            >
                              {isConnecting ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                              ) : (
                                <Power className="w-3.5 h-3.5" strokeWidth={1.6} />
                              )}
                              <span>
                                {isConnected ? copy.disconnect : t(lang, 'vpn.connect')}
                              </span>
                            </button>

                            <button
                              type="button"
                              onClick={() => void deleteVpn(prof.id)}
                              aria-label={t(lang, 'common.delete')}
                              className="w-8 h-8 flex items-center justify-center rounded-[8px] text-[var(--text-muted)] hover:text-[var(--status-err)] hover:bg-[var(--status-err-soft)] transition-colors shrink-0"
                            >
                              <Trash2 className="w-4 h-4" strokeWidth={1.6} />
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
