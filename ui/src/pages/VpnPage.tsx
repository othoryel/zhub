import { createPortal } from 'react-dom';
import { IpFlag } from '../components/IpFlag';
import { readVpnImportFile, VpnImportFileError } from '../utils/vpnImportFile';
import { useEffect, useMemo, useReducer, useRef, useState } from 'react';
import { blankVpnImportDraft, reduceVpnImportDraft } from '../utils/vpnImportDraft';
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronDown,
  CalendarDays,
  Clock3,
  Copy,
  Download,
  FileUp,
  Fingerprint,
  Link2,
  Loader2,
  Power,
  RefreshCw,
  Shield,
  Star,
  Trash2,
  X,
} from 'lucide-react';
import { isGeneratedWarp, warpStatus } from '../utils/warpStatus';
import { trafficInfo } from '../utils/networkView';
import { Hint } from '../components/Hint';
import { acceptsCombined, missingComponent } from '../utils/routing';
import { Button, PageHeader, StatusBadge, Tooltip } from '../components/ui';
import { VpnComponents } from '../components/VpnComponents';
import { WarpGeneratorModal } from '../components/WarpGeneratorModal';
import { SubProxyModal } from '../components/SubProxyModal';
import { api, openExternalUrl } from '../api';
import { formatBytes } from '../utils/format';
import { invoke, isTauri } from '@tauri-apps/api/core';
import type { AppState } from '../types';
import { t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { VpnProfileSummary } from '../types';

type SortMode = 'source' | 'ping';

export function chooseVpnAction(
  kind: string | undefined,
  nativeOnlyOrMode: boolean | null | string | undefined,
  modeOrExplicit: string | boolean,
  explicitVpnOnly?: boolean,
): 'vpn' | 'combined' {
  // Keep the old three-argument helper contract for existing integrations and tests.
  const legacy = typeof modeOrExplicit === 'boolean';
  const nativeOnly = legacy ? undefined : nativeOnlyOrMode as boolean | null | undefined;
  const mode = (legacy ? nativeOnlyOrMode : modeOrExplicit) as string;
  const explicit = legacy ? modeOrExplicit : Boolean(explicitVpnOnly);
  return !explicit && (legacy || acceptsCombined(kind ?? '', nativeOnly)) && (mode === 'zapret' || mode === 'combined')
    ? 'combined' : 'vpn';
}

interface ProfileGroup {
  key: string;
  title: string;
  sourceHost: string | null;
  isSubscription: boolean;
  isFavorites?: boolean;
  subscriptionId: string | null;
  profiles: VpnProfileSummary[];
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

function subDate(ts: number, ru: boolean, time = false): string {
  const d = new Date(ts * 1000);
  return new Intl.DateTimeFormat(ru ? 'ru-RU' : 'en-GB', {
    day: 'numeric', month: 'short',
    year: d.getFullYear() === new Date().getFullYear() ? undefined : 'numeric',
    ...(time ? {hour: '2-digit', minute: '2-digit'} : {}),
  }).format(d);
}

function serverCount(n: number, ru: boolean) {
  if (!ru) return n + (n === 1 ? ' server' : ' servers');
  const unit = new Intl.PluralRules('ru').select(n);
  return n + ' ' + (unit === 'one' ? 'сервер' : unit === 'few' ? 'сервера' : 'серверов');
}

function vpnCopy(lang: ResolvedLang, isLinux: boolean) {
  switch (lang) {
    case 'ru':
      return {
        importPlaceholder:
          'Вставьте HTTPS-подписку, happ://add/…, v2raytun://…, hiddify://…, ссылки vless:// / hy2:// / tuic:// / ss:// / wg:// / vpn://, JSON, Clash YAML, .conf или Base64…',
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
        daemonWarnTitle: 'Для TUN и AmneziaWG нужен zhub-daemon.service',
        daemonWarnDesc:
          'Без прав root или активной службы zhub-daemon.service невозможно создавать сетевой интерфейс TUN и подключать профили AmneziaWG.',
        daemonReconnect: 'Переподключить',
        formatsHint:
          'Поддерживаются: HTTPS-подписки, happ://add/…, v2raytun://, hiddify://, clash://, sub://, vless, vmess, trojan, ss, hy2, hysteria, tuic, anytls, wg/awg (.conf), vpn://, socks5, http(s), ssh, JSON, Clash YAML и Base64.',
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
        noNewProfiles: 'Новых профилей нет',
        fileErrors: {
          read: 'Не удалось прочитать файл',
          empty: 'Выбран пустой файл',
          size: 'Файл конфигурации больше 16 МиБ',
          encoding: 'Выберите текстовую конфигурацию в UTF-8 или UTF-16 с BOM',
        },
      };
    default:
      return {
        importPlaceholder:
          'Paste HTTPS subscription, happ://add/…, v2raytun://…, hiddify://…, vless:// / hy2:// / tuic:// / ss:// / wg:// / vpn:// links, JSON, Clash YAML, .conf, or Base64…',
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
        daemonWarnTitle: 'TUN and AmneziaWG require zhub-daemon.service',
        daemonWarnDesc:
          'Without root privileges or an active zhub-daemon.service, zhub cannot create TUN interfaces or connect AmneziaWG tunnels.',
        daemonReconnect: 'Reconnect',
        formatsHint:
          'Supports HTTPS subscriptions, happ://add/…, v2raytun://, hiddify://, clash://, sub://, vless, vmess, trojan, ss, hy2, hysteria, tuic, anytls, wg/awg (.conf), vpn://, socks5, http(s), ssh, JSON, Clash YAML, and Base64.',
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
        noNewProfiles: 'No new profiles to add',
        fileErrors: {
          read: 'Failed to read file',
          empty: 'The selected file is empty',
          size: 'The configuration file exceeds 16 MiB',
          encoding: 'Select a text configuration saved as UTF-8 or UTF-16 with a BOM',
        },
      };
  }
}

export function VpnPage({ defaultExpanded = false }: { defaultExpanded?: boolean } = {}) {
  useEffect(() => {
    if (!isTauri()) return;
    let active = true;
    const refresh = () => {
      void invoke<AppState>('refresh_vpn_components').then(next => {
        if (active) useZhubStore.getState().applyState(next);
      }).catch(() => { /* Keep the last known state if the daemon is reconnecting. */ });
    };
    refresh();
    window.addEventListener('focus', refresh);
    return () => { active = false; window.removeEventListener('focus', refresh); };
  }, []);
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const applyState = useZhubStore((s) => s.applyState);
  const showToast = useZhubStore((s) => s.showToast);
  const connectVpn = useZhubStore((s) => s.connectVpn);
  const connectCombined = useZhubStore((s) => s.connectCombined);
  const switchDefaultRouteToVpn = useZhubStore((s) => s.switchDefaultRouteToVpn);
  const pingVpn = useZhubStore((s) => s.pingVpn);
  const deleteVpn = useZhubStore((s) => s.deleteVpn);
  const deleteVpnGroup = useZhubStore((s) => s.deleteVpnGroup);
  const setMode = useZhubStore((s) => s.setMode);
  const reconnectDaemon = useZhubStore((s) => s.reconnectDaemon);

  const confirmTimerRef = useRef<number | null>(null);

  const [draft, updateDraft] = useReducer(reduceVpnImportDraft, blankVpnImportDraft);
  const nextFileRead = useRef(0);
  const [importing, setImporting] = useState(false);
  const [rejectedOpen, setRejectedOpen] = useState(false);
  const [reconnectingDaemon, setReconnectingDaemon] = useState(false);
  const [copiedDaemonCmd, setCopiedDaemonCmd] = useState(false);
  const rejectedLines = draft.rejectedLines;

  const [sortMode, setSortMode] = useState<SortMode>('source');
  const [expandedGroups, setExpandedGroups] = useState<string[]>([]);
  const [collapsedGroups, setCollapsedGroups] = useState<string[]>([]);
  const [savingRoutes, setSavingRoutes] = useState(false);

  const [pingingIds, setPingingIds] = useState<Record<string, boolean>>({});
  const [pingingGroupKey, setPingingGroupKey] = useState<string | null>(null);
  const [refreshingSubId, setRefreshingSubId] = useState<string | null>(null);
  const [warpGenOpen, setWarpGenOpen] = useState(false);
  const [subProxyOpen, setSubProxyOpen] = useState(false);
  const [phoneSpoofActive, setPhoneSpoofActive] = useState(false);

  useEffect(() => {
    let alive = true;
    api
      .subProxyStatus()
      .then((s) => {
        if (alive) setPhoneSpoofActive(Boolean(s.spoof_enabled && s.spoof_identity));
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [subProxyOpen]);
  const [generatingWarp, setGeneratingWarp] = useState(false);
  const generateWarpProfile = useZhubStore((s) => s.generateWarpProfile);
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
  const warpCopy = warpStatus(lang, state?.masque_status);
  const profiles = state?.profiles ?? [];
  const favoriteProfileIds = state?.favorite_profiles ?? [];
  const updateSettings = useZhubStore((s) => s.updateSettings);
  const favProfileSet = useMemo(() => new Set(favoriteProfileIds), [favoriteProfileIds]);

  const toggleFavoriteProfile = (id: string) => {
    const next = favProfileSet.has(id)
      ? favoriteProfileIds.filter((x) => x !== id)
      : [...favoriteProfileIds, id];
    void updateSettings({ favorite_profiles: next });
  };

  const pingOrder = useRef<string[]>([]);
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

    const result: ProfileGroup[] = [];
    const favProfiles = profiles.filter((p) => favProfileSet.has(p.id));
    if (favProfiles.length > 0) {
      result.push({
        key: 'favorites',
        title: lang === 'ru' ? 'Избранные' : 'Favorites',
        sourceHost: null,
        isSubscription: false,
        isFavorites: true,
        subscriptionId: null,
        profiles: favProfiles,
      });
    }
    result.push(...Array.from(map.values()));
    if (sortMode === 'ping') {
      const frozen = new Map(pingOrder.current.map((id,i)=>[id,i]));
      for (const group of result) {
        group.profiles = [...group.profiles].sort((a, b) => {
          if (group.key === pingingGroupKey) return (frozen.get(a.id) ?? Infinity) - (frozen.get(b.id) ?? Infinity);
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
  }, [profiles, favProfileSet, lang, sortMode, pingingGroupKey, copy.manualGroup, copy.subFallback]);

  if (!state) return null;

  const expandedSet = new Set(expandedGroups);
  const collapsedSet = new Set(collapsedGroups);
  const isGroupExpanded = (key: string) =>
    key === 'favorites' || defaultExpanded ? !collapsedSet.has(key) : expandedSet.has(key);
  const allCollapsed =
    groups.length > 0 && groups.every((group) => !isGroupExpanded(group.key));

  const toggleGroup = (groupKey: string) => {
    if (groupKey === 'favorites' || defaultExpanded) {
      setCollapsedGroups((prev) =>
        prev.includes(groupKey) ? prev.filter((k) => k !== groupKey) : [...prev, groupKey],
      );
    } else {
      setExpandedGroups((prev) =>
        prev.includes(groupKey) ? prev.filter((k) => k !== groupKey) : [...prev, groupKey],
      );
    }
  };

  const toggleCollapseAll = () => {
    if (allCollapsed) {
      setCollapsedGroups([]);
      if (!defaultExpanded) {
        setExpandedGroups(groups.filter((g) => g.key !== 'favorites').map((g) => g.key));
      }
    } else {
      setCollapsedGroups(groups.map((g) => g.key));
      setExpandedGroups([]);
    }
  };

  const handleImport = async () => {
    const raw = draft.text.trim();
    if (!raw || importing || draft.reading !== null) return;
    setImporting(true);
    updateDraft({ type: 'submitting' });
    try {
      const res = await api.importVpnSmart(raw, draft.name.trim() || null);
      applyState(res.state);
      updateDraft({ type: 'finished', added: res.added, rejected: res.rejected.length });
      updateDraft({ type: 'report', lines: res.rejected });
      const msg =
        res.rejected.length > 0
          ? `${t(lang, 'vpn.imported', { added: res.added })} · ${t(lang, 'vpn.rejected', { count: res.rejected.length })}`
          : res.added === 0 ? copy.noNewProfiles : t(lang, 'vpn.imported', { added: res.added });
      showToast(msg, res.added > 0 || res.rejected.length === 0 ? 'ok' : 'error');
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
    const id = ++nextFileRead.current;
    updateDraft({ type: 'select', id });
    try {
      const text = await readVpnImportFile(file);
      updateDraft({ type: 'loaded', id, filename: file.name, text });
    } catch (err) {
      updateDraft({ type: 'failed', id, error: err instanceof VpnImportFileError ? err.code : 'read' });
    }
  };

  const handleNativeFilePick = async () => {
    const id = ++nextFileRead.current;
    updateDraft({ type: 'select', id });
    try {
      const picked = await api.pickVpnImportFile();
      if (!picked) {
        updateDraft({ type: 'cancel', id });
        return;
      }
      updateDraft({ type: 'loaded', id, filename: picked.name, text: picked.text });
    } catch (err) {
      const raw = err instanceof Error ? err.message : String(err);
      const code =
        raw === 'size' || raw === 'empty' || raw === 'encoding' || raw === 'read' ? raw : 'read';
      updateDraft({ type: 'failed', id, error: code });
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
    pingOrder.current = group.profiles.map(p => p.id);
    setPingingGroupKey(group.key);
    try {
      const ids = group.profiles.map((p) => p.id);
      for (let i = 0; i < ids.length; i += 32) {
        const batch = ids.slice(i, i + 32);
        setPingingIds(Object.fromEntries(batch.map(id => [id, true])));
        await pingVpn(batch);
      }
    } finally {
      setPingingIds({});
      setPingingGroupKey(null);
    }
  };

  const handleRefreshSubscription = async (subscriptionId: string) => {
    if (refreshingSubId) return;
    setRefreshingSubId(subscriptionId);
    try {
      const res = await api.refreshVpnSubscription(subscriptionId);
      applyState(res.state);
      updateDraft({ type: 'report', lines: res.rejected });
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
      setExpandedGroups((prev) => prev.filter((k) => k !== groupKey));
    } finally {
      setDeletingGroupKey(null);
    }
  };

  const handleToggleConnect = async (id: string, isConnected: boolean, explicitVpnOnly = false) => {
    setConnectingId(id);
    try {
      const prof = state.profiles.find((p) => p.id === id);
      if (isConnected) {
        await setMode(state?.mode==='combined' ? 'zapret' : 'off');
      } else if (chooseVpnAction(prof?.kind, prof?.native_only, state.mode, explicitVpnOnly) === 'combined') {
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
      <PageHeader
        title={t(lang, 'vpn.title')}
        subtitle={
          lang === 'ru'
            ? 'Подписки, отдельные серверы и компоненты подключения (sing-box-lx, AmneziaWG).'
            : 'Subscriptions, individual servers, and VPN components (sing-box-lx, AmneziaWG).'
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              disabled={generatingWarp}
              tooltip={missingComponent('wireguard', state.capabilities) ? warpCopy.missing :
                (lang === 'ru' ? 'Генератор WARP (AmneziaWG 2.0 и MASQUE)' : 'WARP Generator (AmneziaWG 2.0 & MASQUE)')}
              onClick={() => setWarpGenOpen(true)}
            >
              {generatingWarp ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <Shield className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.6} aria-hidden="true" />
              )}
              <span>{lang === 'ru' ? 'Генератор WARP' : 'WARP Generator'}</span>
            </Button>
            <Button
              variant="secondary"
              tooltip={
                lang === 'ru'
                  ? phoneSpoofActive
                    ? 'ZHub обновляет подписки под видом вашего телефона (единый HWID)'
                    : 'Притвориться телефоном (захват HWID по QR) или локальный прокси подписки'
                  : phoneSpoofActive
                    ? 'ZHub refreshes subscriptions masquerading as your phone (shared HWID)'
                    : 'Masquerade as your phone (QR HWID capture) or local subscription proxy'
              }
              onClick={() => setSubProxyOpen(true)}
            >
              <Fingerprint className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.6} aria-hidden="true" />
              <span>{lang === 'ru' ? 'VPN Спуфер' : 'VPN Spoofer'}</span>
              {phoneSpoofActive && (
                <span
                  className="w-2 h-2 rounded-full bg-[var(--status-ok)] shrink-0"
                  aria-label={lang === 'ru' ? 'Маскировка под телефон активна' : 'Phone spoofing active'}
                />
              )}
            </Button>
            <Button
              variant="secondary"
              aria-expanded={componentsOpen}
              onClick={() => setComponentsOpen(!componentsOpen)}
            >
              {lang === 'ru' ? 'Компоненты VPN' : 'VPN components'}
            </Button>
          </div>
        }
      />
      {state.combined_default_route === 'direct' &&
        (state.mode === 'vpn' || state.mode === 'combined') && (() => {
          const isNonVpnException = (route: string) =>
            state.mode === 'vpn' ? route === 'direct' : route !== 'vpn';
          const nonVpnAppRules = state.combined_rules.filter((r) => isNonVpnException(r.route));
          const nonVpnDomainRules = (state.domain_rules ?? []).filter((r) =>
            isNonVpnException(r.route),
          );
          const directApps = nonVpnAppRules.filter((r) => r.route === 'direct').length;
          const zapretApps = nonVpnAppRules.filter((r) => r.route === 'zapret').length;
          const directDomains = nonVpnDomainRules.filter((r) => r.route === 'direct').length;
          const zapretDomains = nonVpnDomainRules.filter((r) => r.route === 'zapret').length;
          const totalExceptions = nonVpnAppRules.length + nonVpnDomainRules.length;
          const buttonsDisabled = savingRoutes || !!state.busy;
          return (
            <div className="surface-card p-3.5 border border-amber-500/30 bg-amber-500/[0.06] flex flex-wrap items-center justify-between gap-3">
              <div className="text-[13px] leading-snug text-[var(--text-secondary)]">
                <span className="font-medium text-amber-300">
                  {lang === 'ru' ? 'Маршрут по умолчанию — Напрямую:' : 'Default route is Direct:'}
                </span>{' '}
                {lang === 'ru'
                  ? 'браузер и остальные приложения сейчас идут мимо VPN (в VPN попадают только приложения и домены из раздела «Маршрутизация»).'
                  : 'your browser and other apps bypass VPN unless explicitly routed in Routing.'}
                {totalExceptions > 0 && (
                  <div className="text-[11.5px] text-[var(--text-tertiary)] mt-1">
                    {lang === 'ru'
                      ? `Активные исключения вне VPN: приложения (Direct: ${directApps}, Zapret: ${zapretApps}), домены (Direct: ${directDomains}, Zapret: ${zapretDomains}).`
                      : `Active non-VPN exceptions: apps (Direct: ${directApps}, Zapret: ${zapretApps}), domains (Direct: ${directDomains}, Zapret: ${zapretDomains}).`}
                  </div>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={buttonsDisabled}
                  onClick={async () => {
                    if (savingRoutes) return;
                    setSavingRoutes(true);
                    try {
                      await switchDefaultRouteToVpn(false);
                    } finally {
                      setSavingRoutes(false);
                    }
                  }}
                >
                  {lang === 'ru' ? 'По умолчанию через VPN' : 'Default route via VPN'}
                </Button>
                {totalExceptions > 0 && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={buttonsDisabled}
                    onClick={async () => {
                      if (savingRoutes) return;
                      setSavingRoutes(true);
                      try {
                        await switchDefaultRouteToVpn(true);
                      } finally {
                        setSavingRoutes(false);
                      }
                    }}
                  >
                    {lang === 'ru'
                      ? `Весь трафик через VPN (сбросить ${totalExceptions} искл.)`
                      : `All traffic via VPN (clear ${totalExceptions})`}
                  </Button>
                )}
              </div>
            </div>
          );
        })()}
      {typeof document !== 'undefined' && createPortal(
        <>
          <SubProxyModal
            open={subProxyOpen}
            lang={lang}
            onClose={() => setSubProxyOpen(false)}
            onImportUrl={async (url, name) => {
              const res = await api.importVpnSmart(url, name || null);
              applyState(res.state);
              showToast(
                lang === 'ru'
                  ? `Подписка добавлена через прокси · ${res.added} серв.`
                  : `Subscription imported via proxy · ${res.added} servers`,
              );
            }}
          />
          <WarpGeneratorModal
            open={warpGenOpen}
            lang={lang}
            onClose={() => setWarpGenOpen(false)}
            singboxFound={state.capabilities.singbox_found}
            warpMissingText={warpCopy.missing}
            onGenerate={async (opts) => {
              setGeneratingWarp(true);
              try {
                const fmt = opts.variant === 'wireguard' ? 'wireguard' : 'amneziawg';
                const ok = await generateWarpProfile(fmt, opts);
                if (ok) setWarpGenOpen(false);
                return ok;
              } finally {
                setGeneratingWarp(false);
              }
            }}
            onGenerateMasque={async () => {
              setGeneratingWarp(true);
              try {
                const ok = await generateWarpProfile('masque-accepted');
                if (ok) setWarpGenOpen(false);
                return ok;
              } finally {
                setGeneratingWarp(false);
              }
            }}
          />
        </>,
        document.body,
      )}
      {Array.from(new Set(state.profiles.map(p => missingComponent(p.kind, state.capabilities, p.native_only))))
        .filter(Boolean).map(name => (
          <div key={name} role="status" className="surface-card flex items-center justify-between gap-3 bg-[var(--status-warn-soft)] px-4 py-3 text-[var(--status-warn)]">
            {name === 'AmneziaWG' ? (
              <>
                <span className="text-[13px]">
                  {lang === 'ru'
                    ? isLinux
                      ? 'Для подключения некоторых профилей требуется системный клиент AmneziaWG (amneziawg-tools). Установите его отдельно в системе.'
                      : 'Для подключения некоторых профилей требуется отдельный клиент AmneziaWG. Установите официальный клиент AmneziaWG для Windows.'
                    : isLinux
                      ? 'Some profiles require the native AmneziaWG client (amneziawg-tools). Install it on your system.'
                      : 'Some profiles require the standalone AmneziaWG client. Install the official AmneziaWG client for Windows.'}
                </span>
                <button
                  type="button"
                  className="btn-secondary shrink-0"
                  onClick={() =>
                    void openExternalUrl(
                      isLinux
                        ? 'https://github.com/amnezia-vpn/amneziawg-tools'
                        : 'https://github.com/amnezia-vpn/amneziawg-windows-client/releases',
                    )
                  }
                >
                  {lang === 'ru' ? 'Скачать AmneziaWG' : 'Get AmneziaWG'}
                </button>
              </>
            ) : (
              <>
                <span className="text-[13px]">
                  {lang === 'ru'
                    ? `Для подключения некоторых профилей требуется ${name}. Установите его в разделе «Компоненты VPN».`
                    : `Install ${name} under VPN components to connect the affected profiles.`}
                </span>
                {!componentsOpen && <button type="button" className="btn-secondary" onClick={() => setComponentsOpen(true)}>
                  {lang === 'ru' ? 'Показать компоненты' : 'Show components'}
                </button>}
              </>
            )}
          </div>
        ))}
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
          disabled={importing}
          value={draft.text}
          onChange={(e) => updateDraft({ type: 'text', value: e.target.value })}
          placeholder={lang === 'ru' ? 'Ссылка на подписку, ключ или конфигурация' : 'Subscription URL, key or configuration'}
          spellCheck={false}
          autoComplete="off"
          className="input-field font-mono text-[12.5px] resize-y"
        />

        <div className="flex flex-wrap items-center gap-2.5">
          <input
            type="text"
            disabled={importing}
            value={draft.name}
            onChange={(e) => updateDraft({ type: 'name', value: e.target.value })}
            placeholder={copy.importNamePlaceholder}
            spellCheck={false}
            autoComplete="off"
            className="input-field flex-1 min-w-[200px]"
          />

          <label className="btn-secondary shrink-0 relative vpn-file-picker">
            <FileUp className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
            <span>{copy.fromFile}</span>
            <input
              disabled={importing || draft.reading !== null}
              type="file"
              onClick={(e) => {
                if (isTauri() && state.platform === 'windows') {
                  e.preventDefault();
                  void handleNativeFilePick();
                }
              }}
              onChange={(e) => void handleFileChange(e)}
              className="absolute inset-0 w-full h-full opacity-0 cursor-pointer disabled:cursor-not-allowed"
            />
          </label>

          <button
            type="button"
            disabled={!draft.text.trim() || importing || draft.reading !== null}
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

        {draft.error && (
          <p role="alert" className="text-[13px] text-[var(--text-secondary)]">{copy.fileErrors[draft.error]}</p>
        )}

        {rejectedLines.length > 0 && (
          <div
            role="button"
            tabIndex={0}
            onClick={() => setRejectedOpen(true)}
            onKeyDown={(event) => {
              if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                setRejectedOpen(true);
              }
            }}
            className="w-full pt-3 border-t border-[var(--border-subtle)] flex items-start justify-between gap-3 text-left hover:bg-[var(--bg-hover)] transition-colors cursor-pointer"
          >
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
              onClick={(event) => {
                event.stopPropagation();
                updateDraft({ type: 'report', lines: [] });
              }}
              aria-label={copy.dismiss}
              className="p-1 rounded-md text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors shrink-0"
            >
              <X className="w-3.5 h-3.5" strokeWidth={1.6} />
            </button>
          </div>
        )}
      </section>

      {rejectedOpen && createPortal(
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/55 p-4" role="dialog" aria-modal="true" aria-labelledby="rejected-profiles-title">
          <div className="surface-card w-full max-w-2xl max-h-[80vh] overflow-hidden shadow-2xl">
            <div className="flex items-start gap-3 border-b border-[var(--border-subtle)] px-5 py-4 bg-[var(--status-warn-soft)]">
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[var(--status-warn)]" />
              <div className="min-w-0 flex-1">
                <h2 id="rejected-profiles-title" className="text-[15px] font-semibold text-[var(--text-primary)]">
                  {lang === 'ru' ? `Не добавлены профили (${rejectedLines.length})` : `Profiles not added (${rejectedLines.length})`}
                </h2>
                <p className="mt-1 text-[12.5px] text-[var(--text-secondary)]">
                  {lang === 'ru' ? 'Остальные профили были добавлены в ZHub.' : 'The remaining profiles were added to ZHub.'}
                </p>
              </div>
              <button type="button" onClick={() => setRejectedOpen(false)} className="rounded-md p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)]" aria-label={copy.dismiss}><X className="h-4 w-4" /></button>
            </div>
            <div className="max-h-[55vh] space-y-1 overflow-y-auto p-4 font-mono text-[12px] text-[var(--text-secondary)]">
              {rejectedLines.map((line, i) => <div key={`${i}-${line}`} className="rounded-md bg-[var(--bg-inset)] px-3 py-2 break-words">{line}</div>)}
            </div>
            <div className="flex justify-end border-t border-[var(--border-subtle)] px-5 py-3"><button type="button" onClick={() => { setRejectedOpen(false); updateDraft({ type: 'report', lines: [] }); }} className="btn-secondary">{lang === 'ru' ? 'Понятно' : 'Got it'}</button></div>
          </div>
        </div>, document.body)
      }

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
            const isCollapsed = !isGroupExpanded(group.key);
            const hasConnected =
              (state.mode === 'vpn' || state.mode === 'combined') &&
              Boolean(state.active_profile) &&
              group.profiles.some((p) => p.id === state.active_profile);
            const subMeta = group.subscriptionId ? state.subscriptions?.[group.subscriptionId] : undefined;
            const traffic = trafficInfo(subMeta);
            const ru = lang === 'ru';
            const expiry = subMeta?.expire || null;
            const expired = expiry != null && expiry * 1000 <= Date.now();
            const refresh = subMeta?.next_refresh_at || null;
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
                <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 hover:bg-[var(--bg-hover)] transition-colors">
                  <button
                    type="button"
                    className="flex-1 min-w-[200px] flex flex-wrap items-center justify-between gap-3 text-left focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] rounded-[6px]"
                    aria-expanded={!isCollapsed}
                    onClick={() => toggleGroup(group.key)}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 min-w-0">
                        {group.isFavorites ? (
                          <Star size={14} className="shrink-0 text-amber-400 fill-amber-400" aria-hidden="true" />
                        ) : hasConnected ? (
                          <span
                            className="w-2 h-2 rounded-full shrink-0"
                            style={{ backgroundColor: 'var(--status-ok)' }}
                            aria-hidden="true"
                          />
                        ) : null}
                        <strong className="text-[14px] font-medium text-[var(--text-primary)] truncate">
                          {group.title}
                        </strong>
                        <StatusBadge tone="muted" label={serverCount(group.profiles.length, ru)} />
                      </div>
                      {group.sourceHost ? (
                        <div className="text-[12px] text-[var(--text-tertiary)] truncate mt-0.5">
                          {group.sourceHost}
                        </div>
                      ) : null}
                    </div>

                    {group.isSubscription ? (
                      <div className="flex flex-col gap-0.5 text-[12px] text-[var(--text-tertiary)] shrink-0">
                        {expiry ? (
                          <span
                            className="inline-flex items-center gap-1.5"
                            style={{
                              color: expired ? 'var(--status-err)' : 'var(--text-secondary)',
                            }}
                          >
                            <CalendarDays size={13} aria-hidden="true" />
                            <span>
                              {expired
                                ? ru
                                  ? 'Истекла '
                                  : 'Expired '
                                : ru
                                  ? 'До '
                                  : 'Until '}
                              {subDate(expiry, ru)}
                            </span>
                          </span>
                        ) : null}
                        {subMeta?.last_error ? (
                          <Tooltip content={subMeta.last_error}>
                            <span className="inline-flex items-center gap-1.5 text-[var(--status-err)]">
                              <AlertTriangle size={13} aria-hidden="true" />
                              <span>{ru ? 'Сбой обновления' : 'Refresh failed'}</span>
                            </span>
                          </Tooltip>
                        ) : refresh ? (
                          <span className="inline-flex items-center gap-1.5">
                            <Clock3 size={13} aria-hidden="true" />
                            <span>
                              {ru ? 'Обновление ' : 'Refresh '}
                              {subDate(refresh, ru, true)}
                            </span>
                          </span>
                        ) : null}
                      </div>
                    ) : null}

                    {traffic ? (
                      <Tooltip
                        content={`${serverCount(group.profiles.length, ru)} · ${
                          ru ? 'Лимит ' : 'Limit '
                        }${formatBytes(subMeta!.total!, ru)}`}
                      >
                        <div className="min-w-[116px] space-y-1 text-[12px] text-[var(--text-secondary)] shrink-0">
                          <div>
                            {ru ? 'Осталось ' : ''}
                            <b className="font-medium text-[var(--text-primary)] tabular-nums">
                              {formatBytes(traffic.remaining, ru)}
                            </b>
                            {ru ? '' : ' left'}
                          </div>
                          <div className="h-1 w-full rounded-full bg-[var(--border-strong)] overflow-hidden">
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${traffic.percent}%`,
                                backgroundColor:
                                  traffic.percent <= 10 ? 'var(--status-warn)' : 'var(--accent)',
                              }}
                            />
                          </div>
                        </div>
                      </Tooltip>
                    ) : null}

                    <ChevronDown
                      size={16}
                      className={`shrink-0 text-[var(--text-tertiary)] transition-transform duration-[160ms] ease-[var(--ease-out)] ${
                        isCollapsed ? '' : 'rotate-180'
                      }`}
                      aria-hidden="true"
                    />
                  </button>

                  <div className="flex items-center gap-1.5 shrink-0">
                    {group.isSubscription && group.subscriptionId && (
                      <Tooltip content={copy.refreshSub}>
                      <button
                        type="button"
                        disabled={Boolean(refreshingSubId)}
                        onClick={() => void handleRefreshSubscription(group.subscriptionId!)}
                        className="btn-secondary !min-h-[28px] !px-2.5 !text-[12px]"
                        aria-label={copy.refreshSub}
                      >
                        <RefreshCw
                          className={`w-3.5 h-3.5 text-[var(--text-secondary)] ${
                            isRefreshing ? 'animate-spin' : ''
                          }`}
                          strokeWidth={1.6}
                        />
                        <span>{copy.refreshSub}</span>
                      </button>
                      </Tooltip>
                    )}

                    <Tooltip content={copy.pingGroup}>
                    <button
                      type="button"
                      disabled={Boolean(pingingGroupKey)}
                      onClick={() => void handlePingGroup(group)}
                      className="btn-secondary !min-h-[28px] !px-2.5 !text-[12px]"
                      aria-label={copy.pingGroup}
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
                    </Tooltip>

                    {!group.isFavorites && (
                    <Tooltip content={isConfirmingDelete ? copy.confirmDelete : copy.deleteGroup}>
                    <button
                      type="button"
                      disabled={isDeletingGroup}
                      onClick={() => void handleDeleteGroupClick(group.key)}
                      aria-label={copy.deleteGroup}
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
                    </Tooltip>
                    )}
                  </div>
                </div>

                {!isCollapsed && subMeta?.last_error && <div role="status" className="px-4 pb-3 text-xs text-[var(--status-err)] break-words">{subMeta.last_error}</div>}
                {/* Collapsible Profile Rows */}
                {!isCollapsed && (
                  <div className="border-t border-[var(--border-subtle)] divide-y divide-[var(--border-subtle)]">
                    {group.profiles.map((prof) => {
                      const isConnected =
                        (state.mode === 'vpn' || state.mode === 'combined') && state.active_profile === prof.id;
                      const warp = isGeneratedWarp(prof.id);
                      const isPinging = Boolean(pingingIds[prof.id]);
                      const isConnecting = connectingId === prof.id;
                      const missing = missingComponent(prof.kind, state.capabilities, prof.native_only);
                      const unsupported = (state.mode === 'combined' || state.mode === 'zapret') && !acceptsCombined(prof.kind, prof.native_only);

                      return (
                        <div
                          key={prof.id}
                          className={`px-4 py-3 flex flex-wrap items-center justify-between gap-3 transition-colors ${
                            isConnected
                              ? 'bg-[var(--accent-soft)]'
                              : 'hover:bg-[var(--bg-hover)]'
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0 flex-1">
                            <span
                              className="w-2 h-2 rounded-full shrink-0"
                              style={{
                                backgroundColor: isConnected
                                  ? 'var(--status-ok)'
                                  : 'var(--border-strong)',
                              }}
                            />

                            <Tooltip
                              content={
                                favProfileSet.has(prof.id)
                                  ? ru ? 'Убрать из избранного' : 'Remove from favorites'
                                  : ru ? 'Добавить в избранное' : 'Add to favorites'
                              }
                            >
                              <button
                                type="button"
                                onClick={() => toggleFavoriteProfile(prof.id)}
                                aria-label={
                                  favProfileSet.has(prof.id)
                                    ? ru ? 'Убрать из избранного' : 'Remove from favorites'
                                    : ru ? 'Добавить в избранное' : 'Add to favorites'
                                }
                                aria-pressed={favProfileSet.has(prof.id)}
                                className={`w-7 h-7 flex items-center justify-center rounded-[7px] transition-colors shrink-0 ${
                                  favProfileSet.has(prof.id)
                                    ? 'text-amber-400 hover:bg-[var(--bg-active)]'
                                    : 'text-[var(--text-muted)] hover:text-amber-400 hover:bg-[var(--bg-active)]'
                                }`}
                              >
                                <Star
                                  className={`w-3.5 h-3.5 ${favProfileSet.has(prof.id) ? 'fill-amber-400' : ''}`}
                                  strokeWidth={1.7}
                                />
                              </button>
                            </Tooltip>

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
                                {prof.port ? `:${prof.port}` : ''}<IpFlag ip={prof.server}/>
                              </div>
                              {warp && <div className="text-[12px] text-[var(--text-secondary)]">
                                {isConnected ? warpCopy.active : prof.kind === 'masque'
                                  ? (lang === 'ru' ? 'Автовыбор HTTP/3 или HTTP/2 · ICMP до узла Cloudflare' : 'Automatic HTTP/3 or HTTP/2 · Cloudflare edge ICMP')
                                  : warpCopy.ping}
                              </div>}
                              {missing && <div className="text-[12px] text-[var(--status-warn)]">
                                {lang === 'ru' ? 'Требуется' : 'Requires'} {missing}
                              </div>}
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            <Tooltip content={[prof.ping?.target, prof.ping?.tested_at ? new Date(prof.ping.tested_at * 1000).toLocaleTimeString() : '', prof.ping?.method === 'WG' ? (lang === 'ru' ? 'Последний ответ WireGuard при установке соединения' : 'Last WireGuard handshake response') : (lang === 'ru' ? 'ICMP до IP сервера по текущему маршруту' : 'ICMP to the server IP via the current route'), prof.ping?.error].filter(Boolean).join(' ')}>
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
                            >
                              {prof.ping
                                ? prof.ping.ok && prof.ping.ms !== null
                                  ? `${prof.ping.method ?? 'ICMP'} ${prof.ping.ms} ${t(lang, 'common.ms')}`
                                  : (lang === 'ru' ? 'Нет ответа' : 'No reply')
                                : '—'}
                            </span>
                            </Tooltip>

                            <button
                              type="button"
                              disabled={isPinging || !!pingingGroupKey}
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

                            {!isConnected && prof.kind === 'amneziawg' &&
                              (state.mode === 'zapret' || state.mode === 'combined') && (
                              <button type="button" className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px]"
                                disabled={Boolean(connectingId) || !!missing}
                                onClick={() => void handleToggleConnect(prof.id, false, true)}>
                                {t(lang, 'vpn.onlyTurnOffZapret')}
                              </button>
                            )}
                            <Tooltip content={unsupported ? t(lang, 'combined.profileHelp') : missing ?? ''}>
                            <button
                              type="button"
                              disabled={Boolean(connectingId) || (!isConnected && (unsupported || !!missing))}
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
                            </Tooltip>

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
