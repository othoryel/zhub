import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Check,
  Clock,
  Globe,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  Server,
  Sliders,
  Star,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../api';
import { Select, type SelectOption } from '../components/Select';
import { formatCountdown, formatInterval, t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { CustomEndpointProbeResult } from '../types';
import {
  isRedirectProbe,
  probeHostname,
  summarizeServiceProbes,
} from '../utils/probeHealth';

const INTERVAL_PRESETS = [5, 10, 15, 30, 60, 120, 180, 360, 720, 1440];

type FilterTab = 'all' | 'monitored' | 'favorites' | 'issues';

function filterLabels(lang: ResolvedLang): Record<FilterTab, string> {
  switch (lang) {
    case 'ru':
      return {
        all: 'Все',
        monitored: 'Отслеживаемые',
        favorites: 'Избранные',
        issues: 'Сбои',
      };
    default:
      return {
        all: 'All',
        monitored: 'Monitored',
        favorites: 'Favorites',
        issues: 'Issues',
      };
  }
}

function columnLabels(lang: ResolvedLang): {
  service: string;
  telemetry: string;
  latency: string;
  empty: string;
  redirect: string;
  domainsCount: (n: number) => string;
} {
  switch (lang) {
    case 'ru':
      return {
        service: 'Сервис',
        telemetry: 'Статус и фазы',
        latency: 'Отклик',
        empty: 'Подходящие сервисы не найдены',
        redirect: 'Редирект ISP',
        domainsCount: (n) => `${n} дом.`,
      };
    default:
      return {
        service: 'Service',
        telemetry: 'Status & telemetry',
        latency: 'Latency',
        empty: 'No matching services',
        redirect: 'ISP redirect',
        domainsCount: (n) => (n === 1 ? '1 domain' : `${n} domains`),
      };
  }
}

function formatSentenceStage(raw: string): string {
  const cleaned = raw.trim().replace(/[_-]+/g, ' ');
  if (!cleaned) return '';
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1).toLowerCase();
}

function ToggleSwitch({
  checked,
  onChange,
  ariaLabel,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  ariaLabel: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors duration-150 ${
        checked
          ? 'bg-[var(--accent)] border-transparent'
          : 'bg-[var(--bg-input)] border-[var(--border-strong)]'
      }`}
    >
      <span
        className={`inline-block h-[16px] w-[16px] rounded-full transition-transform duration-150 ${
          checked
            ? 'translate-x-[18px] bg-[var(--accent-fg)]'
            : 'translate-x-[2px] bg-[var(--text-tertiary)]'
        }`}
      />
    </button>
  );
}

function endpointProbeCopy(lang: ResolvedLang) {
  switch (lang) {
    case 'ru':
      return {
        title: 'Проверка домена или IP с портом',
        desc: 'Проверяет любой буквенный адрес (домен) или цифровой IPv4/IPv6 с портом: DNS, TCP, TLS/HTTP и UDP.',
        placeholder: 'youtube.com:443, 1.1.1.1:443 или 146.66.155.12:27015',
        portPlaceholder: 'Порт (443)',
        checkBtn: 'Проверить',
        checking: 'Проверяю…',
        kindIp: 'IP-адрес',
        kindDomain: 'Домен',
        resolvedIp: 'IP',
        reachable: 'Доступен',
        unreachable: 'Недоступен',
        addDomainBtn: 'В свои домены',
        domainAdded: 'Домен добавлен',
        recent: 'Недавние',
      };
    default:
      return {
        title: 'Check domain or IP with port',
        desc: 'Tests any hostname or numeric IPv4/IPv6 with a port across DNS, TCP, TLS/HTTP, and UDP.',
        placeholder: 'youtube.com:443, 1.1.1.1:443, or 146.66.155.12:27015',
        portPlaceholder: 'Port (443)',
        checkBtn: 'Check',
        checking: 'Checking…',
        kindIp: 'Numeric IP',
        kindDomain: 'Domain',
        resolvedIp: 'IP',
        reachable: 'Reachable',
        unreachable: 'Unreachable',
        addDomainBtn: 'Add to my domains',
        domainAdded: 'Domain added',
        recent: 'Recent',
      };
  }
}

const ENDPOINT_EXAMPLES = [
  'youtube.com:443',
  '1.1.1.1:443',
  '8.8.8.8:53',
  'stun.discord.gg:3478',
] as const;

export function ServicesPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const updateSettings = useZhubStore((s) => s.updateSettings);
  const runCheck = useZhubStore((s) => s.runCheck);
  const showToast = useZhubStore((s) => s.showToast);

  const [search, setSearch] = useState('');
  const [filterTab, setFilterTab] = useState<FilterTab>('all');
  const [checkingAll, setCheckingAll] = useState(false);
  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [customOpen, setCustomOpen] = useState(false);
  const [customMinutes, setCustomMinutes] = useState('');
  const [newDomain, setNewDomain] = useState('');
  const [domainsOpen, setDomainsOpen] = useState(() =>
    Boolean(useZhubStore.getState().state?.custom_domains.length),
  );
  const [nowTick, setNowTick] = useState(() => Date.now());

  // Custom domain / numeric IP:port endpoint probe
  const [endpointInput, setEndpointInput] = useState('');
  const [endpointPortInput, setEndpointPortInput] = useState('');
  const [probingEndpoint, setProbingEndpoint] = useState(false);
  const [endpointResult, setEndpointResult] = useState<CustomEndpointProbeResult | null>(null);
  const [endpointError, setEndpointError] = useState<string | null>(null);
  const [recentEndpoints, setRecentEndpoints] = useState<CustomEndpointProbeResult[]>([]);

  const windowPaused = useZhubStore((s) => s.windowPaused);
  useEffect(() => {
    if (windowPaused) return;
    setNowTick(Date.now());
    const id = window.setInterval(() => setNowTick(Date.now()), 15_000);
    return () => window.clearInterval(id);
  }, [windowPaused]);

  const intervalOptions: SelectOption[] = useMemo(() => {
    const base = INTERVAL_PRESETS.map((m) => ({
      value: String(m),
      label: formatInterval(lang, m),
    }));
    if (state && !INTERVAL_PRESETS.includes(state.check_interval_minutes)) {
      base.unshift({
        value: String(state.check_interval_minutes),
        label: formatInterval(lang, state.check_interval_minutes),
      });
    }
    base.push({
      value: 'custom',
      label: t(lang, 'services.intervalCustomOption'),
    });
    return base;
  }, [lang, state]);

  const counts = useMemo(() => {
    if (!state) return { all: 0, monitored: 0, favorites: 0, issues: 0, okMonitored: 0 };
    const monSet = new Set(state.monitored_services);
    const favSet = new Set(state.favorite_services);
    let issues = 0;
    let okMonitored = 0;

    for (const item of state.catalog) {
      const summary = summarizeServiceProbes(state.results[item.id] ?? []);
      if (summary.health === 'fail' || summary.health === 'degraded') issues += 1;
      if (monSet.has(item.id) && summary.health === 'ok') okMonitored += 1;
    }

    return {
      all: state.catalog.length,
      monitored: state.catalog.filter((c) => monSet.has(c.id)).length,
      favorites: state.catalog.filter((c) => favSet.has(c.id)).length,
      issues,
      okMonitored,
    };
  }, [state]);

  const filteredCatalog = useMemo(() => {
    if (!state) return [];
    const q = search.trim().toLowerCase();
    const favSet = new Set(state.favorite_services);
    const monSet = new Set(state.monitored_services);

    return state.catalog
      .filter((item) => {
        if (filterTab === 'monitored' && !monSet.has(item.id)) return false;
        if (filterTab === 'favorites' && !favSet.has(item.id)) return false;
        if (filterTab === 'issues') {
          const summary = summarizeServiceProbes(state.results[item.id] ?? []);
          if (summary.health !== 'fail' && summary.health !== 'degraded') return false;
        }
        if (!q) return true;
        return (
          item.name.toLowerCase().includes(q) ||
          item.id.toLowerCase().includes(q) ||
          item.domains.some((d) => d.toLowerCase().includes(q))
        );
      })
      .sort((a, b) => {
        const fa = favSet.has(a.id) ? 0 : 1;
        const fb = favSet.has(b.id) ? 0 : 1;
        if (fa !== fb) return fa - fb;
        return a.name.localeCompare(b.name);
      });
  }, [state, search, filterTab]);

  if (!state) return null;

  const favSet = new Set(state.favorite_services);
  const monSet = new Set(state.monitored_services);
  const tabs = filterLabels(lang);
  const cols = columnLabels(lang);
  const epCopy = endpointProbeCopy(lang);

  const runEndpointProbe = async (rawAddr?: string, rawPort?: string) => {
    const addr = (rawAddr ?? endpointInput).trim();
    if (!addr || probingEndpoint) return;
    const portStr = (rawPort ?? endpointPortInput).trim();
    let parsedPort: number | null = null;
    if (portStr) {
      const n = Number(portStr);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        setEndpointError('Порт должен быть числом от 1 до 65535');
        return;
      }
      parsedPort = n;
    }

    setProbingEndpoint(true);
    setEndpointError(null);
    try {
      const res = await api.probeCustomEndpoint(addr, parsedPort);
      setEndpointResult(res);
      setRecentEndpoints((prev) => {
        const key = `${res.host}:${res.port}`;
        return [res, ...prev.filter((item) => `${item.host}:${item.port}` !== key)].slice(0, 5);
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setEndpointError(msg);
      setEndpointResult(null);
    } finally {
      setProbingEndpoint(false);
    }
  };

  const toggleFavorite = (id: string) => {
    const next = favSet.has(id)
      ? state.favorite_services.filter((x) => x !== id)
      : [...state.favorite_services, id];
    void updateSettings({ favorite_services: next });
  };

  const toggleMonitor = (id: string) => {
    const next = monSet.has(id)
      ? state.monitored_services.filter((x) => x !== id)
      : [...state.monitored_services, id];
    void updateSettings({ monitored_services: next });
  };

  const commitCustomInterval = () => {
    const parsed = parseInt(customMinutes.trim(), 10);
    if (Number.isNaN(parsed)) return;
    const clamped = Math.max(5, Math.min(1440, parsed));
    setCustomMinutes('');
    setCustomOpen(false);
    void updateSettings({ check_interval_minutes: clamped });
  };

  const handleCheck = async (failedOnly: boolean) => {
    setCheckingAll(true);
    try {
      await runCheck(null, failedOnly);
    } finally {
      setCheckingAll(false);
    }
  };

  const handleCheckOne = async (id: string) => {
    setCheckingId(id);
    try {
      await runCheck([id], false);
    } finally {
      setCheckingId(null);
    }
  };

  const handleAddDomain = () => {
    const clean = newDomain
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/\/.*$/, '');
    if (!clean || state.custom_domains.includes(clean)) {
      setNewDomain('');
      return;
    }
    setNewDomain('');
    void updateSettings({ custom_domains: [...state.custom_domains, clean] });
  };

  const handleRemoveDomain = (domain: string) => {
    void updateSettings({
      custom_domains: state.custom_domains.filter((d) => d !== domain),
    });
  };

  void nowTick;

  return (
    <div className="space-y-4">
      {/* Compact Header */}
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-2.5">
          <h1 className="text-[20px] font-medium tracking-[-0.02em] text-[var(--text-primary)] leading-tight">
            {t(lang, 'services.title')}
          </h1>
          <span className="font-mono text-[12.5px] tabular-nums text-[var(--text-tertiary)]">
            {counts.okMonitored}/{counts.monitored}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={checkingAll}
            onClick={() => handleCheck(false)}
            className="btn-primary"
          >
            <RefreshCw
              className={`w-[15px] h-[15px] ${checkingAll ? 'animate-spin' : ''}`}
              strokeWidth={1.6}
            />
            <span>{t(lang, 'services.checkAll')}</span>
          </button>
          <button
            type="button"
            disabled={checkingAll}
            onClick={() => handleCheck(true)}
            className="btn-secondary"
          >
            <span>{t(lang, 'services.checkFailed')}</span>
          </button>
        </div>
      </header>

      {/* Schedule & Automation Control Bar (hairline-divided, zero nested cages) */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[var(--border-subtle)]">
          {/* Auto-check */}
          <div className="px-4 py-3.5 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[13.5px] font-medium text-[var(--text-primary)]">
                <Clock
                  className="w-[15px] h-[15px] text-[var(--text-tertiary)] shrink-0"
                  strokeWidth={1.6}
                />
                <span className="truncate">{t(lang, 'services.autoCheck')}</span>
              </div>
              <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                {t(lang, 'services.autoCheckDesc')}
              </p>
            </div>
            <ToggleSwitch
              checked={state.auto_check}
              onChange={(next) => void updateSettings({ auto_check: next })}
              ariaLabel={t(lang, 'services.autoCheck')}
            />
          </div>

          {/* Auto-strategy failover */}
          <div className="px-4 py-3.5 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[13.5px] font-medium text-[var(--text-primary)]">
                <Sliders
                  className="w-[15px] h-[15px] text-[var(--text-tertiary)] shrink-0"
                  strokeWidth={1.6}
                />
                <span className="truncate">{t(lang, 'strategies.autoStrategy')}</span>
              </div>
              <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                {t(lang, state.mode === 'combined' ? 'combined.scanHint' : 'strategies.autoStrategyDesc')}
              </p>
            </div>
            <ToggleSwitch
              checked={state.auto_strategy}
              onChange={(next) => void updateSettings({ auto_strategy: next })}
              ariaLabel={t(lang, 'strategies.autoStrategy')}
            />
          </div>

          {/* Notifications */}
          <div className="px-4 py-3.5 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[13.5px] font-medium text-[var(--text-primary)]">
                <Activity
                  className="w-[15px] h-[15px] text-[var(--text-tertiary)] shrink-0"
                  strokeWidth={1.6}
                />
                <span className="truncate">{t(lang, 'settings.notifications')}</span>
              </div>
              <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                {t(lang, 'settings.notificationsDesc')}
              </p>
            </div>
            <ToggleSwitch
              checked={state.notifications}
              onChange={(next) => void updateSettings({ notifications: next })}
              ariaLabel={t(lang, 'settings.notifications')}
            />
          </div>
        </div>

        {/* Interval Selector & On-Demand Custom Minutes */}
        <div className="px-4 py-3 border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="text-[13px] text-[var(--text-secondary)]">
              {t(lang, 'services.interval')}
            </span>

            <div className="w-[172px]">
              <Select
                value={customOpen ? 'custom' : String(state.check_interval_minutes)}
                onChange={(val) => {
                  if (val === 'custom') {
                    setCustomMinutes(String(state.check_interval_minutes));
                    setCustomOpen(true);
                    return;
                  }
                  setCustomOpen(false);
                  setCustomMinutes('');
                  void updateSettings({ check_interval_minutes: Number(val) });
                }}
                options={intervalOptions}
                disabled={!state.auto_check}
                ariaLabel={t(lang, 'services.interval')}
              />
            </div>

            {customOpen && (
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1.5">
                  <input
                    type="number"
                    min={5}
                    max={1440}
                    spellCheck={false}
                    value={customMinutes}
                    disabled={!state.auto_check}
                    onChange={(e) => setCustomMinutes(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') commitCustomInterval();
                      if (e.key === 'Escape') {
                        setCustomOpen(false);
                        setCustomMinutes('');
                      }
                    }}
                    placeholder={t(lang, 'services.intervalCustomPlaceholder')}
                    aria-label={t(lang, 'services.intervalCustomOption')}
                    className="input-field !w-[92px] font-mono tabular-nums"
                  />
                  <span className="text-[12.5px] text-[var(--text-secondary)]">
                    {t(lang, 'services.intervalCustomUnit')}
                  </span>
                </div>

                <button
                  type="button"
                  disabled={!state.auto_check || !customMinutes.trim()}
                  onClick={commitCustomInterval}
                  className="btn-secondary !min-h-[38px] !px-3"
                >
                  {t(lang, 'common.apply')}
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setCustomOpen(false);
                    setCustomMinutes('');
                  }}
                  aria-label={t(lang, 'common.cancel')}
                  title={t(lang, 'common.cancel')}
                  className="p-2 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
                >
                  <X className="w-4 h-4" strokeWidth={1.6} />
                </button>

                <span className="text-[12px] text-[var(--text-tertiary)]">
                  {t(lang, 'services.intervalCustomHint')}
                </span>
              </div>
            )}
          </div>

          <span className="font-mono text-[12px] tabular-nums text-[var(--text-tertiary)]">
            {state.auto_check
              ? `${t(lang, 'home.nextCheck')}: ${formatCountdown(lang, state.next_check_at)}`
              : t(lang, 'common.off')}
          </span>
        </div>
      </section>

      {/* Custom Domain / Numeric IP:Port Endpoint Checker */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-4 py-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-0.5">
              <div className="flex items-center gap-2 text-[13.5px] font-medium text-[var(--text-primary)]">
                <Server className="w-4 h-4 text-[var(--accent)] shrink-0" strokeWidth={1.6} />
                <span>{epCopy.title}</span>
              </div>
              <p className="text-[12px] text-[var(--text-tertiary)] leading-snug">{epCopy.desc}</p>
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runEndpointProbe();
            }}
            className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2"
          >
            <input
              type="text"
              spellCheck={false}
              autoComplete="off"
              value={endpointInput}
              onChange={(e) => setEndpointInput(e.target.value)}
              placeholder={epCopy.placeholder}
              aria-label={epCopy.title}
              className="input-field font-mono text-[12.5px] flex-1 min-w-0"
            />
            <input
              type="number"
              min={1}
              max={65535}
              spellCheck={false}
              value={endpointPortInput}
              onChange={(e) => setEndpointPortInput(e.target.value)}
              placeholder={epCopy.portPlaceholder}
              aria-label={epCopy.portPlaceholder}
              className="input-field font-mono tabular-nums text-[12.5px] sm:!w-[124px] shrink-0"
            />
            <button
              type="submit"
              disabled={!endpointInput.trim() || probingEndpoint}
              className="btn-primary shrink-0 sm:min-w-[118px]"
            >
              {probingEndpoint ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />
              ) : (
                <Activity className="w-4 h-4" strokeWidth={1.6} />
              )}
              <span>{probingEndpoint ? epCopy.checking : epCopy.checkBtn}</span>
            </button>
          </form>

          {/* 1-click sample targets */}
          <div className="flex flex-wrap items-center gap-1.5">
            {ENDPOINT_EXAMPLES.map((sample) => (
              <button
                key={sample}
                type="button"
                disabled={probingEndpoint}
                onClick={() => {
                  setEndpointInput(sample);
                  setEndpointPortInput('');
                  void runEndpointProbe(sample, '');
                }}
                className="px-2 py-0.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] font-mono text-[11.5px] text-[var(--text-secondary)] transition-colors"
              >
                {sample}
              </button>
            ))}
          </div>

          {endpointError && (
            <div className="px-3 py-2 rounded-[8px] border border-[var(--status-err)]/30 bg-[var(--status-err-soft)] text-[12.5px] text-[var(--status-err)]">
              {endpointError}
            </div>
          )}

          {endpointResult && (
            <div className="rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)]/60 p-3.5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span
                    className="w-2 h-2 rounded-full shrink-0"
                    style={{
                      backgroundColor: endpointResult.ok ? 'var(--status-ok)' : 'var(--status-err)',
                    }}
                  />
                  <span className="font-mono text-[13px] font-medium text-[var(--text-primary)] break-all">
                    {endpointResult.host}:{endpointResult.port}
                  </span>
                  <span className="tag-mono !text-[11px]">
                    {endpointResult.target_kind === 'ip' ? epCopy.kindIp : epCopy.kindDomain}
                  </span>
                  <span
                    className="text-[12px] font-medium"
                    style={{
                      color: endpointResult.ok ? 'var(--status-ok)' : 'var(--status-err)',
                    }}
                  >
                    {endpointResult.ok ? epCopy.reachable : epCopy.unreachable}
                  </span>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {endpointResult.target_kind === 'domain' &&
                    !state.custom_domains.includes(endpointResult.host) && (
                      <button
                        type="button"
                        onClick={() => {
                          void updateSettings({
                            custom_domains: [...state.custom_domains, endpointResult.host],
                          });
                          showToast(`${epCopy.domainAdded}: ${endpointResult.host}`, 'ok');
                        }}
                        className="btn-secondary !min-h-[28px] !px-2.5 !text-[11.5px]"
                      >
                        <Plus className="w-3.5 h-3.5" strokeWidth={1.6} />
                        <span>{epCopy.addDomainBtn}</span>
                      </button>
                    )}
                  <span className="font-mono text-[12.5px] tabular-nums text-[var(--text-secondary)]">
                    {endpointResult.total_ms} {t(lang, 'common.ms')}
                  </span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 text-[12px] font-mono tabular-nums">
                {endpointResult.resolved_ips.length > 0 && (
                  <span className="px-2 py-0.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-card)] text-[var(--text-secondary)]">
                    {epCopy.resolvedIp}: {endpointResult.resolved_ips.slice(0, 2).join(', ')}
                    {endpointResult.dns_ms !== null && endpointResult.target_kind === 'domain'
                      ? ` (${endpointResult.dns_ms} ${t(lang, 'common.ms')})`
                      : ''}
                  </span>
                )}

                <span
                  className="px-2 py-0.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-card)]"
                  style={{
                    color: endpointResult.tcp_ok ? 'var(--status-ok)' : 'var(--status-err)',
                  }}
                >
                  TCP {endpointResult.tcp_ok ? 'OK' : 'Fail'}
                  {endpointResult.tcp_ms !== null ? ` · ${endpointResult.tcp_ms} ${t(lang, 'common.ms')}` : ''}
                </span>

                {endpointResult.tls_ok !== null && (
                  <span
                    className="px-2 py-0.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-card)]"
                    style={{
                      color: endpointResult.tls_ok ? 'var(--status-ok)' : 'var(--status-err)',
                    }}
                  >
                    TLS {endpointResult.tls_ok ? 'OK' : 'Fail'}
                    {endpointResult.tls_ms !== null ? ` · ${endpointResult.tls_ms} ${t(lang, 'common.ms')}` : ''}
                  </span>
                )}

                {endpointResult.http_status !== null && (
                  <span className="px-2 py-0.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-card)] text-[var(--text-primary)]">
                    HTTP {endpointResult.http_status}
                  </span>
                )}

                {endpointResult.udp_ok !== null && (
                  <span
                    className="px-2 py-0.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-card)]"
                    style={{
                      color: endpointResult.udp_ok ? 'var(--status-ok)' : 'var(--status-warn)',
                    }}
                  >
                    UDP {endpointResult.udp_ok ? 'OK' : 'Fail'}
                    {endpointResult.udp_ms !== null ? ` · ${endpointResult.udp_ms} ${t(lang, 'common.ms')}` : ''}
                  </span>
                )}
              </div>

              <div className="text-[12px] text-[var(--text-secondary)]">
                {endpointResult.summary}
              </div>
            </div>
          )}

          {recentEndpoints.length > 1 && (
            <div className="flex flex-wrap items-center gap-1.5 pt-1 text-[11.5px]">
              <span className="text-[var(--text-muted)]">{epCopy.recent}:</span>
              {recentEndpoints.map((item) => {
                const label = `${item.host}:${item.port}`;
                return (
                  <button
                    key={label}
                    type="button"
                    disabled={probingEndpoint}
                    onClick={() => {
                      setEndpointInput(label);
                      setEndpointPortInput('');
                      void runEndpointProbe(label, '');
                    }}
                    className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)] font-mono text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors"
                  >
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{
                        backgroundColor: item.ok ? 'var(--status-ok)' : 'var(--status-err)',
                      }}
                    />
                    <span>{label}</span>
                    <span className="text-[var(--text-muted)]">{item.total_ms}ms</span>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Filter + Search + Custom Domains Strip */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[260px]">
            {/* Search input */}
            <div className="relative w-full sm:w-[232px]">
              <Search
                className="w-[15px] h-[15px] text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                strokeWidth={1.6}
              />
              <input
                type="text"
                spellCheck={false}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t(lang, 'common.search')}
                aria-label={t(lang, 'common.search')}
                className="input-field !pl-9 !pr-8"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch('')}
                  aria-label={t(lang, 'common.close')}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded-[5px] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors"
                >
                  <X className="w-3.5 h-3.5" strokeWidth={1.6} />
                </button>
              )}
            </div>

            {/* Segmented Filter */}
            <div
              role="tablist"
              aria-label={t(lang, 'services.title')}
              className="inline-flex items-center p-1 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5"
            >
              {(
                [
                  { id: 'all', label: tabs.all, count: counts.all },
                  { id: 'monitored', label: tabs.monitored, count: counts.monitored },
                  { id: 'favorites', label: tabs.favorites, count: counts.favorites },
                  { id: 'issues', label: tabs.issues, count: counts.issues },
                ] as const
              ).map((tab) => {
                const selected = filterTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    onClick={() => setFilterTab(tab.id)}
                    className={`inline-flex items-center gap-1.5 h-[30px] px-2.5 rounded-[6px] text-[12.5px] font-medium border transition-colors duration-150 ${
                      selected
                        ? 'bg-[var(--bg-card)] dark:bg-[var(--bg-elevated)] border-[var(--border-strong)] text-[var(--text-primary)]'
                        : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    <span>{tab.label}</span>
                    {tab.count > 0 && (
                      <span
                        className="font-mono text-[11px] tabular-nums"
                        style={{
                          color:
                            tab.id === 'issues' && tab.count > 0
                              ? 'var(--status-err)'
                              : 'var(--text-tertiary)',
                        }}
                      >
                        {tab.count}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Custom Domains Expander Trigger */}
          <button
            type="button"
            aria-expanded={domainsOpen}
            onClick={() => setDomainsOpen((v) => !v)}
            className={`btn-secondary !min-h-[38px] shrink-0 ${
              domainsOpen ? '!border-[var(--border-strong)]' : ''
            }`}
          >
            <Globe
              className="w-[15px] h-[15px] text-[var(--text-tertiary)]"
              strokeWidth={1.6}
            />
            <span>{t(lang, 'services.customDomains')}</span>
            {state.custom_domains.length > 0 && (
              <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)]">
                {state.custom_domains.length}
              </span>
            )}
          </button>
        </div>

        <p className="text-[12.5px] text-[var(--text-tertiary)] leading-snug">
          {t(lang, 'services.beginnerHint')}
        </p>

        {/* Inline Expandable Custom Domains Bar */}
        {domainsOpen && (
          <section
            data-snow-surface="true"
            className="surface-card px-4 py-3 flex flex-col gap-3"
          >
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                spellCheck={false}
                value={newDomain}
                onChange={(e) => setNewDomain(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') handleAddDomain();
                }}
                placeholder={t(lang, 'services.addDomainPlaceholder')}
                aria-label={t(lang, 'services.customDomains')}
                className="input-field font-mono !w-full sm:!w-[280px]"
              />
              <button
                type="button"
                disabled={!newDomain.trim()}
                onClick={handleAddDomain}
                className="btn-secondary !min-h-[38px] shrink-0"
              >
                <Plus className="w-[15px] h-[15px]" strokeWidth={1.6} />
                <span>{t(lang, 'common.add')}</span>
              </button>
            </div>

            {state.custom_domains.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-[var(--border-subtle)]">
                {state.custom_domains.map((domain) => (
                  <span
                    key={domain}
                    className="inline-flex items-center gap-1.5 pl-2.5 pr-1 py-1 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-input)] font-mono text-[12px] text-[var(--text-primary)]"
                  >
                    <span>{domain}</span>
                    <button
                      type="button"
                      onClick={() => handleRemoveDomain(domain)}
                      aria-label={`${t(lang, 'common.delete')} ${domain}`}
                      className="p-0.5 rounded-[4px] text-[var(--text-muted)] hover:text-[var(--status-err)] hover:bg-[var(--bg-hover)] transition-colors"
                    >
                      <Trash2 className="w-3.5 h-3.5" strokeWidth={1.6} />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </section>
        )}
      </div>

      {/* Unified Hairline-Divided Services Operational Table */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        {/* Column Headers */}
        <div className="hidden md:grid md:grid-cols-[24px_28px_minmax(180px,1.2fr)_minmax(240px,2fr)_84px_34px] items-center gap-3 px-4 py-2 border-b border-[var(--border-subtle)] text-[12px] font-medium text-[var(--text-tertiary)]">
          <span aria-hidden="true" />
          <span aria-hidden="true" />
          <span className="truncate">{cols.service}</span>
          <span className="truncate">{cols.telemetry}</span>
          <span className="text-right whitespace-nowrap">{cols.latency}</span>
          <span aria-hidden="true" />
        </div>

        {filteredCatalog.length === 0 ? (
          <div className="py-10 text-center text-[13px] text-[var(--text-tertiary)]">
            {cols.empty}
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-subtle)]">
            {filteredCatalog.map((item) => {
              const probes = state.results[item.id] ?? [];
              const summary = summarizeServiceProbes(probes);
              const rep = summary.representative;
              const isFav = favSet.has(item.id);
              const isMon = monSet.has(item.id);
              const isRedirect = isRedirectProbe(rep);
              const isChecking = checkingId === item.id;

              const phases: Array<{ label: string; value: number }> = [];
              if (rep) {
                if (rep.dns_ms !== null) {
                  phases.push({ label: t(lang, 'services.stage.dns'), value: rep.dns_ms });
                }
                if (rep.tcp_ms !== null) {
                  phases.push({ label: t(lang, 'services.stage.tcp'), value: rep.tcp_ms });
                }
                if (rep.tls_ms !== null) {
                  phases.push({ label: t(lang, 'services.stage.tls'), value: rep.tls_ms });
                }
                if (rep.ttfb_ms !== null) {
                  phases.push({ label: t(lang, 'services.stage.ttfb'), value: rep.ttfb_ms });
                }
              }

              const statusColor =
                summary.health === 'ok'
                  ? 'var(--status-ok)'
                  : summary.health === 'degraded'
                    ? 'var(--status-warn)'
                    : summary.health === 'fail'
                      ? 'var(--status-err)'
                      : 'var(--text-tertiary)';

              const dotColor =
                summary.health === 'ok'
                  ? 'var(--status-ok)'
                  : summary.health === 'degraded'
                    ? 'var(--status-warn)'
                    : summary.health === 'fail'
                      ? 'var(--status-err)'
                      : 'var(--text-muted)';

              const statusLabel =
                summary.health === 'ok'
                  ? t(lang, 'services.probeOk')
                  : summary.health === 'degraded'
                    ? t(lang, 'services.probeSlow')
                    : summary.health === 'fail'
                      ? t(lang, 'services.probeFail')
                      : t(lang, 'services.probePending');

              const repHostPrefix =
                rep && probes.length > 1 && rep.url ? `${probeHostname(rep.url)} · ` : '';

              return (
                <div
                  key={item.id}
                  className="grid grid-cols-[24px_28px_1fr_auto_34px] md:grid-cols-[24px_28px_minmax(180px,1.2fr)_minmax(240px,2fr)_84px_34px] items-center gap-x-3 gap-y-1.5 px-4 py-3 hover:bg-[var(--bg-hover)] transition-colors"
                >
                  {/* Monitor Checkbox */}
                  <button
                    type="button"
                    onClick={() => toggleMonitor(item.id)}
                    aria-pressed={isMon}
                    aria-label={`${t(lang, 'services.monitored')}: ${item.name}`}
                    className={`w-[18px] h-[18px] rounded-[5px] border flex items-center justify-center shrink-0 transition-colors ${
                      isMon
                        ? 'bg-[var(--accent)] border-transparent text-[var(--accent-fg)]'
                        : 'border-[var(--border-strong)] bg-[var(--bg-input)] text-transparent hover:border-[var(--text-secondary)]'
                    }`}
                  >
                    <Check className="w-3 h-3" strokeWidth={2.5} />
                  </button>

                  {/* Favorite Star */}
                  <button
                    type="button"
                    onClick={() => toggleFavorite(item.id)}
                    aria-pressed={isFav}
                    aria-label={`${t(lang, 'services.favoritesOnly')}: ${item.name}`}
                    className={`w-7 h-7 rounded-[6px] flex items-center justify-center shrink-0 transition-colors ${
                      isFav
                        ? 'text-[var(--status-warn)] hover:bg-[var(--bg-active)]'
                        : 'text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)]'
                    }`}
                  >
                    <Star
                      className="w-[15px] h-[15px]"
                      strokeWidth={1.6}
                      fill={isFav ? 'currentColor' : 'none'}
                    />
                  </button>

                  {/* Service Name & Domain Summary */}
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                        {item.name}
                      </span>
                      <span className="font-mono text-[11px] tabular-nums text-[var(--text-tertiary)] shrink-0">
                        {cols.domainsCount(item.domains.length)}
                      </span>
                    </div>
                    <div className="text-[12px] font-mono text-[var(--text-tertiary)] truncate">
                      {item.domains.slice(0, 2).join(' · ')}
                      {item.domains.length > 2 ? ` +${item.domains.length - 2}` : ''}
                    </div>
                  </div>

                  {/* Status + Phased Telemetry Breakdown */}
                  <div className="col-span-5 pl-[64px] md:col-span-1 md:pl-0 order-last md:order-none min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px]">
                      <span
                        className="inline-flex items-center gap-1.5 font-medium"
                        style={{ color: statusColor }}
                      >
                        <span
                          className="w-1.5 h-1.5 rounded-full shrink-0"
                          style={{ backgroundColor: dotColor }}
                        />
                        {statusLabel}
                      </span>

                      {rep?.status ? (
                        <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)]">
                          HTTP {rep.status}
                        </span>
                      ) : null}

                      {summary.throughputKbps !== null && (
                        <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-secondary)]">
                          CDN {summary.throughputKbps} KB/s
                        </span>
                      )}

                      {summary.udpOk !== null && (
                        <span
                          className="font-mono text-[11.5px]"
                          style={{
                            color: summary.udpOk
                              ? 'var(--status-ok)'
                              : 'var(--status-warn)',
                          }}
                        >
                          UDP {summary.udpOk ? 'OK' : 'Fail'}
                        </span>
                      )}

                      {isRedirect && (
                        <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--status-warn-soft)] text-[var(--status-warn)] text-[11px] font-medium">
                          {cols.redirect}
                        </span>
                      )}
                    </div>

                    {phases.length > 0 && (
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)]">
                        {phases.map((phase, idx) => (
                          <span key={phase.label} className="inline-flex items-center gap-1">
                            {idx > 0 && (
                              <span className="text-[var(--text-muted)]" aria-hidden="true">
                                ·
                              </span>
                            )}
                            <span className="text-[var(--text-muted)]">{phase.label}</span>
                            <span className="text-[var(--text-secondary)]">
                              {phase.value}ms
                            </span>
                          </span>
                        ))}
                      </div>
                    )}

                    {summary.health === 'fail' && rep && (rep.error || rep.detail || rep.failure_stage) && (
                      <div className="text-[12px] text-[var(--status-err)] truncate">
                        {repHostPrefix}
                        {rep.failure_stage
                          ? `${formatSentenceStage(rep.failure_stage)}: `
                          : ''}
                        {rep.error || rep.detail}
                      </div>
                    )}

                    {summary.health === 'degraded' && rep && (
                      <div className="text-[12px] text-[var(--status-warn)] truncate">
                        {repHostPrefix}
                        {rep.ms} {t(lang, 'common.ms')}
                      </div>
                    )}
                  </div>

                  {/* Right-Aligned Total Latency */}
                  <div
                    className="text-right font-mono text-[13px] tabular-nums shrink-0"
                    style={{
                      color:
                        summary.health === 'fail'
                          ? 'var(--status-err)'
                          : summary.health === 'degraded'
                            ? 'var(--status-warn)'
                            : rep
                              ? 'var(--text-primary)'
                              : 'var(--text-muted)',
                    }}
                  >
                    {rep ? `${rep.ms} ${t(lang, 'common.ms')}` : '—'}
                  </div>

                  {/* Single-Service Recheck Button */}
                  <button
                    type="button"
                    disabled={isChecking || checkingAll}
                    onClick={() => handleCheckOne(item.id)}
                    aria-label={`${t(lang, 'common.refresh')} ${item.name}`}
                    className="w-8 h-8 rounded-[7px] flex items-center justify-center text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors shrink-0"
                  >
                    <RefreshCw
                      className={`w-[15px] h-[15px] ${isChecking ? 'animate-spin text-[var(--accent)]' : ''}`}
                      strokeWidth={1.6}
                    />
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
