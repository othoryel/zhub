import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AppWindow,
  Check,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Terminal,
  Trash2,
  X,
  Globe,
  Lock,
  Zap,
  Shield,
} from 'lucide-react';
import { Hint } from '../components/Hint';
import { Button, PageHeader, StatusBadge, Tabs, Tooltip } from '../components/ui';
import { api } from '../api';
import {
  isProtectedProcess,
  normalizeDomainRule,
  processKey as normalizeKey,
  validDomain,
  validProcess,
} from '../utils/routing';
import { t } from '../i18n';
import { useZhubStore } from '../store';
import type { AppRouteRule, DomainRouteRule, InstalledApp } from '../types';

type FilterTab = 'all' | 'custom';

function normalizeProcess(raw: string): string {
  return raw.trim();
}

type AppTarget = 'vpn' | 'direct' | 'zapret';

// Prioritize real internet apps & games above utility tools (7-Zip, CPU-Z, CrystalDiskInfo, etc.)
const POPULAR_APP_HINTS = [
  'discord',
  'vesktop',
  'chrome',
  'chromium',
  'firefox',
  'librewolf',
  'zen',
  'edge',
  'opera',
  'brave',
  'yandex',
  'vivaldi',
  'telegram',
  'steam',
  'lutris',
  'heroic',
  'prism',
  'cs2',
  'faceit',
  'valorant',
  'riot',
  'roblox',
  'epic',
  'ubisoft',
  'ea app',
  'origin',
  'battle.net',
  'spotify',
  'obs',
  'vlc',
  'qbittorrent',
  'torrent',
  'minecraft',
  'dota',
  'tarkov',
  'warframe',
  'fortnite',
  'apex',
  'steamlibrary',
  'steamapps',
];

function appPriorityRank(app: InstalledApp): number {
  const hay = `${app.name} ${app.process} ${app.path}`.toLowerCase();
  for (let i = 0; i < POPULAR_APP_HINTS.length; i += 1) {
    if (hay.includes(POPULAR_APP_HINTS[i])) {
      return 0;
    }
  }
  return 1;
}

function Routes({
  name,
  value,
  onChange,
  disabled,
  ru,
}: {
  name: string;
  value: string;
  onChange: (next: AppTarget) => void;
  disabled: boolean;
  ru: boolean;
}) {
  return (
    <div
      role="radiogroup"
      aria-label={name}
      className="inline-flex shrink-0 rounded-[10px] bg-[var(--bg-input)] border border-[var(--border-subtle)] p-0.5 gap-0.5"
    >
      {(
        [
          { key: 'zapret', label: 'Zapret', Icon: Zap },
          { key: 'vpn', label: 'VPN', Icon: Shield },
          { key: 'direct', label: ru ? 'Напрямую' : 'Direct', Icon: Globe },
        ] as const
      ).map(({ key, label, Icon }) => (
        <button
          type="button"
          key={key}
          role="radio"
          aria-checked={key === value}
          disabled={disabled}
          onClick={() => {
            if (value !== key) onChange(key);
          }}
          className={
            'inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[12.5px] leading-[1.4] rounded-[7px] font-medium transition-colors ' +
            (key === value
              ? 'bg-[var(--bg-elevated)] shadow-sm ' +
                (key === 'vpn'
                  ? 'text-[var(--accent)]'
                  : key === 'zapret'
                    ? 'text-[var(--status-warn)]'
                    : 'text-[var(--status-ok)]')
              : 'text-[var(--text-tertiary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]')
          }
        >
          <Icon size={13} />
          {label}
        </button>
      ))}
    </div>
  );
}

export function AppsPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const saveAppRules = useZhubStore((s) => s.saveAppRules);
  const saveDomainRules = useZhubStore((s) => s.saveDomainRules);
  const showToast = useZhubStore((s) => s.showToast);

  const ru = lang === 'ru';
  const connectCombined = useZhubStore((s) => s.connectCombined);
  const connectVpn = useZhubStore((s) => s.connectVpn);
  const setMode = useZhubStore((s) => s.setMode);
  const [reconnecting, setReconnecting] = useState(false);
  const [apps, setApps] = useState<InstalledApp[]>([]);
  const [loadingApps, setLoadingApps] = useState(true);
  const [search, setSearch] = useState('');
  const [filterTab, setFilterTab] = useState<FilterTab>('all');
  const [rulesTab, setRulesTab] = useState<'apps' | 'domains'>('apps');
  const [manualOpen, setManualOpen] = useState(false);
  const [customProcess, setCustomProcess] = useState('');
  const [customRoute, setCustomRoute] = useState<AppTarget>('vpn');
  const [domainOpen, setDomainOpen] = useState(false);
  const [customDomain, setCustomDomain] = useState('');
  const [customDomainRoute, setCustomDomainRoute] = useState<AppTarget>('vpn');
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [savedKey, setSavedKey] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

  const isLinux = state?.platform === 'linux';
  const manualInputRef = useRef<HTMLInputElement | null>(null);
  const loadReqIdRef = useRef(0);
  const processKey = useCallback((raw: string) => normalizeKey(raw, isLinux, true), [isLinux]);
  const loadApps = useCallback(async () => {
    const reqId = ++loadReqIdRef.current;
    setLoadingApps(true);
    try {
      const list = await api.listInstalledApps();
      if (reqId === loadReqIdRef.current) {
        setApps(list);
      }
    } catch (err) {
      if (reqId === loadReqIdRef.current) {
        const msg = err instanceof Error ? err.message : String(err);
        showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
      }
    } finally {
      if (reqId === loadReqIdRef.current) {
        setLoadingApps(false);
      }
    }
  }, [lang, showToast]);

  useEffect(() => {
    void loadApps();
  }, [loadApps]);

  const rules = state?.combined_rules ?? [];
  const domainRules = state?.domain_rules ?? [];
  const defaultRoute = state?.combined_default_route ?? 'zapret';
  const directApps = rules.filter((r) => r.route === 'direct' && !isProtectedProcess(r.process));
  const directDomains = domainRules.filter((r) => r.route === 'direct');
  useEffect(() => {
    setCustomRoute(defaultRoute === 'vpn' ? 'zapret' : 'vpn');
    setCustomDomainRoute(defaultRoute === 'vpn' ? 'zapret' : 'vpn');
  }, [defaultRoute]);

  const rulesByKey = useMemo(() => {
    const map = new Map<string, AppRouteRule>();
    for (const rule of rules) {
      map.set(processKey(rule.process), rule);
    }
    return map;
  }, [rules, processKey]);

  const ruleKey = useCallback(
    (app: InstalledApp) => {
      const path = processKey(app.path);
      return path && rulesByKey.has(path) ? path : processKey(app.process);
    },
    [rulesByKey, processKey],
  );

  const installedProcessKeys = useMemo(() => {
    const set = new Set<string>();
    for (const app of apps) {
      if (app.detected_process && app.process) {
        set.add(ruleKey(app));
      }
    }
    return set;
  }, [apps, ruleKey]);

  const manualOnlyRules = useMemo(() => {
    if (!state) return [];
    const q = search.trim().toLowerCase();
    return rules.filter((rule) => {
      if (installedProcessKeys.has(processKey(rule.process))) return false;
      if (!q) return true;
      return rule.process.toLowerCase().includes(q) || rule.route.toLowerCase().includes(q);
    });
  }, [state, rules, installedProcessKeys, search, processKey]);

  const filteredApps = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apps
      .filter((app) => {
        const hasRule = app.detected_process && rulesByKey.has(ruleKey(app));
        if (filterTab === 'custom' && !hasRule) return false;
        if (!q) return true;
        return (
          app.name.toLowerCase().includes(q) ||
          app.process.toLowerCase().includes(q) ||
          app.path.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const aRule = a.detected_process && rulesByKey.has(ruleKey(a)) ? 0 : 1;
        const bRule = b.detected_process && rulesByKey.has(ruleKey(b)) ? 0 : 1;
        if (aRule !== bRule) return aRule - bRule;
        if (a.detected_process !== b.detected_process) return a.detected_process ? -1 : 1;
        const ar = a.source === 'running' ? 0 : 1;
        const br = b.source === 'running' ? 0 : 1;
        if (ar !== br) return ar - br;
        const pa = appPriorityRank(a);
        const pb = appPriorityRank(b);
        if (pa !== pb) return pa - pb;
        return a.name.localeCompare(b.name);
      });
  }, [apps, search, filterTab, rulesByKey, ruleKey]);

  if (!state) return null;

  const locked = Boolean(savingKey) || reconnecting || !!state.busy;
  const apply = async () => {
    if (locked) return;
    setReconnecting(true);
    try {
      if (state.mode === 'combined' && state.active_profile)
        await connectCombined(state.active_profile);
      else if (state.mode === 'vpn' && state.active_profile) await connectVpn(state.active_profile);
      else if (state.mode === 'zapret') await setMode('zapret');
    } finally {
      setReconnecting(false);
    }
  };
  const markSaved = (key: string) => {
    setSavedKey(key);
    window.setTimeout(() => {
      setSavedKey((cur) => (cur === key ? null : cur));
    }, 1500);
  };

  const commitRules = async (nextRules: AppRouteRule[], nextDefault: string, key: string) => {
    if (locked) return false;
    setSavingKey(key);
    try {
      const ok = await saveAppRules(nextRules, nextDefault, true);
      if (ok) markSaved(key);
      return ok;
    } finally {
      setSavingKey((cur) => (cur === key ? null : cur));
    }
  };

  const handleDefaultRouteChange = async (nextDefault: AppTarget) => {
    if (defaultRoute === nextDefault) return;
    await commitRules(rules, nextDefault, '__default__');
  };

  const protectedProcessToast = ru
    ? 'Служебные процессы ZHub (zhub, zhub-daemon, sing-box, winws, nfqws) всегда идут напрямую и недоступны для изменения.'
    : 'ZHub internal processes (zhub, zhub-daemon, sing-box, winws, nfqws) always route directly and cannot be changed.';

  // Direct 1-click toggle:
  // Choosing the same route as `defaultRoute` removes any redundant override (clean default);
  // Choosing the opposite route stores an explicit override rule.
  const handleToggleEffectiveRoute = async (
    processName: string,
    targetRoute: AppTarget,
    isManualOnly = false,
  ) => {
    if (isProtectedProcess(processName)) {
      showToast(protectedProcessToast, 'error');
      return;
    }
    const key = processKey(processName);
    const filtered = rules.filter((r) => processKey(r.process) !== key);
    const nextRules =
      !isManualOnly && targetRoute === defaultRoute
        ? filtered
        : [...filtered, { process: normalizeProcess(processName), route: targetRoute }];
    await commitRules(nextRules, defaultRoute, key);
  };

  const handleClearSingleRule = async (processName: string) => {
    const key = processKey(processName);
    const nextRules = rules.filter((r) => processKey(r.process) !== key);
    await commitRules(nextRules, defaultRoute, key);
  };

  const handleResetAllRules = async () => {
    if (rules.length === 0) return;
    await commitRules([], defaultRoute, '__reset_all__');
  };

  const handleAddCustomProcess = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = normalizeProcess(customProcess);
    if (!cleaned || locked) return;
    if (!validProcess(cleaned, isLinux)) {
      showToast(t(lang, 'combined.multi'), 'error');
      return;
    }
    if (isProtectedProcess(cleaned)) {
      showToast(protectedProcessToast, 'error');
      return;
    }
    const key = processKey(cleaned);
    const filtered = rules.filter((r) => processKey(r.process) !== key);
    const nextRules = [...filtered, { process: cleaned, route: customRoute }];
    if (await commitRules(nextRules, defaultRoute, key)) setCustomProcess('');
  };

  const commitDomainRules = async (nextRules: DomainRouteRule[], key: string) => {
    if (locked) return false;
    setSavingKey(key);
    try {
      const ok = await saveDomainRules(nextRules);
      if (ok) markSaved(key);
      return ok;
    } finally {
      setSavingKey((cur) => (cur === key ? null : cur));
    }
  };

  const handleAddDomain = async (e: React.FormEvent) => {
    e.preventDefault();
    const domain = normalizeDomainRule(customDomain);
    if (!domain || !validDomain(customDomain) || locked) {
      showToast(ru ? 'Укажите домен или IP без схемы и пути.' : 'Enter a domain or IP without a scheme or path.', 'error');
      return;
    }
    if (domainRules.some((r) => r.domain_suffix === domain)) {
      showToast(ru ? 'Для этого домена уже есть правило.' : 'A rule for this domain already exists.', 'error');
      return;
    }
    const next = [...domainRules, { domain_suffix: domain, route: customDomainRoute, source: 'manual' }];
    if (await commitDomainRules(next, 'domain:' + domain)) setCustomDomain('');
  };

  const handleDomainRouteChange = async (domain: string, route: AppTarget) => {
    const next = domainRules.map((r) => r.domain_suffix === domain ? { ...r, route, source: 'manual' } : r);
    await commitDomainRules(next, 'domain:' + domain);
  };

  const handleDeleteDomain = async (domain: string) => {
    await commitDomainRules(domainRules.filter((r) => r.domain_suffix !== domain), 'domain:' + domain);
  };

  const filteredDomainRules = domainRules.filter((r) => {
    const q = search.trim().toLowerCase();
    return !q || r.domain_suffix.toLowerCase().includes(q) || r.route.toLowerCase().includes(q);
  });

  const directWarning =
    state.active_profile &&
    state.profiles.some(
      (p) => p.id === state.active_profile && p.native_only === true,
    );
  const rows = [
    ...manualOnlyRules.map((rule) => ({
      name: rule.process,
      path: '',
      process: rule.process,
      manual: true,
      detected: true,
      isRunning: false,
    })),
    ...filteredApps.map((app) => ({
      name: app.name,
      path: app.path,
      process: rulesByKey.get(ruleKey(app))?.process ?? app.process,
      manual: false,
      detected: app.detected_process,
      isRunning: app.source === 'running',
    })),
  ];
  const defaultLabel = ru ? 'По умолчанию' : 'Default route';
  const add = ru ? 'Добавить процесс' : 'Add process';
  const reset = ru ? 'Вернуть общее правило' : 'Reset to default';
  return (
    <div className="space-y-4">
      <PageHeader
        title={t(lang, 'apps.title')}
        subtitle={
          ru
            ? 'Укажите, какие приложения и домены идут через Zapret, VPN или напрямую.'
            : 'Choose which apps and domains route via Zapret, VPN, or direct connection.'
        }
        badge={
          <StatusBadge
            tone="muted"
            label={t(lang, 'apps.rulesCount', { count: rules.length + domainRules.length })}
          />
        }
        actions={
          <>
            <Hint
              text={
                ru
                  ? 'Правило процесса важнее доменного, полный путь важнее имени процесса. Доменное правило действует и на поддомены. Если один компонент выключен, его трафик использует второй. «Напрямую» исключает оба. Для разделения нужен sing-box.'
                  : 'Process rules win over domain rules; paths win over process names. A domain rule also covers subdomains. When one component is off, its traffic uses the other. Direct skips both. Routing requires sing-box.'
              }
            />
            {rules.length > 0 &&
              (confirmReset ? (
                <div className="inline-flex items-center gap-1.5">
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={locked}
                    onClick={() => {
                      setConfirmReset(false);
                      void handleResetAllRules();
                    }}
                  >
                    {ru ? 'Удалить все' : 'Remove all'}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={locked}
                    onClick={() => setConfirmReset(false)}
                  >
                    {ru ? 'Отмена' : 'Cancel'}
                  </Button>
                </div>
              ) : (
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={locked}
                  onClick={() => setConfirmReset(true)}
                >
                  <RotateCcw size={14} aria-hidden="true" />
                  <span>{ru ? 'Сбросить' : 'Reset'}</span>
                </Button>
              ))}
            <Button
              variant="secondary"
              size="sm"
              iconOnly
              tooltip={t(lang, 'common.refresh')}
              aria-label={t(lang, 'common.refresh')}
              onClick={() => void loadApps()}
              disabled={loadingApps}
            >
              <RefreshCw size={15} className={loadingApps ? 'animate-spin' : ''} aria-hidden="true" />
            </Button>
          </>
        }
      />
      <div className="surface-card flex flex-wrap items-center justify-between px-4 py-3 gap-3">
        <span className="text-[14px] font-medium">
          {defaultLabel}
          <span className="block text-[12px] font-normal text-[var(--text-tertiary)]">
            {ru ? 'Для приложений без правила' : 'For apps without a rule'}
          </span>
        </span>
        <Routes
          name={defaultLabel}
          value={defaultRoute}
          disabled={locked}
          ru={ru}
          onChange={(v) => void handleDefaultRouteChange(v)}
        />
      </div>
      {(directApps.length > 0 || directDomains.length > 0) && (
        <section className="surface-card p-4 space-y-3" aria-label="Direct exceptions">
          <div className="space-y-1">
            <p className="font-medium text-[var(--status-warn)]">
              {ru
                ? `Сохранённые исключения «Напрямую»: приложения — ${directApps.length}, домены — ${directDomains.length}`
                : `Saved Direct exceptions: ${directApps.length} ${directApps.length === 1 ? 'app' : 'apps'}, ${directDomains.length} ${directDomains.length === 1 ? 'domain' : 'domains'}`}
            </p>
            <p className="text-[12px] text-[var(--text-secondary)]">
              {ru
                ? 'Изменение маршрута по умолчанию не меняет сохранённые исключения. Нативный VPN не может применять правила «Напрямую». Меняйте отдельные правила только если хотите направить их через VPN.'
                : 'Changing the default route does not change saved exceptions. Native-only VPN profiles cannot apply Direct exceptions. Change individual rules only if you intend them to go through VPN.'}
            </p>
            {defaultRoute === 'direct' && (
              <p className="text-[12px] text-[var(--status-warn)]">
                {ru ? 'Маршрут по умолчанию тоже «Напрямую». Измените его выше, если хотите направить весь трафик через VPN.' : 'The default route is also Direct. Change it above if you intend all traffic to use VPN.'}
              </p>
            )}
          </div>
          {directApps.map((rule) => (
            <div key={'direct-app:'+rule.process} className="flex items-center justify-between gap-2 text-[12px]">
              <span className="min-w-0 break-all" title={rule.process}>{rule.process}</span>
              <Button variant="secondary" size="sm" disabled={locked}
                aria-label={(ru ? 'Через VPN ' : 'Set VPN for ') + rule.process}
                onClick={() => void handleToggleEffectiveRoute(rule.process, 'vpn', true)}>
                {ru ? 'Через VPN' : 'Set VPN'}
              </Button>
            </div>
          ))}
          {directDomains.map((rule) => (
            <div key={'direct-domain:'+rule.domain_suffix} className="flex items-center justify-between gap-2 text-[12px]">
              <span className="min-w-0 break-all" title={rule.domain_suffix}>{rule.domain_suffix}</span>
              <Button variant="secondary" size="sm" disabled={locked}
                aria-label={(ru ? 'Через VPN ' : 'Set VPN for ') + rule.domain_suffix}
                onClick={() => void handleDomainRouteChange(rule.domain_suffix, 'vpn')}>
                {ru ? 'Через VPN' : 'Set VPN'}
              </Button>
            </div>
          ))}
        </section>
      )}
      {directWarning ? (
        <p className="text-[13px] text-[var(--status-warn)]">
          {ru
            ? 'Для нативного профиля действуют маршруты самого профиля. Выберите профиль sing-box или совместимый AmneziaWG для правил приложений и доменов.'
            : 'Native-only profiles use their own routes. Select a sing-box or compatible AmneziaWG profile for app and domain routing.'}
        </p>
      ) : (
        state.combined_pending && (
          <Button variant="primary" disabled={locked} onClick={() => void apply()}>
            {t(lang, 'combined.apply')}
          </Button>
        )
      )}

      <Tabs
        variant="underline"
        value={rulesTab}
        onChange={setRulesTab}
        ariaLabel={t(lang, 'apps.title')}
        items={[
          { id: 'apps', label: ru ? 'Приложения' : 'Apps', icon: AppWindow, count: rules.length },
          { id: 'domains', label: ru ? 'Домены' : 'Domains', icon: Globe, count: domainRules.length },
        ]}
      />

      <label className="flex items-center gap-2 w-full px-3 h-9 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-input)] focus-within:shadow-[var(--focus-ring)]">
        <Search size={15} className="text-[var(--text-tertiary)]" aria-hidden="true" />
        <input
          type="search"
          spellCheck={false}
          className="w-full min-w-0 bg-transparent outline-none text-[13px]"
          placeholder={
            rulesTab === 'domains'
              ? ru
                ? 'Поиск по домену или маршруту'
                : 'Search domain or route'
              : ru
                ? 'Название, процесс или домен'
                : 'App, process or domain'
          }
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </label>

      <div hidden={rulesTab !== 'apps'} className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          variant={filterTab === 'custom' ? 'primary' : 'secondary'}
          aria-pressed={filterTab === 'custom'}
          onClick={() => setFilterTab(filterTab === 'all' ? 'custom' : 'all')}
        >
          {ru ? 'Свои правила' : 'Custom rules'}
        </Button>
        <Button
          size="sm"
          variant="secondary"
          aria-expanded={manualOpen}
          onClick={() => setManualOpen(!manualOpen)}
        >
          <Plus size={14} aria-hidden="true" />
          <span>{add}</span>
        </Button>
      </div>
      {manualOpen && (
        <form
          className="surface-card flex flex-wrap gap-2 items-center p-3"
          onSubmit={handleAddCustomProcess}
        >
          <input
            ref={manualInputRef}
            spellCheck={false}
            autoFocus
            className="flex-1 min-w-[145px] text-[13px] px-2 py-2 bg-[var(--bg-input)] border border-[var(--border-subtle)] rounded-lg"
            value={customProcess}
            onChange={(e) => setCustomProcess(e.target.value)}
            placeholder={isLinux ? 'firefox · /opt/app' : 'firefox.exe'}
            aria-label={add}
          />
          <Routes name={add} value={customRoute} onChange={setCustomRoute} disabled={locked} ru={ru} />
          <Button
            type="submit"
            variant="primary"
            size="sm"
            iconOnly
            aria-label={ru ? 'Сохранить' : 'Save'}
            disabled={!customProcess.trim() || locked}
            tooltip={ru ? 'Сохранить' : 'Save'}
          >
            <Check size={16} aria-hidden="true" />
          </Button>
          <Button
            variant="ghost"
            size="sm"
            iconOnly
            aria-label={ru ? 'Закрыть' : 'Close'}
            onClick={() => setManualOpen(false)}
          >
            <X size={15} aria-hidden="true" />
          </Button>
        </form>
      )}
      <section className="surface-card divide-y divide-[var(--border-subtle)]">
        {!rows.length && (
          <div className="p-6 text-center text-[13px] text-[var(--text-secondary)]">
            {loadingApps ? '…' : ru ? 'Нет подходящих приложений' : 'No matching apps'}
          </div>
        )}
        {rows.map(({ name, path, process, manual, detected, isRunning }, idx) => {
          const key = processKey(process);
          const isProtected =
            isProtectedProcess(process) ||
            isProtectedProcess(path.replace(/[\\/]+$/, '')) ||
            (!detected && isProtectedProcess(name));
          const override = isProtected ? undefined : rulesByKey.get(key);
          const Icon = manual ? Terminal : AppWindow;
          return (
            <div
              key={name + path + idx}
              className="flex items-center gap-3 px-4 py-3 hover:bg-[var(--bg-hover)]"
            >
              <Icon
                className={override ? 'text-[var(--accent)] shrink-0' : 'text-[var(--text-tertiary)] shrink-0'}
                size={17}
                aria-hidden="true"
              />
              <div className="min-w-0 flex-1 flex flex-col gap-0.5">
                <div className="min-w-0 flex items-center gap-2">
                  <Tooltip content={name} className="min-w-0">
                    <div className="text-[14px] font-medium leading-snug text-[var(--text-primary)] truncate">
                      {name}
                    </div>
                  </Tooltip>
                  {isRunning && (
                    <span className="shrink-0 inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[5px] bg-[var(--status-ok-soft)] text-[var(--status-ok)] text-[10.5px] font-medium leading-none">
                      <span className="w-1.5 h-1.5 rounded-full bg-[var(--status-ok)]" aria-hidden="true" />
                      <span>{ru ? 'Запущен' : 'Running'}</span>
                    </span>
                  )}
                </div>
                <div className="min-w-0">
                  <Tooltip content={path || process}>
                    <div className="text-[11.5px] font-mono leading-snug text-[var(--text-tertiary)] truncate">
                      {manual ? (ru ? 'Вручную' : 'Manual') : path || process}
                    </div>
                  </Tooltip>
                </div>
              </div>
              {savedKey === key && <Check size={14} className="text-[var(--status-ok)] shrink-0" aria-hidden="true" />}
              {override && (
                <Button
                  variant="ghost"
                  size="sm"
                  iconOnly
                  disabled={locked}
                  onClick={() => void handleClearSingleRule(process)}
                  tooltip={manual ? t(lang, 'common.delete') : reset}
                  aria-label={manual ? t(lang, 'common.delete') : reset}
                >
                  {manual ? <Trash2 size={14} aria-hidden="true" /> : <RotateCcw size={14} aria-hidden="true" />}
                </Button>
              )}
              {isProtected ? (
                <Tooltip
                  content={
                    ru
                      ? 'Служебный процесс ZHub всегда идёт напрямую, чтобы избежать зацикливания трафика.'
                      : 'ZHub internal processes always route directly to prevent routing loops.'
                  }
                >
                  <span
                    aria-label={ru ? `${name}: всегда напрямую (заблокировано)` : `${name}: always direct (locked)`}
                    className="inline-flex shrink-0 items-center gap-1.5 px-2.5 py-1.5 rounded-[10px] bg-[var(--bg-input)] border border-[var(--border-subtle)] text-[12px] font-medium text-[var(--text-tertiary)] select-none"
                  >
                    <Lock size={12.5} aria-hidden="true" />
                    <span>{ru ? 'Всегда напрямую' : 'Always direct'}</span>
                  </span>
                </Tooltip>
              ) : detected && process ? (
                <Routes
                  name={name}
                  value={override?.route ?? defaultRoute}
                  disabled={locked}
                  ru={ru}
                  onChange={(route) =>
                    void handleToggleEffectiveRoute(process, route, manual || /[\\/]/.test(process))
                  }
                />
              ) : (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    setManualOpen(true);
                    setCustomProcess('');
                    requestAnimationFrame(() => {
                      manualInputRef.current?.scrollIntoView({ block: 'center' });
                      manualInputRef.current?.focus();
                    });
                  }}
                >
                  {ru ? 'Указать процесс' : 'Specify process'}
                </Button>
              )}
            </div>
          );
        })}
      </section>
      </div>

      <div hidden={rulesTab !== 'domains'}>
      <section className="surface-card">
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <span className="text-[14px] font-medium">
            {ru ? 'Доменные правила' : 'Domain rules'}
            <span className="block text-[12px] font-normal text-[var(--text-tertiary)]">
              {ru ? 'Домен и его поддомены, либо один IP-адрес. Правило процесса важнее.' : 'A domain and its subdomains, or a single IP address. Process rules win.'}
            </span>
          </span>
          <Button variant="secondary" size="sm" aria-expanded={domainOpen} onClick={() => setDomainOpen(!domainOpen)}>
            <Plus size={14} aria-hidden="true" />
            <span>{ru ? 'Добавить домен' : 'Add domain'}</span>
          </Button>
        </div>
        {domainOpen && (
          <form className="flex flex-wrap gap-2 items-center px-4 pb-3" onSubmit={handleAddDomain}>
            <input
              spellCheck={false}
              autoFocus
              className="flex-1 min-w-[180px] text-[13px] px-2 py-2 bg-[var(--bg-input)] border border-[var(--border-subtle)] rounded-lg"
              value={customDomain}
              onChange={(e) => setCustomDomain(e.target.value)}
              placeholder="example.com · *.example.com · 192.0.2.10"
              aria-label={ru ? 'Добавить домен' : 'Add domain'}
            />
            <Routes name={ru ? 'Маршрут домена' : 'Domain route'} value={customDomainRoute} onChange={setCustomDomainRoute} disabled={locked} ru={ru} />
            <Button type="submit" variant="primary" size="sm" iconOnly aria-label={ru ? 'Сохранить' : 'Save'} disabled={!customDomain.trim() || locked} tooltip={ru ? 'Сохранить' : 'Save'}>
              <Check size={16} aria-hidden="true" />
            </Button>
            <Button variant="ghost" size="sm" iconOnly aria-label={ru ? 'Закрыть' : 'Close'} onClick={() => setDomainOpen(false)}>
              <X size={15} aria-hidden="true" />
            </Button>
          </form>
        )}
        <div className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
          {!filteredDomainRules.length && (
            <div className="p-4 text-center text-[13px] text-[var(--text-secondary)]">
              {ru ? 'Доменных правил нет' : 'No domain rules'}
            </div>
          )}
          {filteredDomainRules.map((rule) => (
            <div key={rule.domain_suffix} className="flex items-center gap-3 px-4 py-3 hover:bg-[var(--bg-hover)]">
              <Globe className="text-[var(--accent)] shrink-0" size={17} aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <Tooltip content={rule.domain_suffix}>
                  <div className="text-[14px] font-medium leading-relaxed truncate">{rule.domain_suffix}</div>
                </Tooltip>
                <div className="text-[11.5px] leading-relaxed text-[var(--text-tertiary)]">
                  {rule.source === 'auto_fix'
                    ? ru
                      ? 'Автофикс'
                      : 'Auto-fix'
                    : rule.source === 'twitch_1080p'
                      ? ru
                        ? 'Обход геоблокировок'
                        : 'Geo-bypass'
                      : ru
                        ? 'Вручную'
                        : 'Manual'}
                </div>
              </div>
              {savedKey === 'domain:' + rule.domain_suffix && <Check size={14} className="text-[var(--status-ok)] shrink-0" aria-hidden="true" />}
              <Button variant="ghost" size="sm" iconOnly disabled={locked} onClick={() => void handleDeleteDomain(rule.domain_suffix)} tooltip={t(lang, 'common.delete')} aria-label={t(lang, 'common.delete')}>
                <Trash2 size={14} aria-hidden="true" />
              </Button>
              <Routes name={rule.domain_suffix} value={rule.route} disabled={locked} ru={ru} onChange={(route) => void handleDomainRouteChange(rule.domain_suffix, route)} />
            </div>
          ))}
        </div>
      </section>
      </div>
    </div>
  );
}
