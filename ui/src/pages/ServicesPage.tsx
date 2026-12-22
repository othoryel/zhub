import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Check,
  ChevronDown,
  Clock,
  Eye,
  Globe,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  Sliders,
  Star,
  Trash2,
  Undo2,
  Wrench,
  X,
} from 'lucide-react';
import { Hint } from '../components/Hint';
import { Select, type SelectOption } from '../components/Select';
import {
  Button,
  Disclosure,
  PageHeader,
  SectionCard,
  StatusBadge,
  Switch,
  Tabs,
  Tooltip,
  type TabItem,
} from '../components/ui';
import { formatCountdown, formatInterval, t, type ResolvedLang } from '../i18n';
import { useZhubStore, type ServicesTabId } from '../store';
import type { SiteFixDecision, WatchEntry } from '../types';
import {
  isRedirectProbe,
  probeHostname,
  summarizeServiceProbes,
} from '../utils/probeHealth';
import { customHost } from '../utils/siteChecks';
import { AddressCheck, watchEntryDomain } from './AddressCheck';
import { addSite, CustomDomains, ServiceDetails, siteRoot, type DomainSaved } from './CustomDomains';

const INTERVAL_PRESETS = [5, 10, 15, 30, 60, 120, 180, 360, 720, 1440];

type FilterTab = 'all' | 'monitored' | 'favorites' | 'custom' | 'issues';

function isOwnSite(item: { id: string; source?: string }): boolean {
  return item.source === 'user-site' || item.id.startsWith('user-');
}

function hasCustomDomain(
  item: { id: string; source?: string; domains: string[] },
  customRootSet: Set<string>,
): boolean {
  return isOwnSite(item) || item.domains.some((d) => customRootSet.has(siteRoot(d)));
}

function filterLabels(lang: ResolvedLang): Record<FilterTab, string> {
  return lang === 'ru'
    ? {
        all: 'Все',
        monitored: 'Отслеживаемые',
        favorites: 'Избранные',
        custom: 'Свои сайты',
        issues: 'Сбои',
      }
    : {
        all: 'All',
        monitored: 'Monitored',
        favorites: 'Favorites',
        custom: 'Custom sites',
        issues: 'Issues',
      };
}

function columnLabels(lang: ResolvedLang) {
  return lang === 'ru'
    ? {
        service: 'Сервис',
        telemetry: 'Статус',
        latency: 'Отклик',
        empty: 'Подходящие сервисы не найдены',
        redirect: 'Редирект ISP',
        domainsCount: (n: number) => `${n} дом.`,
      }
    : {
        service: 'Service',
        telemetry: 'Status',
        latency: 'Latency',
        empty: 'No matching services',
        redirect: 'ISP redirect',
        domainsCount: (n: number) => (n === 1 ? '1 domain' : `${n} domains`),
      };
}

function formatSentenceStage(raw: string): string {
  const cleaned = raw.trim().replace(/[_-]+/g, ' ');
  if (!cleaned) return '';
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1).toLowerCase();
}

function useSiteControls() {
  const mode = useZhubStore((s) => s.state?.mode);
  const lang = useZhubStore((s) => s.lang);
  const fixSiteNow = useZhubStore((s) => s.fixSiteNow);
  const rollbackSiteFix = useZhubStore((s) => s.rollbackSiteFix);
  const [busyId, setBusyId] = useState<string | null>(null);
  const ru = lang === 'ru';
  const copy = ru
    ? {
        catalog: 'Выбрать сервис из каталога',
        add: 'Добавить',
        empty: 'Нет сайтов под наблюдением',
        auto: 'Автовыбор',
        direct: 'Напрямую',
        excluded: 'Пауза',
        fix: 'Исправить',
        accept: 'Включить Zapret + VPN',
        rollback: 'Откатить',
        route: 'Маршрут',
        recheck: 'Перепроверка',
        cooldown: 'Пауза до',
        noDecision: 'Ожидает проверки',
        status: {
          watching: 'Наблюдение',
          healthy: 'Работает',
          degraded: 'Нестабильно',
          broken: 'Недоступен',
          network_down: 'Сеть недоступна',
          inconclusive: 'Неясно',
          fixed: 'Исправлено',
          offered: 'Можно включить Zapret + VPN',
          cooldown: 'Автоисправление на паузе',
          needs_profile: 'Нужен VPN-профиль',
        } as Record<string, string>,
      }
    : {
        catalog: 'Select service from catalog',
        add: 'Add',
        empty: 'No sites monitored',
        auto: 'Automatic',
        direct: 'Direct',
        excluded: 'Paused',
        fix: 'Fix now',
        accept: 'Enable combined',
        rollback: 'Roll back',
        route: 'Route',
        recheck: 'Recheck',
        cooldown: 'Cooldown until',
        noDecision: 'Not checked by automation yet',
        status: {
          watching: 'Watching',
          healthy: 'Healthy',
          degraded: 'Degraded',
          broken: 'Broken',
          network_down: 'Network down',
          inconclusive: 'Inconclusive',
          fixed: 'Fixed',
          offered: 'Combined offered',
          cooldown: 'Cooldown after failure or rollback',
          needs_profile: 'VPN profile needed',
        } as Record<string, string>,
      };

  const runFix = async (id: string) => {
    setBusyId(id);
    try {
      await fixSiteNow(id);
    } finally {
      setBusyId(null);
    }
  };
  const runRollback = async (id: string) => {
    setBusyId(id);
    try {
      await rollbackSiteFix(id);
    } finally {
      setBusyId(null);
    }
  };
  const when = (ts: number | null) =>
    ts
      ? new Date(ts * 1000).toLocaleString(ru ? 'ru-RU' : 'en-GB', {
          day: 'numeric',
          month: 'short',
          hour: '2-digit',
          minute: '2-digit',
        })
      : '';
  const statusTone = (d?: SiteFixDecision) =>
    !d
      ? 'muted'
      : ['fixed', 'healthy'].includes(d.status)
        ? 'ok'
        : ['broken', 'network_down', 'needs_profile'].includes(d.status)
          ? 'err'
          : ['degraded', 'offered', 'cooldown'].includes(d.status)
            ? 'warn'
            : 'muted';

  const decisionLine = (d?: SiteFixDecision) => (
    <div className="min-w-0 space-y-0.5">
      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        <StatusBadge
          tone={statusTone(d) as 'ok' | 'warn' | 'err' | 'muted'}
          dot
          label={d ? copy.status[d.status] ?? d.status : copy.noDecision}
        />
        {d?.route ? (
          <span className="font-mono text-[11.5px] text-[var(--text-tertiary)]">
            {d.route === 'vpn'
              ? 'VPN'
              : d.route === 'zapret'
                ? 'Zapret'
                : d.route === 'direct'
                  ? copy.direct
                  : d.route}
          </span>
        ) : null}
      </div>
      {d?.manual_pin && d.reason === 'Auto-fix rolled back by user' ? (
        <p className="text-[12px] text-[var(--text-tertiary)]">
          {ru ? 'Вы отменили последнее исправление' : 'You rolled back the last fix'}
        </p>
      ) : null}
      {d && (d.cooldown_until || d.next_recheck_at) ? (
        <p className="text-[12px] text-[var(--text-tertiary)]">
          {d.cooldown_until && d.cooldown_until * 1000 > Date.now()
            ? `${copy.cooldown} ${when(d.cooldown_until)}`
            : d.next_recheck_at && d.next_recheck_at * 1000 > Date.now()
              ? `${copy.recheck} · ${when(d.next_recheck_at)}`
              : null}
        </p>
      ) : null}
    </div>
  );

  const actions = (id: string, d: SiteFixDecision | undefined, disabled: boolean) => (
    <div className="flex flex-wrap items-center gap-2 shrink-0">
      {!disabled && d?.status !== 'healthy' && d?.status !== 'fixed' ? (
        <Button
          variant="secondary"
          size="sm"
          disabled={busyId !== null || mode === 'off'}
          tooltip={
            mode === 'off'
              ? ru
                ? 'Включите защиту на главной'
                : 'Enable protection on Home'
              : undefined
          }
          onClick={() => void runFix(id)}
        >
          {busyId === id ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
          ) : (
            <Wrench className="w-3.5 h-3.5" strokeWidth={1.6} />
          )}
          <span>{d?.status === 'offered' ? copy.accept : copy.fix}</span>
        </Button>
      ) : null}
      {!disabled &&
      d &&
      !d.manual_pin &&
      ['fixed', 'degraded', 'offered', 'needs_profile', 'cooldown'].includes(d.status) ? (
        <Button
          variant="ghost"
          size="sm"
          disabled={busyId !== null}
          onClick={() => void runRollback(d.watch_id)}
        >
          <Undo2 className="w-3.5 h-3.5" strokeWidth={1.6} />
          <span>{copy.rollback}</span>
        </Button>
      ) : null}
    </div>
  );
  return { copy, actions, busyId, decisionLine };
}

function WatchlistSection({ onSaved }: { onSaved: DomainSaved }) {
  const [address, setAddress] = useState('');
  const [error, setError] = useState('');
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const saveWatchlist = useZhubStore((s) => s.saveWatchlist);
  const [catalogId, setCatalogId] = useState('');
  const [saving, setSaving] = useState(false);
  const { copy, actions, busyId, decisionLine } = useSiteControls();
  if (!state) return null;
  const ru = lang === 'ru';
  const entries = state.watchlist ?? [];
  const decisions = state.site_fix_decisions ?? [];
  const autoFix = state.auto_fix_sites !== false;
  const scheduled = state.auto_check;
  const interval = formatInterval(ru ? 'ru' : 'en', state.check_interval_minutes ?? 15);
  const steps = ru
    ? [
        'Добавьте сайт по адресу или выберите сервис из каталога. ZHub запомнит его и покажет статус рядом с названием.',
        !autoFix
          ? 'Чтобы ZHub следил за списком, включите «Автофикс сайтов» в Настройках и «Автопроверку в фоне» выше.'
          : scheduled
            ? `В режиме «Автовыбор» ZHub проверяет сайты каждые ${interval}.`
            : 'Проверки по расписанию выключены. Включите «Автопроверку в фоне» выше или нажмите «Проверить все».',
        'При сбое ZHub может сменить общую стратегию Zapret, а если не поможет — направит только этот домен через VPN.',
      ]
    : [
        'Enter a site address or pick a catalog service. ZHub tracks it here with its latest status.',
        !autoFix
          ? 'Enable “Site auto-fix” in Settings and “Automatic check” above to automate recovery.'
          : scheduled
            ? `Automatic sites are checked every ${interval}.`
            : 'Scheduled checks are off. Turn on “Automatic check” above or click “Check all”.',
        'If a site fails, ZHub tries a new Zapret strategy first, then routes only that domain through VPN.',
      ];

  const decisionFor = (entry: WatchEntry) =>
    decisions.find(
      (d) =>
        d.watch_id === entry.id ||
        (entry.catalog_id && d.watch_id === `catalog:${entry.catalog_id}`) ||
        d.domain === watchEntryDomain(entry, state.catalog),
    );
  const save = async (next: WatchEntry[]) => {
    setSaving(true);
    try {
      return await saveWatchlist(next);
    } finally {
      setSaving(false);
    }
  };
  const updateEntry = (id: string, patch: Partial<WatchEntry>) =>
    void save(entries.map((e) => (e.id === id ? { ...e, ...patch } : e)));
  const addCatalog = async () => {
    const item = state.catalog.find((c) => c.id === catalogId);
    if (!item) return;
    const check = item.checks.find((c) => /^https?:\/\//i.test(c));
    const ok = await save([
      ...entries,
      {
        id: `catalog:${item.id}`,
        label: item.name,
        url: check ?? `https://${item.domains[0]}/`,
        catalog_id: item.id,
        pinned_route: null,
        excluded: false,
      },
    ]);
    if (ok) {
      setCatalogId('');
      onSaved(item.domains[0], null);
    }
  };
  const submitSite = async () => {
    if (saving) return;
    const host = customHost(address);
    if (!host) {
      setError(ru ? 'Введите домен или ссылку на сайт.' : 'Enter a domain or website URL.');
      return;
    }
    setSaving(true);
    try {
      const entry = await addSite(host, true);
      if (!entry) {
        setError(ru ? 'Не удалось добавить сайт.' : 'Could not add site.');
        return;
      }
      setAddress('');
      setError('');
      onSaved(siteRoot(host), null);
    } finally {
      setSaving(false);
    }
  };
  const catalogOptions: SelectOption[] = state.catalog
    .filter((c) => !entries.some((e) => e.catalog_id === c.id))
    .map((c) => ({ value: c.id, label: c.name, description: c.domains[0] }));

  return (
    <div className="space-y-4">
      <SectionCard
        title={ru ? 'Наблюдение и автоисправление' : 'Monitoring & auto-recovery'}
        subtitle={
          ru
            ? 'Добавьте важные сайты — при сбое ZHub попробует восстановить доступ автоматически.'
            : 'Add important websites so ZHub can recover access automatically when they fail.'
        }
        actions={
          <Hint
            text={ru ? 'Как работает наблюдение' : 'How monitoring works'}
            steps={steps}
          />
        }
      >
        <div className="p-4 space-y-3">
          {!entries.length ? (
            <div className="text-[14px] font-medium text-[var(--text-primary)]">{copy.empty}</div>
          ) : null}
          <form
            className="flex flex-wrap items-center gap-2.5"
            onSubmit={(e) => {
              e.preventDefault();
              void submitSite();
            }}
          >
            <input
              value={address}
              aria-label={ru ? 'Сайт для наблюдения' : 'Site to watch'}
              placeholder={ru ? 'Домен или ссылка на сайт' : 'Domain or website URL'}
              onChange={(e) => {
                setAddress(e.target.value);
                setError('');
              }}
              className="input-field flex-1 min-w-[200px]"
            />
            <Button type="submit" variant="primary" disabled={saving || !address.trim()}>
              <Plus className="w-4 h-4" strokeWidth={1.7} aria-hidden="true" />
              <span>{ru ? 'Добавить сайт' : 'Add website'}</span>
            </Button>
          </form>
          {error ? (
            <div role="alert" className="text-[12.5px] text-[var(--status-err)]">
              {error}
            </div>
          ) : null}
          <div className="flex flex-wrap items-center gap-2.5 max-w-[560px]">
            <div className="min-w-[200px] flex-1">
              <Select
                value={catalogId}
                onChange={setCatalogId}
                options={catalogOptions}
                placeholder={copy.catalog}
                ariaLabel={copy.catalog}
              />
            </div>
            <Button
              variant="secondary"
              disabled={!catalogId || saving}
              onClick={() => void addCatalog()}
            >
              {copy.add}
            </Button>
          </div>
        </div>

        {entries.length ? (
          <div className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
            {entries.map((entry) => {
              const d = decisionFor(entry);
              const domain = watchEntryDomain(entry, state.catalog);
              return (
                <div
                  key={entry.id}
                  className="grid grid-cols-1 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] items-center gap-3 px-4 py-3"
                >
                  <div className="min-w-0">
                    <div className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                      {entry.label}
                    </div>
                    {entry.label !== domain ? (
                      <div className="text-[12px] font-mono text-[var(--text-tertiary)] truncate">
                        {domain}
                      </div>
                    ) : null}
                  </div>
                  <div className="min-w-0">
                    {entry.excluded ? (
                      <span className="text-[12px] text-[var(--text-tertiary)]">
                        {ru ? 'Наблюдение на паузе' : 'Monitoring paused'}
                      </span>
                    ) : entry.pinned_route ? (
                      <span className="text-[12px] text-[var(--text-tertiary)]">
                        {ru ? 'Маршрут закреплён' : 'Pinned route'}
                      </span>
                    ) : (
                      decisionLine(d)
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <div className="w-[158px]">
                      <Select
                        value={entry.excluded ? 'paused' : entry.pinned_route ?? ''}
                        disabled={saving || busyId !== null}
                        onChange={(route) =>
                          updateEntry(entry.id, {
                            excluded: route === 'paused',
                            pinned_route: route === 'paused' ? entry.pinned_route : route || null,
                          })
                        }
                        ariaLabel={`${copy.route} ${entry.label}`}
                        options={[
                          { value: '', label: copy.auto },
                          { value: 'zapret', label: 'Zapret' },
                          { value: 'vpn', label: 'VPN' },
                          { value: 'direct', label: copy.direct },
                          { value: 'paused', label: copy.excluded },
                        ]}
                      />
                    </div>
                    {actions(entry.id, d, entry.excluded || Boolean(entry.pinned_route))}
                    <Button
                      variant="ghost"
                      size="sm"
                      iconOnly
                      disabled={saving}
                      onClick={() => void save(entries.filter((e) => e.id !== entry.id))}
                      aria-label={`${t(lang, 'common.delete')} ${entry.label}`}
                      tooltip={t(lang, 'common.delete')}
                      className="hover:!text-[var(--status-err)]"
                    >
                      <Trash2 className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : null}
      </SectionCard>
    </div>
  );
}

export function ServicesPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const ru = lang === 'ru';
  const servicesTab = useZhubStore((s) => s.servicesTab);
  const setServicesTab = useZhubStore((s) => s.setServicesTab);
  const updateSettings = useZhubStore((s) => s.updateSettings);
  const runCheck = useZhubStore((s) => s.runCheck);
  const { decisionLine, actions } = useSiteControls();

  const [expanded, setExpanded] = useState('');
  const [search, setSearch] = useState('');
  const [addedHost, setAddedHost] = useState('');
  const [filterTab, setFilterTab] = useState<FilterTab>('all');
  const [checkingAll, setCheckingAll] = useState(false);
  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [customOpen, setCustomOpen] = useState(false);
  const [customMinutes, setCustomMinutes] = useState('');
  const [customSitesOpen, setCustomSitesOpen] = useState(false);
  const [nowTick, setNowTick] = useState(() => Date.now());

  const windowPaused = useZhubStore((s) => s.windowPaused);
  useEffect(() => {
    if (windowPaused) return;
    setNowTick(Date.now());
    const id = window.setInterval(() => setNowTick(Date.now()), 15_000);
    return () => window.clearInterval(id);
  }, [windowPaused]);

  const reveal = (host: string) => {
    setSearch('');
    setFilterTab('all');
    setAddedHost(host);
    setCustomSitesOpen(false);
    const item = useZhubStore.getState().state?.catalog.find((c) => c.domains.includes(host));
    setExpanded(item?.id ?? '');
    setServicesTab('catalog');
  };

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
    base.push({ value: 'custom', label: t(lang, 'services.intervalCustomOption') });
    return base;
  }, [lang, state]);

  const customRootSet = useMemo(
    () => new Set((state?.custom_domains ?? []).map(siteRoot)),
    [state?.custom_domains],
  );

  const counts = useMemo(() => {
    if (!state) return { all: 0, monitored: 0, favorites: 0, custom: 0, issues: 0, okMonitored: 0 };
    const monSet = new Set(state.monitored_services);
    const favSet = new Set(state.favorite_services);
    let issues = 0;
    let custom = 0;
    let okMonitored = 0;
    for (const item of state.catalog) {
      const summary = summarizeServiceProbes(state.results[item.id] ?? []);
      if (summary.health === 'fail' || summary.health === 'degraded') issues += 1;
      if (hasCustomDomain(item, customRootSet)) custom += 1;
      if (monSet.has(item.id) && summary.health === 'ok') okMonitored += 1;
    }
    return {
      all: state.catalog.length,
      monitored: state.catalog.filter((c) => monSet.has(c.id)).length,
      favorites: state.catalog.filter((c) => favSet.has(c.id)).length,
      custom,
      issues,
      okMonitored,
    };
  }, [state, customRootSet]);

  const filteredCatalog = useMemo(() => {
    if (!state) return [];
    const q = search.trim().toLowerCase();
    const favSet = new Set(state.favorite_services);
    const monSet = new Set(state.monitored_services);
    return state.catalog
      .filter((item) => {
        if (filterTab === 'monitored' && !monSet.has(item.id)) return false;
        if (filterTab === 'favorites' && !favSet.has(item.id)) return false;
        if (filterTab === 'custom' && !hasCustomDomain(item, customRootSet)) return false;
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
        const first =
          Number(b.domains.includes(addedHost)) - Number(a.domains.includes(addedHost));
        if (first) return first;
        const fa = favSet.has(a.id) ? 0 : 1;
        const fb = favSet.has(b.id) ? 0 : 1;
        if (fa !== fb) return fa - fb;
        const oa = isOwnSite(a) ? 0 : 1;
        const ob = isOwnSite(b) ? 0 : 1;
        if (oa !== ob) return oa - ob;
        const ca = hasCustomDomain(a, customRootSet) ? 0 : 1;
        const cb = hasCustomDomain(b, customRootSet) ? 0 : 1;
        if (ca !== cb) return ca - cb;
        return a.name.localeCompare(b.name);
      });
  }, [state, search, filterTab, addedHost, customRootSet]);

  if (!state) return null;

  const favSet = new Set(state.favorite_services);
  const monSet = new Set(state.monitored_services);
  const filterTabLabels = filterLabels(lang);
  const cols = columnLabels(lang);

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
    if (checkingAll || checkingId !== null || state.scan.running) return;
    setCheckingAll(true);
    try {
      await runCheck(null, failedOnly);
    } finally {
      setCheckingAll(false);
    }
  };
  const handleCheckOne = async (id: string) => {
    if (checkingAll || checkingId !== null || state.scan.running) return;
    setCheckingId(id);
    try {
      await runCheck([id], false);
    } finally {
      setCheckingId(null);
    }
  };

  void nowTick;

  const pageTabs: TabItem<ServicesTabId>[] = [
    { id: 'catalog', label: ru ? 'Каталог' : 'Catalog', icon: Globe, count: counts.all },
    { id: 'check', label: ru ? 'Проверка адреса' : 'Quick check', icon: Search },
    {
      id: 'watch',
      label: ru ? 'Наблюдение' : 'Monitoring',
      icon: Eye,
      count: (state.watchlist ?? []).length,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title={t(lang, 'services.title')}
        subtitle={
          ru
            ? 'Проверка доступности сайтов, диагностика сбоев и автоматическое восстановление.'
            : 'Check website reachability, diagnose failures, and enable automatic recovery.'
        }
        badge={
          <StatusBadge
            tone={counts.okMonitored === counts.monitored && counts.monitored > 0 ? 'ok' : 'muted'}
            dot
            label={`${counts.okMonitored}/${counts.monitored}`}
          />
        }
      />

      {/* Collapsible Automation Strip (reclaims vertical space above the catalog) */}
      <Disclosure
        variant="card"
        icon={<Clock className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />}
        title={ru ? 'Автопроверка и восстановление' : 'Background checks & recovery'}
        subtitle={
          state.auto_check
            ? ru
              ? `Каждые ${formatInterval(lang, state.check_interval_minutes)} · Автоподбор ${state.auto_strategy ? 'вкл' : 'выкл'} · след. ${formatCountdown(lang, state.next_check_at)}`
              : `Every ${formatInterval(lang, state.check_interval_minutes)} · Auto-strategy ${state.auto_strategy ? 'on' : 'off'} · next ${formatCountdown(lang, state.next_check_at)}`
            : ru
              ? 'Фоновые проверки выключены'
              : 'Background checks off'
        }
        status={
          <StatusBadge
            tone={state.auto_check ? 'ok' : 'muted'}
            dot
            label={state.auto_check ? t(lang, 'common.on') : t(lang, 'common.off')}
          />
        }
      >
        <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[var(--border-subtle)]">
          <div className="px-4 py-3 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[13px] font-medium text-[var(--text-primary)]">
                <Clock className="w-3.5 h-3.5 text-[var(--text-tertiary)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
                <span className="truncate">{t(lang, 'services.autoCheck')}</span>
              </div>
              <p className="text-[11.5px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                {t(lang, 'services.autoCheckDesc')}
              </p>
            </div>
            <Switch
              checked={state.auto_check}
              onChange={(next) => void updateSettings({ auto_check: next })}
              ariaLabel={t(lang, 'services.autoCheck')}
            />
          </div>

          <div className="px-4 py-3 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[13px] font-medium text-[var(--text-primary)]">
                <Sliders className="w-3.5 h-3.5 text-[var(--text-tertiary)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
                <span className="truncate">{t(lang, 'strategies.autoStrategy')}</span>
              </div>
              <p className="text-[11.5px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                {t(
                  lang,
                  state.mode === 'combined' ? 'combined.scanHint' : 'strategies.autoStrategyDesc',
                )}
              </p>
            </div>
            <Switch
              checked={state.auto_strategy}
              onChange={(next) => void updateSettings({ auto_strategy: next })}
              ariaLabel={t(lang, 'strategies.autoStrategy')}
            />
          </div>

          <div className="px-4 py-3 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 text-[13px] font-medium text-[var(--text-primary)]">
                <Activity className="w-3.5 h-3.5 text-[var(--text-tertiary)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
                <span className="truncate">{t(lang, 'settings.notifications')}</span>
              </div>
              <p className="text-[11.5px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                {t(lang, 'settings.notificationsDesc')}
              </p>
            </div>
            <Switch
              checked={state.notifications}
              onChange={(next) => void updateSettings({ notifications: next })}
              ariaLabel={t(lang, 'settings.notifications')}
            />
          </div>
        </div>

        <div className="px-4 py-2.5 border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="text-[12.5px] text-[var(--text-secondary)]">
              {t(lang, 'services.interval')}
            </span>
            <div className="w-[164px]">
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

            {customOpen ? (
              <div className="flex flex-wrap items-center gap-2">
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
                  className="input-field !w-[88px] font-mono tabular-nums"
                />
                <span className="text-[12px] text-[var(--text-secondary)]">
                  {t(lang, 'services.intervalCustomUnit')}
                </span>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!state.auto_check || !customMinutes.trim()}
                  onClick={commitCustomInterval}
                >
                  {t(lang, 'common.apply')}
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  iconOnly
                  aria-label={t(lang, 'common.cancel')}
                  tooltip={t(lang, 'common.cancel')}
                  onClick={() => {
                    setCustomOpen(false);
                    setCustomMinutes('');
                  }}
                >
                  <X className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
                </Button>
              </div>
            ) : null}
          </div>

          <span className="font-mono text-[12px] tabular-nums text-[var(--text-tertiary)]">
            {state.auto_check
              ? `${t(lang, 'home.nextCheck')}: ${formatCountdown(lang, state.next_check_at)}`
              : t(lang, 'common.off')}
          </span>
        </div>
      </Disclosure>

      <Tabs
        items={pageTabs}
        value={servicesTab}
        onChange={setServicesTab}
        ariaLabel={t(lang, 'services.title')}
        variant="underline"
      />

      {servicesTab === 'check' ? (
        <SectionCard
          title={ru ? 'Разовая проверка адреса' : 'Quick address check'}
          subtitle={
            ru
              ? 'Проверяет DNS, TCP, TLS и HTTP-ответ для любого сайта, ссылки или IP с портом.'
              : 'Checks DNS, TCP, TLS, and HTTP response for any website, URL, or IP with port.'
          }
        >
          <AddressCheck onSaved={reveal} onWatch={() => setServicesTab('watch')} />
        </SectionCard>
      ) : servicesTab === 'watch' ? (
        <WatchlistSection onSaved={reveal} />
      ) : (
        <div className="space-y-3">
          <div className="space-y-2.5">
            {/* Row 1: Search left, actions right */}
            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <div className="relative w-full sm:w-[280px]">
                <Search
                  className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  strokeWidth={1.6}
                  aria-hidden="true"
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
                {search ? (
                  <button
                    type="button"
                    onClick={() => setSearch('')}
                    aria-label={t(lang, 'common.close')}
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded-[5px] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors"
                  >
                    <X className="w-3.5 h-3.5" strokeWidth={1.6} />
                  </button>
                ) : null}
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <Button
                  variant={customSitesOpen ? 'secondary' : 'ghost'}
                  size="sm"
                  aria-expanded={customSitesOpen}
                  onClick={() => setCustomSitesOpen((v) => !v)}
                >
                  <Plus className="w-3.5 h-3.5" strokeWidth={1.7} aria-hidden="true" />
                  <span>{ru ? 'Добавить сайт' : 'Add site'}</span>
                </Button>
                <Button variant="secondary" size="sm" disabled={checkingAll || state.scan.running} onClick={() => handleCheck(true)}>
                  {t(lang, 'services.checkFailed')}
                </Button>
                <Button variant="primary" size="sm" disabled={checkingAll || state.scan.running} onClick={() => handleCheck(false)}>
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${checkingAll ? 'animate-spin' : ''}`}
                    strokeWidth={1.6}
                    aria-hidden="true"
                  />
                  <span>{t(lang, 'services.checkAll')}</span>
                </Button>
              </div>
            </div>

            {/* Row 2: Single-line segmented filters with full horizontal room */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Tabs
                variant="segmented"
                size="sm"
                ariaLabel={t(lang, 'services.title')}
                value={filterTab}
                onChange={setFilterTab}
                items={[
                  { id: 'all', label: filterTabLabels.all, count: counts.all },
                  { id: 'monitored', label: filterTabLabels.monitored, count: counts.monitored },
                  { id: 'favorites', label: filterTabLabels.favorites, count: counts.favorites },
                  { id: 'custom', label: filterTabLabels.custom, count: counts.custom },
                  { id: 'issues', label: filterTabLabels.issues, count: counts.issues },
                ]}
              />
              {(filterTab !== 'all' || search.trim() !== '') ? (
                <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)] shrink-0">
                  {ru
                    ? `Показано ${filteredCatalog.length} из ${counts.all}`
                    : `Showing ${filteredCatalog.length} of ${counts.all}`}
                </span>
              ) : null}
            </div>
          </div>

          {customSitesOpen ? <CustomDomains onAdded={reveal} /> : null}

          <SectionCard>
            <div className="hidden md:grid md:grid-cols-[24px_28px_minmax(180px,1.3fr)_minmax(220px,1.8fr)_84px_34px_28px] items-center gap-3 px-4 py-2 border-b border-[var(--border-subtle)] text-[12px] font-medium text-[var(--text-tertiary)]">
              <span aria-hidden="true" />
              <span aria-hidden="true" />
              <span className="truncate">{cols.service}</span>
              <span className="truncate">{cols.telemetry}</span>
              <span className="text-right whitespace-nowrap">{cols.latency}</span>
              <span aria-hidden="true" />
              <span aria-hidden="true" />
            </div>

            {filteredCatalog.length === 0 ? (
              <div className="py-10 text-center text-[13px] text-[var(--text-tertiary)]">
                {cols.empty}
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-subtle)]">
                {filteredCatalog.map((item) => {
                  const decision = (state.site_fix_decisions ?? []).find(
                    (d) => d.watch_id === 'catalog:' + item.id,
                  );
                  const inWatchlist = (state.watchlist ?? []).some(
                    (entry) => entry.catalog_id === item.id,
                  );
                  const probes = state.results[item.id] ?? [];
                  const summary = summarizeServiceProbes(probes);
                  const rep = summary.representative;
                  const isFav = favSet.has(item.id);
                  const isMon = monSet.has(item.id);
                  const isRedirect = isRedirectProbe(rep);
                  const isChecking = checkingId === item.id;
                  const isExpanded = expanded === item.id;

                  const tone: 'ok' | 'warn' | 'err' | 'muted' =
                    summary.health === 'ok'
                      ? 'ok'
                      : summary.health === 'degraded'
                        ? 'warn'
                        : summary.health === 'fail'
                          ? 'err'
                          : 'muted';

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
                      className="grid grid-cols-[24px_28px_1fr_auto_32px_28px] md:grid-cols-[24px_28px_minmax(180px,1.3fr)_minmax(220px,1.8fr)_84px_34px_28px] items-center gap-x-3 gap-y-1.5 px-4 py-3 hover:bg-[var(--bg-hover)] transition-colors"
                    >
                      <Tooltip content={ru ? 'Включать в общую проверку' : 'Include in checks'}>
                        <button
                          type="button"
                          onClick={() => toggleMonitor(item.id)}
                          aria-pressed={isMon}
                          aria-label={`${t(lang, 'services.monitored')}: ${item.name}`}
                          className={`w-[18px] h-[18px] rounded-[5px] border flex items-center justify-center shrink-0 transition-colors focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] ${
                            isMon
                              ? 'bg-[var(--accent)] border-transparent text-[var(--accent-fg)]'
                              : 'border-[var(--border-strong)] bg-[var(--bg-input)] text-transparent hover:border-[var(--text-secondary)]'
                          }`}
                        >
                          <Check className="w-3 h-3" strokeWidth={2.5} aria-hidden="true" />
                        </button>
                      </Tooltip>

                      <Tooltip content={ru ? 'Избранный сервис' : 'Favorite'}>
                        <button
                          type="button"
                          onClick={() => toggleFavorite(item.id)}
                          aria-pressed={isFav}
                          aria-label={`${t(lang, 'services.favoritesOnly')}: ${item.name}`}
                          className={`w-7 h-7 rounded-[6px] flex items-center justify-center shrink-0 transition-colors focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] ${
                            isFav
                              ? 'text-[var(--status-warn)] hover:bg-[var(--bg-active)]'
                              : 'text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)]'
                          }`}
                        >
                          <Star
                            className="w-[15px] h-[15px]"
                            strokeWidth={1.6}
                            fill={isFav ? 'currentColor' : 'none'}
                            aria-hidden="true"
                          />
                        </button>
                      </Tooltip>

                      <button
                        type="button"
                        className="min-w-0 text-left group focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] rounded-[6px]"
                        aria-expanded={isExpanded}
                        aria-controls={isExpanded ? `details-${item.id}` : undefined}
                        aria-label={ru ? `Подробности ${item.name}` : `Details for ${item.name}`}
                        onClick={() => setExpanded((old) => (old === item.id ? '' : item.id))}
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate group-hover:text-[var(--accent)]">
                            {item.name}
                          </span>
                          {isOwnSite(item) ? (
                            <StatusBadge
                              tone="accent"
                              label={ru ? 'Свой сайт' : 'Custom site'}
                              className="shrink-0"
                            />
                          ) : hasCustomDomain(item, customRootSet) ? (
                            <StatusBadge
                              tone="muted"
                              label={ru ? 'Свой домен' : 'Custom domain'}
                              className="shrink-0"
                            />
                          ) : null}
                          <span className="font-mono text-[11px] tabular-nums text-[var(--text-tertiary)] shrink-0">
                            {cols.domainsCount(item.domains.length)}
                          </span>
                        </div>
                        <div className="text-[12px] font-mono text-[var(--text-tertiary)] truncate">
                          {item.domains[0]}
                        </div>
                      </button>

                      <div className="col-span-full pl-[64px] md:col-span-1 md:pl-0 order-last md:order-none min-w-0 space-y-1">
                        <div className="flex flex-wrap items-center gap-2 text-[12px]">
                          <StatusBadge tone={tone} dot label={statusLabel} />
                          {isRedirect ? <StatusBadge tone="warn" label={cols.redirect} /> : null}
                          {rep?.status ? (
                            <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)]">
                              HTTP {rep.status}
                            </span>
                          ) : null}
                        </div>
                        {summary.health === 'fail' &&
                        rep &&
                        (rep.error || rep.detail || rep.failure_stage) ? (
                          <div className="text-[12px] text-[var(--status-err)] truncate">
                            {repHostPrefix}
                            {rep.failure_stage
                              ? `${formatSentenceStage(rep.failure_stage)}: `
                              : ''}
                            {rep.error || rep.detail}
                          </div>
                        ) : null}
                      </div>

                      <div
                        className="text-right font-mono text-[12.5px] tabular-nums shrink-0"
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

                      <Button
                        variant="ghost"
                        size="sm"
                        iconOnly
                        disabled={isChecking || checkingAll || state.scan.running}
                        onClick={() => handleCheckOne(item.id)}
                        aria-label={`${t(lang, 'common.refresh')} ${item.name}`}
                        tooltip={t(lang, 'common.refresh')}
                      >
                        <RefreshCw
                          className={`w-3.5 h-3.5 ${isChecking ? 'animate-spin text-[var(--accent)]' : ''}`}
                          strokeWidth={1.6}
                          aria-hidden="true"
                        />
                      </Button>

                      {/* Consistent right-aligned expand chevron */}
                      <button
                        type="button"
                        aria-expanded={isExpanded}
                        aria-controls={isExpanded ? `details-${item.id}` : undefined}
                        aria-label={ru ? `Подробности ${item.name}` : `Details for ${item.name}`}
                        onClick={() => setExpanded((old) => (old === item.id ? '' : item.id))}
                        className="w-7 h-7 rounded-[6px] flex items-center justify-center text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
                      >
                        <ChevronDown
                          className={`w-4 h-4 transition-transform duration-[160ms] ease-[var(--ease-out)] ${
                            isExpanded ? 'rotate-180 text-[var(--accent)]' : ''
                          }`}
                          strokeWidth={1.7}
                          aria-hidden="true"
                        />
                      </button>

                      {isExpanded ? <ServiceDetails item={item} probes={probes} /> : null}

                      {decision &&
                      !inWatchlist &&
                      !['healthy', 'watching'].includes(decision.status) ? (
                        <div className="col-span-full flex flex-wrap items-center justify-between gap-2.5 pt-2.5 mt-1 border-t border-[var(--border-subtle)] pl-[64px]">
                          {decisionLine(decision)}
                          {actions(decision.watch_id, decision, false)}
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}
          </SectionCard>
        </div>
      )}
    </div>
  );
}
