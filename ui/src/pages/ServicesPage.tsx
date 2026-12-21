import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ChevronDown,
  Check,
  Clock,
  Globe,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  Sliders,
  Star,
  Trash2,
  Eye,
  Undo2,
  Wrench,
  X,
} from 'lucide-react';
import { customHost } from '../utils/siteChecks';
import { Hint } from '../components/Hint';
import { addSite, siteRoot, CustomDomains, ServiceDetails, type DomainSaved } from './CustomDomains';
import { AddressCheck, watchEntryDomain } from './AddressCheck';
import { Select, type SelectOption } from '../components/Select';
import { formatCountdown, formatInterval, t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { SiteFixDecision, WatchEntry } from '../types';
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

function NetworkTools({onSaved}: {onSaved: DomainSaved}) {
  const ru = useZhubStore(s => s.lang) === 'ru';
  const count = useZhubStore(s => s.state?.watchlist?.length ?? 0);
  const autoFix = useZhubStore(s=>s.state?.auto_fix_sites !== false);
  const scheduled = useZhubStore(s=>s.state?.auto_check);
  const minutes = useZhubStore(s=>s.state?.check_interval_minutes ?? 15);
  const interval = formatInterval(ru ? 'ru' : 'en', minutes);
  const steps = ru ? [
    'Добавьте сайт по адресу или выберите сервис из каталога. ZHub запомнит его и покажет рядом с названием, открывается ли он.',
    !autoFix
      ? 'Чтобы ZHub следил за этим списком, включите «Автофикс сайтов» в настройках и «Автопроверку в фоне» выше.'
      : scheduled
        ? `В режиме «Автовыбор» ZHub проверяет сайты в фоне. Сейчас интервал — ${interval}. Чтобы не ждать, нажмите «Проверить все».`
        : 'Проверки по расписанию выключены. Включите «Автопроверку в фоне» выше или нажмите «Проверить все».',
    'При сбое ZHub может сменить общую стратегию Zapret. Если это не поможет и есть совместимый VPN-профиль, ZHub проверит сайт через VPN.',
    'В меню рядом с сайтом можно закрепить маршрут через Zapret, VPN или напрямую. «Пауза» отключает наблюдение за сайтом без удаления из списка.',
  ] : [
    'Enter a site address or choose a catalog service. ZHub saves it in this list and shows the latest check result beside its name.',
    !autoFix
      ? 'To monitor this list, enable “Site auto-fix” in Settings and “Automatic check” above.'
      : scheduled
        ? `ZHub checks sites set to Automatic at the selected interval (currently ${interval}). Select “Check all” to check now.`
        : 'Scheduled checks are off. Enable “Automatic check” above or select “Check all” to check now.',
    'In Automatic mode, ZHub can change the shared Zapret strategy if a site fails. If that fails, it tries routing the domain through a compatible VPN profile.',
    'Use the menu beside a site to pin Zapret, VPN or a direct connection. Pause stops monitoring the site without removing it from the list.',
  ];
  const [watch, setWatch] = useState(false);
  return (
    <section className="surface-card net-tools" data-snow-surface="true">
      <div className="net-tabs" role="group" aria-label={ru ? 'Проверка адресов' : 'Address tools'}>
        <button type="button" aria-pressed={!watch} onClick={() => setWatch(false)}>
          <Search size={16}/>{ru ? 'Разовая проверка' : 'Quick check'}
        </button>
        <button type="button" aria-pressed={watch} onClick={() => setWatch(true)}>
          <Eye size={16}/>{ru ? 'Наблюдение' : 'Monitoring'}<span>{count}</span>
        </button>
        {watch && <div className="watch-info">
          <Hint text={ru ? 'Как работает наблюдение' : 'How monitoring works'} steps={steps}/>
        </div>}
      </div>
      <div hidden={watch}><AddressCheck onSaved={onSaved} onWatch={() => setWatch(true)}/></div>
      <div hidden={!watch}><WatchlistSection active={watch} onSaved={onSaved}/></div>
    </section>
  );
}

function useSiteControls() {
  const mode = useZhubStore((s) => s.state?.mode);
  const lang = useZhubStore((s) => s.lang);
  const fixSiteNow = useZhubStore((s) => s.fixSiteNow);
  const rollbackSiteFix = useZhubStore((s) => s.rollbackSiteFix);
  const [busyId, setBusyId] = useState<string | null>(null);
  const ru = lang === 'ru';
  const copy = ru ? {
    catalog: 'Выбрать сервис', add: 'Добавить', empty: 'Нет сайтов под наблюдением',
    auto: 'Автовыбор', direct: 'Напрямую', excluded: 'Пауза', fix: 'Исправить',
    accept: 'Включить Zapret + VPN', rollback: 'Откатить', route: 'Маршрут', recheck: 'Перепроверка',
    cooldown: 'Пауза до', invalid: 'Нужен корректный домен или http(s)-адрес', duplicate: 'Этот домен уже в списке',
    noDecision: 'Ожидает проверки',
    status: { watching: 'Наблюдение', healthy: 'Работает', degraded: 'Нестабильно', broken: 'Недоступен', network_down: 'Сеть недоступна', inconclusive: 'Неясно', fixed: 'Исправлено', offered: 'Можно включить Zapret + VPN', cooldown: 'Автоисправление на паузе', needs_profile: 'Нужен VPN-профиль' } as Record<string, string>,
  } : {
    catalog: 'Select service', add: 'Add', empty: 'No sites monitored',
    auto: 'Automatic', direct: 'Direct', excluded: 'Paused', fix: 'Fix now',
    accept: 'Enable combined', rollback: 'Roll back', route: 'Route', recheck: 'Recheck',
    cooldown: 'Cooldown until', invalid: 'Enter a valid domain or http(s) address', duplicate: 'This domain is already watched',
    noDecision: 'Not checked by automation yet',
    status: { watching: 'Watching', healthy: 'Healthy', degraded: 'Degraded', broken: 'Broken', network_down: 'Network down', inconclusive: 'Inconclusive', fixed: 'Fixed', offered: 'Combined offered', cooldown: 'Cooldown after failure or rollback', needs_profile: 'VPN profile needed' } as Record<string, string>,
  };
  const runFix = async (id: string) => { setBusyId(id); try { await fixSiteNow(id); } finally { setBusyId(null); } };
  const runRollback = async (id: string) => { setBusyId(id); try { await rollbackSiteFix(id); } finally { setBusyId(null); } };
  const when = (ts: number | null) => ts ? new Date(ts * 1000).toLocaleString(ru ? 'ru-RU' : 'en-GB', {day:'numeric', month:'short',hour:'2-digit', minute:'2-digit'}) : '';
  const statusColor = (d?: SiteFixDecision) => !d ? 'var(--text-tertiary)' : ['fixed', 'healthy'].includes(d.status) ? 'var(--status-ok)' : ['broken', 'network_down', 'needs_profile'].includes(d.status) ? 'var(--status-err)' : ['degraded', 'offered', 'cooldown'].includes(d.status) ? 'var(--status-warn)' : 'var(--text-tertiary)';
  const decisionLine = (d?: SiteFixDecision) => (
    <div className='min-w-0 space-y-0.5'>
      <div className='flex flex-wrap items-center gap-x-2 text-[12px]'>
        <span className='inline-flex items-center gap-1.5 font-medium' style={{ color: statusColor(d) }}>
          <span className='w-1.5 h-1.5 rounded-full shrink-0' style={{ backgroundColor: statusColor(d) }} />
          {d ? copy.status[d.status] ?? d.status : copy.noDecision}
        </span>
        {d?.route ? <span className='font-mono text-[11.5px] text-[var(--text-tertiary)]'>{d.route === 'vpn' ? 'VPN' : d.route === 'zapret' ? 'Zapret' : d.route === 'direct' ? copy.direct : d.route}</span> : null}
      </div>
      {d?.manual_pin && d.reason === 'Auto-fix rolled back by user' && (
        <span className="net-hint">{ru ? 'Вы отменили последнее исправление' : 'You rolled back the last fix'}</span>
      )}
      {d && (d.cooldown_until || d.next_recheck_at) ? <div className="net-hint">
        {d.cooldown_until && d.cooldown_until * 1000 > Date.now() ? `${copy.cooldown} ${when(d.cooldown_until)}` :
          d.next_recheck_at && d.next_recheck_at * 1000 > Date.now() ? `${copy.recheck} · ${when(d.next_recheck_at)}` : null}
      </div> : null}
    </div>
  );
  const actions = (id: string, d: SiteFixDecision | undefined, disabled: boolean) => (
    <div className='flex flex-wrap items-center gap-2 shrink-0'>
      {!disabled && d?.status !== 'healthy' && d?.status !== 'fixed' && <button type='button' disabled={busyId !== null || mode === 'off'} title={mode === 'off' ? (ru ? 'Включите защиту на главной' : 'Enable protection on Home') : undefined} onClick={() => void runFix(id)} className='btn-secondary !min-h-[34px] !px-3'>
        {busyId === id ? <Loader2 className='w-4 h-4 animate-spin' strokeWidth={1.6} /> : <Wrench className='w-4 h-4' strokeWidth={1.6} />}
        <span>{d?.status === 'offered' ? copy.accept : copy.fix}</span>
      </button>}
      {!disabled && d && !d.manual_pin && ['fixed', 'degraded', 'offered', 'needs_profile', 'cooldown'].includes(d.status) ? (
        <button type='button' disabled={busyId !== null} onClick={() => void runRollback(d.watch_id)} className='btn-ghost !min-h-[34px] !px-2.5'>
          <Undo2 className='w-4 h-4' strokeWidth={1.6} /><span>{copy.rollback}</span>
        </button>
      ) : null}
    </div>
  );
  return { copy, actions, busyId, decisionLine };
}

function WatchlistSection({active,onSaved}: {active:boolean; onSaved:DomainSaved}) {
  const [address, setAddress] = useState('');
  const [error, setError] = useState('');
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const saveWatchlist = useZhubStore((s) => s.saveWatchlist);
  const [catalogId, setCatalogId] = useState('');
  const [saving, setSaving] = useState(false);
  const {copy, actions, busyId, decisionLine} = useSiteControls();
  if (!state) return null;
  const ru = lang === 'ru';
  const entries = state.watchlist ?? [];
  const decisions = state.site_fix_decisions ?? [];
  const decisionFor = (entry: WatchEntry) => decisions.find((d) => d.watch_id === entry.id || (entry.catalog_id && d.watch_id === `catalog:${entry.catalog_id}`) || d.domain === watchEntryDomain(entry, state.catalog));
  const save = async (next: WatchEntry[]) => { setSaving(true); try { return await saveWatchlist(next); } finally { setSaving(false); } };
  const updateEntry = (id: string, patch: Partial<WatchEntry>) => void save(entries.map((e) => e.id === id ? { ...e, ...patch } : e));
  const addCatalog = async () => {
    const item = state.catalog.find((c) => c.id === catalogId);
    if (!item) return;
    const check = item.checks.find((c) => /^https?:\/\//i.test(c));
    const ok = await save([...entries, { id: `catalog:${item.id}`, label: item.name, url: check ?? `https://${item.domains[0]}/`, catalog_id: item.id, pinned_route: null, excluded: false }]);
    if (ok) {
      setCatalogId('');
      onSaved(item.domains[0], null);
    }
  };
  const submitSite = async () => {
    if (saving) return;
    const host = customHost(address);
    if (!host) return setError(ru ? 'Введите домен или ссылку на сайт.' : 'Enter a domain or website URL.');
    setSaving(true);
    try {
      const entry = await addSite(host, true);
      if (!entry) return setError(ru ? 'Не удалось добавить сайт.' : 'Could not add site.');
      setAddress('');
      setError('');
      onSaved(siteRoot(host), null);
    } finally { setSaving(false); }
  };
  const catalogOptions: SelectOption[] = state.catalog.filter((c) => !entries.some((e) => e.catalog_id === c.id)).map((c) => ({ value: c.id, label: c.name, description: c.domains[0] }));
  return (
    <section>
      <div className="net-pane">
        {!entries.length && <strong className="net-empty-title">{copy.empty}</strong>}
        {active && <form className="net-catalog" onSubmit={e=>{e.preventDefault(); void submitSite();}}>
          <label className="net-address"><Globe size={16}/><input value={address}
            aria-label={ru?'Сайт для наблюдения':'Site to watch'} placeholder={ru?'Домен или ссылка на сайт':'Domain or website URL'}
            onChange={e=>{setAddress(e.target.value); setError('');}}/></label>
          <button type="submit" className="btn-primary" disabled={saving || !address.trim()}><Plus size={15}/>{ru ? 'Добавить сайт' : 'Add website'}</button>
        </form>}
        {error && <span role="alert" className="text-[var(--status-err)]">{error}</span>}
        <div className="net-catalog">
          <div className="min-w-0 flex-1">
            <Select value={catalogId} onChange={setCatalogId} options={catalogOptions} placeholder={copy.catalog} ariaLabel={copy.catalog} />
          </div>
          <button type="button" disabled={!catalogId || saving} className="btn-secondary" onClick={() => void addCatalog()}>{copy.add}</button>
        </div>
      </div>
      {entries.length ? (
        <div className='divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]'>
          {entries.map((entry) => {
            const d = decisionFor(entry);
            return (
              <div key={entry.id} className='net-watch-row'>
                <div className='min-w-0'>
                  <div className='text-[13px] font-medium text-[var(--text-primary)] truncate'>{entry.label}</div>
                  {entry.label !== watchEntryDomain(entry, state.catalog) && <div className='text-[12px] text-[var(--text-tertiary)] truncate'>{watchEntryDomain(entry, state.catalog)}</div>}
                </div>
                <div className='flex-1 min-w-0'>
                  {entry.excluded ? <span className="net-hint">{ru ? 'Наблюдение на паузе' : 'Monitoring paused'}</span>
                    : entry.pinned_route ? <span className="net-hint">{ru ? 'Маршрут закреплён' : 'Pinned route'}</span>
                    : decisionLine(d)}
                </div>
                <div className='flex flex-wrap items-center gap-3 shrink-0'>
                  <div className="w-[168px]">
                    <Select
                      value={entry.excluded ? 'paused' : entry.pinned_route ?? ''}
                      disabled={saving || busyId !== null}
                      onChange={(route) => updateEntry(entry.id, {
                        excluded: route === 'paused',
                        pinned_route: route === 'paused' ? entry.pinned_route : route || null,
                      })}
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
                  <button type='button' disabled={saving} onClick={() => void save(entries.filter((e) => e.id !== entry.id))} aria-label={`${t(lang, 'common.delete')} ${entry.label}`} className='w-8 h-8 rounded-[7px] flex items-center justify-center text-[var(--text-tertiary)] hover:text-[var(--status-err)] hover:bg-[var(--bg-active)] transition-colors shrink-0'>
                    <Trash2 className='w-[15px] h-[15px]' strokeWidth={1.6} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      ) : null}
    </section>
  );
}

export function ServicesPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const updateSettings = useZhubStore((s) => s.updateSettings);
  const runCheck = useZhubStore((s) => s.runCheck);
  const { decisionLine, actions } = useSiteControls();
  const [expanded, setExpanded] = useState('');

  const [search, setSearch] = useState('');
  const [addedHost, setAddedHost] = useState('');
  const reveal = (host: string) => {
    setSearch('');
    setFilterTab('all');
    setAddedHost(host);
    setDomainsOpen(false);
    const item = useZhubStore.getState().state?.catalog.find(c=>c.domains.includes(host));
    setExpanded(item?.id ?? '');
  };
  const [filterTab, setFilterTab] = useState<FilterTab>('all');
  const [checkingAll, setCheckingAll] = useState(false);
  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [customOpen, setCustomOpen] = useState(false);
  const [customMinutes, setCustomMinutes] = useState('');
  const [domainsOpen, setDomainsOpen] = useState(false);
  const [nowTick, setNowTick] = useState(() => Date.now());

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
        const first = Number(b.domains.includes(addedHost)) - Number(a.domains.includes(addedHost));
        if (first) return first;
        const fa = favSet.has(a.id) ? 0 : 1;
        const fb = favSet.has(b.id) ? 0 : 1;
        if (fa !== fb) return fa - fb;
        return a.name.localeCompare(b.name);
      });
  }, [state, search, filterTab, addedHost]);

  if (!state) return null;

  const favSet = new Set(state.favorite_services);
  const monSet = new Set(state.monitored_services);
  const tabs = filterLabels(lang);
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

      <NetworkTools onSaved={reveal} />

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
        {domainsOpen && <CustomDomains onAdded={reveal} />}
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
              const decision = (state.site_fix_decisions ?? []).find(d => d.watch_id === 'catalog:' + item.id);
              const inWatchlist = (state.watchlist ?? []).some(entry => entry.catalog_id === item.id);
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

                  <button type="button" className="min-w-0 text-left group"
                    aria-expanded={expanded === item.id}
                    aria-controls={expanded === item.id ? 'details-' + item.id : undefined}
                    aria-label={lang==='ru' ? 'Подробности '+item.name : 'Details for '+item.name}
                    onClick={()=>setExpanded(old=>old===item.id?'':item.id)}>
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate group-hover:text-[var(--accent)]">{item.name}</span>
                      <span className="font-mono text-[11px] tabular-nums text-[var(--text-tertiary)] shrink-0">{cols.domainsCount(item.domains.length)}</span>
                      <ChevronDown size={14} className={'shrink-0 transition-transform '+(expanded===item.id?'rotate-180 text-[var(--accent)]':'')}/>
                    </div>
                    <div className="text-[12px] font-mono text-[var(--text-tertiary)] truncate">{item.domains[0]}</div>
                  </button>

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
                  {expanded===item.id && <ServiceDetails item={item} probes={probes}/>}
                  {decision && !inWatchlist && !['healthy','watching'].includes(decision.status) && (
                    <div className="net-catalog-decision">
                      {decisionLine(decision)}
                      {actions(decision.watch_id, decision, false)}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
