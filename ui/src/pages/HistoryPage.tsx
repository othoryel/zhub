import { useMemo, useState } from 'react';
import { Clock, Search, Undo2, X } from 'lucide-react';
import { StabilityChart } from '../components/StabilityChart';
import {
  Button,
  Disclosure,
  PageHeader,
  SectionCard,
  StatusBadge,
  Tabs,
} from '../components/ui';
import {
  formatHistoryDetail,
  formatHistoryEvent,
  formatRelativeTime,
  t,
  type ResolvedLang,
} from '../i18n';
import { useZhubStore } from '../store';

type HistoryFilter = 'all' | 'ok' | 'errors';

export interface HistoryPageProps {
  embedded?: boolean;
}

function localeForLang(lang: ResolvedLang): string {
  return lang === 'ru' ? 'ru-RU' : 'en-GB';
}

function formatClockTime(tsSec: number, lang: ResolvedLang): string {
  try {
    return new Intl.DateTimeFormat(localeForLang(lang), {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }).format(new Date(tsSec * 1000));
  } catch {
    return String(tsSec);
  }
}

export function HistoryPage({ embedded = false }: HistoryPageProps = {}) {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const ru = lang === 'ru';
  const rollbackSiteFix = useZhubStore((s) => s.rollbackSiteFix);
  const [rollingBack, setRollingBack] = useState<string | null>(null);
  const [filter, setFilter] = useState<HistoryFilter>('all');
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    if (!state) return [];
    const q = search.trim().toLowerCase();
    return state.history
      .map((entry) => ({
        entry,
        eventLabel: formatHistoryEvent(lang, entry.event),
        detailText: formatHistoryDetail(lang, entry.event, entry.detail),
      }))
      .filter(({ entry, eventLabel, detailText }) => {
        if (filter === 'ok' && !entry.ok) return false;
        if (filter === 'errors' && entry.ok) return false;
        if (!q) return true;
        return (
          eventLabel.toLowerCase().includes(q) ||
          detailText.toLowerCase().includes(q) ||
          entry.event.toLowerCase().includes(q) ||
          entry.detail.toLowerCase().includes(q) ||
          (entry.domain ?? '').toLowerCase().includes(q) ||
          (entry.route ?? '').toLowerCase().includes(q)
        );
      });
  }, [state, lang, filter, search]);

  if (!state) return null;

  const boot = state.boot_report;
  const bootSummary = boot
    ? boot.detail === 'Zapret + VPN started'
      ? ru
        ? 'Запустились Zapret и VPN.'
        : 'Zapret and VPN started.'
      : boot.detail === 'VPN started'
        ? ru
          ? 'VPN запустился.'
          : 'VPN started.'
        : boot.detail === 'VPN startup failed'
          ? ru
            ? 'VPN не запустился. Проверьте профиль и журнал.'
            : 'VPN failed to start. Check the profile and log.'
          : boot.detail === 'Startup suppressed by manual off'
            ? ru
              ? 'Автозапуск приостановлен после ручного отключения.'
              : 'Startup paused after a manual stop.'
            : boot.zapret_raised
              ? ru
                ? 'Zapret запустился успешно.'
                : 'Zapret started successfully.'
              : boot.detail.includes('manual off')
                ? ru
                  ? 'Zapret выключили вручную, поэтому он не запустился автоматически.'
                  : 'Zapret was manually stopped for this boot.'
                : boot.detail.includes('disabled')
                  ? ru
                    ? 'На момент загрузки автозапуск был выключен.'
                    : 'Automatic startup was disabled at boot.'
                  : ru
                    ? 'Zapret не запустился. Проверьте установку и стратегию.'
                    : 'Zapret did not start. Check installation and strategy.'
    : '';

  return (
    <div className="space-y-4">
      {!embedded ? (
        <PageHeader
          title={t(lang, 'history.title')}
          subtitle={
            ru
              ? 'График стабильности, отчёт последнего запуска и журнал действий.'
              : 'Stability chart, latest startup report, and event log.'
          }
        />
      ) : null}

      <StabilityChart />

      {/* Boot Report (moved from HomePage into collapsed-by-default Disclosure) */}
      {boot ? (
        <Disclosure
          variant="card"
          title={ru ? 'Отчёт последнего запуска' : 'Last startup report'}
          subtitle={`${new Date(boot.created_at * 1000).toLocaleString(
            ru ? 'ru-RU' : 'en-GB',
          )} · ${bootSummary}`}
          status={
            <StatusBadge
              tone={boot.zapret_raised || boot.detail.includes('started') ? 'ok' : 'muted'}
              dot
              label={`${boot.monitored_ok}/${boot.monitored_total}`}
            />
          }
        >
          <div className="p-4 text-[12.5px] text-[var(--text-secondary)] space-y-1.5">
            {boot.zapret_raised && boot.strategy ? (
              <div>
                <span className="text-[var(--text-tertiary)]">{ru ? 'Стратегия: ' : 'Strategy: '}</span>
                <span className="font-mono text-[var(--text-primary)]">{boot.strategy}</span>
              </div>
            ) : null}
            <div>
              <span className="text-[var(--text-tertiary)]">{ru ? 'Сервисы: ' : 'Services: '}</span>
              <span className="font-mono text-[var(--text-primary)]">
                {boot.monitored_ok}/{boot.monitored_total}
              </span>
              <span className="text-[var(--text-tertiary)]">
                {' '}· {ru ? 'Автоисправлений: ' : 'Auto-fixes: '}
              </span>
              <span className="font-mono text-[var(--text-primary)]">{boot.auto_fixes}</span>
            </div>
            {boot.vpn_domains.length > 0 ? (
              <div className="break-words">
                <span className="text-[var(--text-tertiary)]">VPN: </span>
                <span className="font-mono">{boot.vpn_domains.join(', ')}</span>
              </div>
            ) : null}
          </div>
        </Disclosure>
      ) : null}

      {/* Event Log Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <div className="flex items-center gap-2.5">
          <h2 className="text-[14px] font-medium text-[var(--text-primary)]">
            {t(lang, 'home.recentEvents')}
          </h2>
          <span className="tag-mono tabular-nums">
            {filtered.length} / {state.history.length}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 w-full sm:w-auto">
          <Tabs
            variant="segmented"
            size="sm"
            ariaLabel={t(lang, 'history.title')}
            value={filter}
            onChange={setFilter}
            items={[
              { id: 'all', label: t(lang, 'history.filterAll') },
              { id: 'ok', label: t(lang, 'history.filterOk') },
              { id: 'errors', label: t(lang, 'history.filterError') },
            ]}
          />

          <div className="relative flex-1 sm:flex-none sm:w-[220px]">
            <Search
              className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              strokeWidth={1.6}
              aria-hidden="true"
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t(lang, 'common.search')}
              spellCheck={false}
              autoComplete="off"
              className="input-field !min-h-[34px] !py-1 !pl-9 !pr-8 text-[13px]"
            />
            {search ? (
              <button
                type="button"
                onClick={() => setSearch('')}
                aria-label={t(lang, 'common.close')}
                className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded-md text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors"
              >
                <X className="w-3.5 h-3.5" strokeWidth={1.6} />
              </button>
            ) : null}
          </div>
        </div>
      </div>

      <SectionCard>
        {filtered.length === 0 ? (
          <div className="py-12 px-6 text-center">
            <Clock className="w-7 h-7 text-[var(--text-muted)] mx-auto mb-2.5" strokeWidth={1.6} aria-hidden="true" />
            <div className="text-[13.5px] text-[var(--text-secondary)]">
              {t(lang, 'history.empty')}
            </div>
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-subtle)]">
            {filtered.map(({ entry, eventLabel, detailText }, idx) => (
              <div
                key={`${entry.ts}-${idx}`}
                className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 hover:bg-[var(--bg-hover)] transition-colors"
              >
                <div className="flex items-start sm:items-center gap-3 min-w-0 flex-1">
                  <span
                    className="mt-1.5 sm:mt-0 w-2 h-2 rounded-full shrink-0"
                    style={{
                      backgroundColor: entry.ok ? 'var(--status-ok)' : 'var(--status-err)',
                    }}
                    aria-hidden="true"
                  />
                  <span className="tag-mono shrink-0 select-text">{eventLabel}</span>
                  <span className="text-[13.5px] text-[var(--text-primary)] break-words min-w-0 select-text">
                    {detailText}
                  </span>
                </div>

                <div className="flex items-center gap-2 text-[12px] font-mono tabular-nums shrink-0 pl-5 sm:pl-0">
                  {entry.event === 'auto_fix' &&
                  entry.watch_id &&
                  state.site_fix_decisions.some((d) => d.watch_id === entry.watch_id) ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={rollingBack === entry.watch_id}
                      onClick={() => {
                        const id = entry.watch_id!;
                        setRollingBack(id);
                        void rollbackSiteFix(id).finally(() => setRollingBack(null));
                      }}
                    >
                      <Undo2 className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
                      <span>
                        {rollingBack === entry.watch_id
                          ? ru
                            ? 'Откатываю…'
                            : 'Rolling back…'
                          : ru
                            ? 'Откатить'
                            : 'Roll back'}
                      </span>
                    </Button>
                  ) : null}
                  <span className="text-[var(--text-tertiary)]">
                    {formatClockTime(entry.ts, lang)}
                  </span>
                  <span className="text-[var(--text-muted)]">
                    · {formatRelativeTime(lang, entry.ts)}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
}
