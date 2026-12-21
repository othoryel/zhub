import { useMemo, useState } from 'react';
import { Clock, Search, Undo2, X } from 'lucide-react';
import { StabilityChart } from '../components/StabilityChart';
import {
  formatHistoryDetail,
  formatHistoryEvent,
  formatRelativeTime,
  t,
  type ResolvedLang,
} from '../i18n';
import { useZhubStore } from '../store';

type HistoryFilter = 'all' | 'ok' | 'errors';

function localeForLang(lang: ResolvedLang): string {
  switch (lang) {
    case 'ru':
      return 'ru-RU';
    default:
      return 'en-GB';
  }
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

export function HistoryPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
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

  return (
    <div className="space-y-4">
      {/* Page Title */}
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[20px] font-medium tracking-[-0.015em] text-[var(--text-primary)] leading-tight">
          {t(lang, 'history.title')}
        </h1>
      </header>

      {/* 24-hour Stability & Latency Telemetry Chart */}
      <StabilityChart />

      {/* Operational Log Toolbar: Count + Segmented Filter + Recessed Search */}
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
          <div
            role="tablist"
            aria-label={t(lang, 'history.title')}
            className="inline-flex items-center p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5"
          >
            {(
              [
                { id: 'all', label: t(lang, 'history.filterAll') },
                { id: 'ok', label: t(lang, 'history.filterOk') },
                { id: 'errors', label: t(lang, 'history.filterError') },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={filter === tab.id}
                onClick={() => setFilter(tab.id)}
                className={`px-3 py-1 rounded-[7px] text-[12.5px] font-medium transition-colors ${
                  filter === tab.id
                    ? 'bg-[var(--bg-card)] dark:bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="relative flex-1 sm:flex-none sm:w-[220px]">
            <Search
              className="w-4 h-4 text-[var(--text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              strokeWidth={1.6}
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
            {search && (
              <button
                type="button"
                onClick={() => setSearch('')}
                aria-label={t(lang, 'common.close')}
                className="absolute right-2 top-1/2 -translate-y-1/2 p-1 rounded-md text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors"
              >
                <X className="w-3.5 h-3.5" strokeWidth={1.6} />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Single Hairline-Divided Operational Log Table */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-12 px-6 text-center">
            <Clock
              className="w-7 h-7 text-[var(--text-muted)] mx-auto mb-2.5"
              strokeWidth={1.6}
            />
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
                      backgroundColor: entry.ok
                        ? 'var(--status-ok)'
                        : 'var(--status-err)',
                    }}
                  />
                  <span className="tag-mono shrink-0">
                    {eventLabel}
                  </span>
                  <span className="text-[13.5px] text-[var(--text-primary)] break-words min-w-0">
                    {detailText}
                  </span>
                </div>

                <div className="flex items-center gap-2 text-[12px] font-mono tabular-nums shrink-0 pl-5 sm:pl-0">
                  {entry.event === 'auto_fix' && entry.watch_id && state.site_fix_decisions.some((d) => d.watch_id === entry.watch_id) && (
                    <button type="button" className="btn-secondary !min-h-[28px] !px-2.5 !text-[12px]" disabled={rollingBack === entry.watch_id} onClick={() => { const id = entry.watch_id!; setRollingBack(id); void rollbackSiteFix(id).finally(() => setRollingBack(null)); }}>
                      <Undo2 className="w-3.5 h-3.5" strokeWidth={1.6} />
                      <span>{rollingBack === entry.watch_id ? (lang === 'ru' ? 'Откатываю…' : 'Rolling back…') : (lang === 'ru' ? 'Откатить' : 'Roll back')}</span>
                    </button>
                  )}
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
      </section>
    </div>
  );
}
