import { useEffect, useState } from 'react';
import {
  AlertCircle,
  Check,
  ChevronDown,
  ChevronUp,
  Loader2,
  SkipForward,
  Square,
  Trophy,
  X,
} from 'lucide-react';
import { t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { ScanCandidateLog } from '../types';

export interface ScanMonitorProps {
  embedded?: boolean;
}

function formatDuration(sec: number): string {
  const safe = Math.max(0, Math.floor(sec));
  const mins = Math.floor(safe / 60);
  const rem = safe % 60;
  return `${mins}:${rem.toString().padStart(2, '0')}`;
}

function formatPhaseLabel(lang: ResolvedLang, phase: string): string {
  if (!phase) return t(lang, 'strategies.scanning');
  const key = `scan.phase.${phase}`;
  const translated = t(lang, key);
  return translated !== key ? translated : phase;
}

function CandidateStatusIcon({ status }: { status: string }) {
  if (status === 'testing') {
    return (
      <Loader2
        className="w-3.5 h-3.5 animate-spin text-[var(--accent)] shrink-0"
        strokeWidth={1.6}
        aria-hidden="true"
      />
    );
  }
  if (status === 'best') {
    return (
      <Trophy
        className="w-3.5 h-3.5 text-[var(--accent)] shrink-0"
        strokeWidth={1.6}
        aria-hidden="true"
      />
    );
  }
  if (status === 'passed') {
    return (
      <Check
        className="w-3.5 h-3.5 text-[var(--status-ok)] shrink-0"
        strokeWidth={1.8}
        aria-hidden="true"
      />
    );
  }
  if (status === 'pruned') {
    return (
      <SkipForward
        className="w-3.5 h-3.5 text-[var(--text-muted)] shrink-0"
        strokeWidth={1.6}
        aria-hidden="true"
      />
    );
  }
  return (
    <AlertCircle
      className="w-3.5 h-3.5 text-[var(--status-err)] shrink-0"
      strokeWidth={1.6}
      aria-hidden="true"
    />
  );
}

function CandidateFeed({
  entries,
  lang,
}: {
  entries: ScanCandidateLog[];
  lang: ResolvedLang;
}) {
  if (entries.length === 0) return null;

  // Show newest first, keeping any currently testing entry pinned at the top
  const ordered = [...entries].reverse().sort((a, b) => {
    if (a.status === 'testing' && b.status !== 'testing') return -1;
    if (b.status === 'testing' && a.status !== 'testing') return 1;
    return 0;
  });

  return (
    <div className="max-h-[210px] overflow-y-auto custom-scrollbar divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
      {ordered.map((entry, idx) => (
        <div
          key={`${entry.strategy_id}-${idx}`}
          className={`px-4 py-2 flex items-center justify-between gap-3 text-[12px] ${
            entry.status === 'best' ? 'bg-[var(--accent-soft)]/25' : ''
          }`}
        >
          <div className="flex items-center gap-2 min-w-0 flex-1">
            <CandidateStatusIcon status={entry.status} />
            <span className="font-mono text-[var(--text-primary)] truncate">
              {entry.strategy_name || entry.strategy_id}
            </span>
            {entry.status === 'pruned' && (
              <span className="text-[11px] text-[var(--text-muted)] shrink-0">
                {t(lang, 'scan.phase.pruned')}
              </span>
            )}
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {entry.services.length > 0 && (
              <div className="hidden sm:flex items-center gap-1" aria-label="Service probes">
                {entry.services.map((svc) => (
                  <span
                    key={svc.id}
                    title={
                      svc.ok
                        ? `${svc.id}: ${svc.ms} ${t(lang, 'common.ms')}`
                        : svc.degraded
                          ? `${svc.id}: ${svc.ms} ${t(lang, 'common.ms')} (${t(lang, 'services.probeSlow')})`
                          : `${svc.id}: ${t(lang, 'services.probeFail')}${svc.ms > 0 ? ` · ${svc.ms} ${t(lang, 'common.ms')}` : ''}`
                    }
                    className="w-2 h-2 rounded-full shrink-0"
                    style={{
                      backgroundColor: svc.ok
                        ? 'var(--status-ok)'
                        : svc.degraded
                          ? 'var(--status-warn)'
                          : 'var(--status-err)',
                    }}
                  />
                ))}
              </div>
            )}

            <div className="flex items-center gap-2 font-mono tabular-nums text-[11.5px] shrink-0">
              {entry.status === 'testing' ? (
                <span className="text-[var(--text-muted)]">…</span>
              ) : (
                <>
                  <span
                    className={
                      entry.ok === entry.total && entry.total > 0
                        ? 'text-[var(--status-ok)]'
                        : entry.ok > 0
                          ? 'text-[var(--text-primary)]'
                          : 'text-[var(--status-err)]'
                    }
                  >
                    {entry.ok}/{entry.total}
                  </span>
                  <span className="text-[var(--text-tertiary)] w-[54px] text-right">
                    {entry.avg_ms > 0 ? `${entry.avg_ms} ${t(lang, 'common.ms')}` : '—'}
                  </span>
                </>
              )}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

export function ScanMonitor({ embedded = false }: ScanMonitorProps) {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const scanSummaryDismissed = useZhubStore((s) => s.scanSummaryDismissed);
  const cancelScan = useZhubStore((s) => s.cancelScan);
  const dismissScanSummary = useZhubStore((s) => s.dismissScanSummary);

  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [expanded, setExpanded] = useState(false);

  const windowPaused = useZhubStore((s) => s.windowPaused);
  const isRunning = Boolean(state?.scan.running);

  useEffect(() => {
    if (!isRunning || windowPaused) return;
    setNowSec(Math.floor(Date.now() / 1000));
    const timer = window.setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [isRunning, windowPaused]);

  if (!state) return null;

  const { scan } = state;
  const showSummary =
    !scan.running &&
    !scanSummaryDismissed &&
    (scan.entries.length > 0 || scan.phase === 'aborted_control_down');

  if (!scan.running && !showSummary) {
    return null;
  }

  const containerClass = embedded
    ? 'border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/35'
    : 'surface-card overflow-hidden';

  // Active Scan View
  if (scan.running) {
    const pct =
      scan.total > 0 ? Math.min(100, Math.round((scan.done / scan.total) * 100)) : 0;
    const elapsedSec = scan.started_at ? Math.max(0, nowSec - scan.started_at) : 0;
    const phaseText = formatPhaseLabel(lang, scan.phase);

    return (
      <section
        data-snow-surface={embedded ? undefined : 'true'}
        className={containerClass}
        aria-live="polite"
      >
        <div className="px-4 py-3 space-y-2.5">
          {/* Header Row */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 text-[12.5px]">
            <div className="flex items-center gap-2 min-w-0 flex-1">
              <Loader2
                className="w-4 h-4 animate-spin text-[var(--accent)] shrink-0"
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <span className="font-medium text-[var(--text-primary)] shrink-0">
                {phaseText}
              </span>
              {scan.current && (
                <span className="font-mono text-[var(--accent)] truncate">
                  {scan.current}
                </span>
              )}
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              <span className="font-mono text-[12px] tabular-nums text-[var(--text-tertiary)]">
                {formatDuration(elapsedSec)}
              </span>
              {scan.total > 0 && (
                <span className="font-mono text-[12px] tabular-nums text-[var(--text-primary)]">
                  {scan.done}/{scan.total} · {pct}%
                </span>
              )}
              <button
                type="button"
                onClick={cancelScan}
                className="btn-ghost !min-h-[26px] !px-2 !text-[12px] text-[var(--status-err)]"
              >
                <Square className="w-3 h-3" strokeWidth={1.6} />
                <span>{t(lang, 'home.stopScan')}</span>
              </button>
            </div>
          </div>

          {/* Progress Bar (indeterminate sweep when done === 0 so it never looks stuck) */}
          <div
            role="progressbar"
            aria-valuenow={scan.done > 0 ? pct : undefined}
            aria-valuemin={0}
            aria-valuemax={100}
            className="h-1.5 w-full rounded-full bg-[var(--bg-input)] overflow-hidden relative"
          >
            {scan.done === 0 ? (
              <div className="h-full rounded-full bg-[var(--accent)] scan-indeterminate" />
            ) : (
              <div
                className="h-full rounded-full bg-[var(--accent)] transition-[width] duration-300 ease-out"
                style={{ width: `${pct}%` }}
              />
            )}
          </div>

          {/* Live Best Candidate Badge */}
          {scan.best_strategy_name && (
            <div className="flex flex-wrap items-center gap-2 text-[12px]">
              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--tag-radius)] bg-[var(--accent-soft)] text-[var(--accent)] font-medium">
                <Trophy className="w-3 h-3 shrink-0" strokeWidth={1.6} />
                <span>{t(lang, 'scan.bestNow')}:</span>
                <span className="font-mono">{scan.best_strategy_name}</span>
                <span className="font-mono tabular-nums opacity-90">
                  · {scan.best_ok}/{scan.best_total}
                  {scan.best_avg_ms > 0
                    ? ` · ${scan.best_avg_ms} ${t(lang, 'common.ms')}`
                    : ''}
                </span>
              </span>
            </div>
          )}
        </div>

        {/* Live Candidate Feed */}
        <CandidateFeed entries={scan.entries} lang={lang} />
      </section>
    );
  }

  // Post-Scan Dismissible Summary
  const isAborted = scan.phase === 'aborted_control_down';
  const isCancelled = scan.phase === 'cancelled';
  const durationSec =
    scan.started_at && scan.finished_at
      ? Math.max(0, scan.finished_at - scan.started_at)
      : null;

  const summaryTitle = isAborted
    ? t(lang, 'scan.summaryAborted')
    : isCancelled
      ? t(lang, 'scan.summaryCancelled')
      : scan.best_strategy_name
        ? t(lang, 'scan.summaryDone')
        : t(lang, 'scan.summaryNoBetter');

  return (
    <section
      data-snow-surface={embedded ? undefined : 'true'}
      className={containerClass}
      aria-live="polite"
    >
      <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 min-w-0 flex-1 text-[12.5px]">
          {isAborted ? (
            <AlertCircle
              className="w-4 h-4 text-[var(--status-err)] shrink-0"
              strokeWidth={1.6}
            />
          ) : scan.best_strategy_name ? (
            <Trophy
              className="w-4 h-4 text-[var(--accent)] shrink-0"
              strokeWidth={1.6}
            />
          ) : (
            <Check
              className="w-4 h-4 text-[var(--text-secondary)] shrink-0"
              strokeWidth={1.6}
            />
          )}

          <span className="font-medium text-[var(--text-primary)]">{summaryTitle}</span>

          {scan.best_strategy_name && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[var(--tag-radius)] bg-[var(--accent-soft)] text-[var(--accent)] font-mono text-[11.5px] tabular-nums">
              <span>{scan.best_strategy_name}</span>
              <span>
                · {scan.best_ok}/{scan.best_total}
              </span>
              {scan.best_avg_ms > 0 && (
                <span>
                  · {scan.best_avg_ms} {t(lang, 'common.ms')}
                </span>
              )}
            </span>
          )}

          <span className="font-mono text-[11.5px] tabular-nums text-[var(--text-tertiary)]">
            {t(lang, 'scan.testedCount', { count: scan.entries.length })}
            {durationSec !== null ? ` · ${formatDuration(durationSec)}` : ''}
          </span>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {scan.entries.length > 0 && (
            <button
              type="button"
              onClick={() => setExpanded((v) => !v)}
              aria-expanded={expanded}
              className="btn-ghost !min-h-[28px] !px-2 !text-[12px]"
            >
              <span>
                {expanded
                  ? t(lang, 'scan.hideDetails')
                  : t(lang, 'scan.detailsToggle', { count: scan.entries.length })}
              </span>
              {expanded ? (
                <ChevronUp className="w-3.5 h-3.5" strokeWidth={1.6} />
              ) : (
                <ChevronDown className="w-3.5 h-3.5" strokeWidth={1.6} />
              )}
            </button>
          )}

          <button
            type="button"
            onClick={dismissScanSummary}
            aria-label={t(lang, 'common.close')}
            title={t(lang, 'common.close')}
            className="p-1 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
          >
            <X className="w-3.5 h-3.5" strokeWidth={1.6} />
          </button>
        </div>
      </div>

      {expanded && <CandidateFeed entries={scan.entries} lang={lang} />}
    </section>
  );
}
