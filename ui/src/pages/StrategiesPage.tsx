import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Compass,
  Download,
  FileUp,
  Link2,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Sliders,
  Square,
  Star,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api } from '../api';
import { ScanMonitor } from '../components/ScanMonitor';
import { Button, Tooltip } from '../components/ui';
import { formatRelativeTime, t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { StrategyUpdateReport } from '../types';

export interface StrategiesPageProps {
  embedded?: boolean;
  onOpenConfig?: (strategyId: string) => void;
}

type StrategyFilter = 'all' | 'zapret2' | 'zapret1' | 'favorites' | 'custom';

function strategiesExtraCopy(lang: ResolvedLang) {
  switch (lang) {
    case 'ru':
      return {
        createCustom: 'Создать свою',
        createCustomTitle: 'Открыть конструктор и собрать свою стратегию без CLI-флагов',
        confirmDelete: 'Удалить пользовательскую стратегию?',
      };
    default:
      return {
        createCustom: 'Create custom',
        createCustomTitle: 'Open the visual strategy builder without CLI flags',
        confirmDelete: 'Delete this custom strategy?',
      };
  }
}

export function StrategiesPage({ embedded = false, onOpenConfig }: StrategiesPageProps = {}) {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const setPage = useZhubStore((s) => s.setPage);
  const applyState = useZhubStore((s) => s.applyState);
  const showToast = useZhubStore((s) => s.showToast);
  const updateSettings = useZhubStore((s) => s.updateSettings);
  const runFailover = useZhubStore((s) => s.runFailover);
  const cancelScan = useZhubStore((s) => s.cancelScan);
  const undoStrategy = useZhubStore((s) => s.undoStrategy);
  const importStrategy = useZhubStore((s) => s.importStrategy);
  const exportStrategyLink = useZhubStore((s) => s.exportStrategyLink);
  const installOfficialZapret = useZhubStore((s) => s.installOfficialZapret);

  const [checkingStrategyUpdates, setCheckingStrategyUpdates] = useState(false);
  const [syncingStrategies, setSyncingStrategies] = useState(false);
  const [strategyUpdateReport, setStrategyUpdateReport] = useState<StrategyUpdateReport | null>(
    null,
  );

  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<StrategyFilter>('all');
  const [applyingId, setApplyingId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const [importOpen, setImportOpen] = useState(false);
  const [importName, setImportName] = useState('');
  const [importContent, setImportContent] = useState('');
  const [importApplyNow, setImportApplyNow] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [isDraggingFile, setIsDraggingFile] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [copiedStrategyId, setCopiedStrategyId] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const filteredStrategies = useMemo(() => {
    if (!state) return [];
    const q = search.trim().toLowerCase();
    const favSet = new Set(state.favorite_strategies);
    return state.strategies
      .filter((s) => {
        if (filter === 'zapret2' && s.engine !== 'zapret2') return false;
        if (filter === 'zapret1' && s.engine !== 'zapret1') return false;
        if (filter === 'favorites' && !favSet.has(s.id)) return false;
        if (filter === 'custom' && !s.custom) return false;
        if (!q) return true;
        return (
          s.name.toLowerCase().includes(q) ||
          s.id.toLowerCase().includes(q) ||
          s.source.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        if (a.id === state.active_strategy) return -1;
        if (b.id === state.active_strategy) return 1;
        const fa = favSet.has(a.id) ? 0 : 1;
        const fb = favSet.has(b.id) ? 0 : 1;
        if (fa !== fb) return fa - fb;
        const ra = state.ratings[a.id]?.score ?? -1;
        const rb = state.ratings[b.id]?.score ?? -1;
        if (ra !== rb) return rb - ra;
        const ea = a.engine === state.zapret_engine ? 0 : 1;
        const eb = b.engine === state.zapret_engine ? 0 : 1;
        if (ea !== eb) return ea - eb;
        return a.name.localeCompare(b.name);
      });
  }, [state, search, filter]);

  if (!state) return null;

  const isLinux = state.platform === 'linux';
  const extra = strategiesExtraCopy(lang);
  const favSet = new Set(state.favorite_strategies);

  const handleOpenBuilder = () => {
    try {
      sessionStorage.setItem('zhub:openStrategyBuilder', '1');
    } catch {
      // ignore storage errors
    }
    setPage('zapret');
  };

  const toggleFavorite = (id: string) => {
    const next = favSet.has(id)
      ? state.favorite_strategies.filter((x) => x !== id)
      : [...state.favorite_strategies, id];
    void updateSettings({ favorite_strategies: next });
  };

  const handleApply = async (id: string) => {
    setApplyingId(id);
    try {
      await runFailover(id, true, false);
    } finally {
      setApplyingId(null);
    }
  };

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const handleCheckStrategyUpdates = async () => {
    if (checkingStrategyUpdates) return;
    setCheckingStrategyUpdates(true);
    try {
      const report = await api.checkStrategyUpdates();
      if (!mountedRef.current) return;
      setStrategyUpdateReport(report);
      if (report.error) {
        showToast(report.error, 'error');
      } else {
        const pending = report.new_presets.length + report.updated_presets.length;
        if (pending > 0) {
          showToast(
            lang === 'ru'
              ? `Найдено новых или обновлённых стратегий: ${pending}`
              : `Found ${pending} new or updated strategies`,
            'info',
          );
        } else if (report.zapret2_update_available || report.zapret1_update_available) {
          showToast(
            lang === 'ru'
              ? 'Доступно обновление движка bol-van'
              : 'A bol-van engine update is available',
            'info',
          );
        } else {
          showToast(
            lang === 'ru' ? 'Все стратегии актуальны' : 'All strategies are up to date',
            'ok',
          );
        }
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setCheckingStrategyUpdates(false);
    }
  };

  const handleSyncUpstreamStrategies = async () => {
    if (!strategyUpdateReport || syncingStrategies) return;
    const filenames = [
      ...strategyUpdateReport.new_presets.map((p) => p.filename),
      ...strategyUpdateReport.updated_presets.map((p) => p.filename),
    ];
    if (filenames.length === 0) return;
    setSyncingStrategies(true);
    try {
      const outcome = await api.syncUpstreamStrategies(filenames);
      if (!mountedRef.current) return;
      applyState(outcome.state);
      const skippedText =
        outcome.skipped > 0
          ? lang === 'ru'
            ? `, пропущено: ${outcome.skipped}`
            : `, skipped: ${outcome.skipped}`
          : '';
      const tone =
        outcome.skipped > 0 && outcome.added === 0 && outcome.updated === 0
          ? 'error'
          : outcome.skipped > 0
            ? 'info'
            : 'ok';
      showToast(
        lang === 'ru'
          ? `Синхронизировано: +${outcome.added}, обновлено: ${outcome.updated}${skippedText}`
          : `Synced: +${outcome.added}, updated: ${outcome.updated}${skippedText}`,
        tone,
      );
      if (outcome.skipped > 0) {
        void handleCheckStrategyUpdates();
      } else {
        setStrategyUpdateReport((prev) =>
          prev
            ? {
                ...prev,
                up_to_date_count: prev.up_to_date_count + outcome.added + outcome.updated,
                new_presets: [],
                updated_presets: [],
              }
            : null,
        );
      }
    } catch (err) {
      if (mountedRef.current) showToast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      if (mountedRef.current) setSyncingStrategies(false);
    }
  };

  const handleOpenConfig = (id: string) => {
    if (onOpenConfig) {
      onOpenConfig(id);
      return;
    }
    try {
      sessionStorage.setItem('zhub:pendingConfigStrategyId', id);
    } catch {
      // ignore storage errors
    }
    setPage('zapret');
  };

  const handleDeleteCustom = async (id: string) => {
    try {
      const next = await api.deleteCustomStrategy(id);
      applyState(next);
      setConfirmDeleteId(null);
      showToast(t(lang, 'toast.saved'), 'info');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    }
  };

  const resetImportForm = () => {
    setImportName('');
    setImportContent('');
    setImportApplyNow(false);
    setImportError(null);
    setIsDraggingFile(false);
  };

  const readImportFile = async (file: File) => {
    try {
      const text = await file.text();
      setImportContent(text);
      setImportError(null);
      if (!importName.trim()) {
        const baseName = file.name.replace(/\.[^.]+$/, '').trim();
        if (baseName) {
          setImportName(baseName);
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setImportError(msg);
    }
  };

  const handleImportFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      void readImportFile(file);
    }
    e.target.value = '';
  };

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedContent = importContent.trim();
    if (!trimmedContent) {
      setImportError(
        t(
          lang,
          isLinux ? 'strategies.importContentPlaceholderLinux' : 'strategies.importContentPlaceholder',
        ),
      );
      return;
    }

    setImportError(null);
    setImporting(true);
    try {
      const ok = await importStrategy(importName.trim(), trimmedContent, importApplyNow);
      if (ok) {
        resetImportForm();
        setImportOpen(false);
      } else {
        setImportError(t(lang, 'common.error'));
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setImportError(msg);
    } finally {
      setImporting(false);
    }
  };

  const handleExportLink = async (strategyId: string) => {
    const link = await exportStrategyLink(strategyId);
    if (!link) return;
    try {
      await navigator.clipboard.writeText(link);
      setCopiedStrategyId(strategyId);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedStrategyId((curr) => (curr === strategyId ? null : curr));
        copyTimerRef.current = null;
      }, 1800);
      showToast(t(lang, 'strategies.linkCopied'), 'ok');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    }
  };

  const filterTabs: Array<{ id: StrategyFilter; label: string }> = [
    { id: 'all', label: t(lang, 'history.filterAll') },
    { id: 'zapret2', label: t(lang, 'strategies.filterV2') },
    { id: 'zapret1', label: t(lang, 'strategies.filterV1') },
    { id: 'favorites', label: t(lang, 'services.favoritesOnly') },
    { id: 'custom', label: t(lang, 'strategies.custom') },
  ];

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          {embedded ? (
            <div className="flex flex-wrap items-center gap-2">
              {state.mode === 'vpn' ? null : !state.scan.running ? (
                <>
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => runFailover(null, false, true)}
                    tooltip={
                      lang === 'ru'
                        ? 'За несколько секунд проверяет лучшие стратегии.'
                        : 'Checks top strategies in a few seconds.'
                    }
                  >
                    <Play className="w-3.5 h-3.5" strokeWidth={1.6} />
                    <span>{t(lang, 'strategies.quickScan')}</span>
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => runFailover(null, false, false)}
                    tooltip={
                      lang === 'ru'
                        ? 'Проходит все стратегии подряд и оставляет самую быструю.'
                        : 'Tests every strategy and picks the fastest.'
                    }
                  >
                    <Compass className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                    <span>{t(lang, 'strategies.fullScan')}</span>
                  </Button>
                </>
              ) : (
                <Button variant="danger" size="sm" onClick={cancelScan}>
                  <Square className="w-3.5 h-3.5" strokeWidth={1.6} />
                  <span>{t(lang, 'strategies.cancelScan')}</span>
                </Button>
              )}

              {state.undo_available ? (
                <Button variant="ghost" size="sm" onClick={undoStrategy}>
                  <RotateCcw className="w-3.5 h-3.5" strokeWidth={1.6} />
                  <span>{t(lang, 'strategies.undo')}</span>
                </Button>
              ) : null}
            </div>
          ) : (
            <h1 className="text-[20px] font-medium tracking-[-0.02em] text-[var(--text-primary)] leading-tight">
              {t(lang, 'strategies.title')}
            </h1>
          )}

          <div className="flex flex-wrap items-center gap-2">
            {!embedded ? (
              state.mode === 'vpn' ? null : !state.scan.running ? (
                <>
                  <Button variant="primary" size="md" onClick={() => runFailover(null, false, true)}>
                    <Play className="w-4 h-4" strokeWidth={1.6} />
                    <span>{t(lang, 'strategies.quickScan')}</span>
                  </Button>
                  <Button variant="secondary" size="md" onClick={() => runFailover(null, false, false)}>
                    <Compass className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
                    <span>{t(lang, 'strategies.fullScan')}</span>
                  </Button>
                </>
              ) : (
                <Button variant="danger" size="md" onClick={cancelScan}>
                  <Square className="w-3.5 h-3.5" strokeWidth={1.6} />
                  <span>{t(lang, 'strategies.cancelScan')}</span>
                </Button>
              )
            ) : null}

            <Button
              variant="secondary"
              size={embedded ? 'sm' : 'md'}
              onClick={handleOpenBuilder}
              tooltip={extra.createCustomTitle}
            >
              <Plus className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.8} />
              <span>{extra.createCustom}</span>
            </Button>

            <Button
              variant="secondary"
              size={embedded ? 'sm' : 'md'}
              disabled={checkingStrategyUpdates}
              onClick={() => void handleCheckStrategyUpdates()}
              tooltip={
                lang === 'ru'
                  ? 'Проверить свежие пресеты Flowseal и релизы bol-van на GitHub'
                  : 'Check Flowseal presets and bol-van releases on GitHub'
              }
            >
              <RefreshCw
                className={`w-3.5 h-3.5 text-[var(--text-secondary)] ${checkingStrategyUpdates ? 'animate-spin text-[var(--accent)]' : ''}`}
                strokeWidth={1.6}
              />
              <span>
                {lang === 'ru'
                  ? checkingStrategyUpdates
                    ? 'Проверяю…'
                    : 'Проверить обновления'
                  : checkingStrategyUpdates
                    ? 'Checking…'
                    : 'Check updates'}
              </span>
            </Button>

            <Button
              variant="secondary"
              size={embedded ? 'sm' : 'md'}
              aria-expanded={importOpen}
              onClick={() => {
                setImportOpen((open) => !open);
                setImportError(null);
              }}
            >
              <Upload className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
              <span>{t(lang, 'strategies.importBtn')}</span>
            </Button>

            {!embedded && state.undo_available ? (
              <Button variant="ghost" size="md" onClick={undoStrategy}>
                <RotateCcw className="w-4 h-4" strokeWidth={1.6} />
                <span>{t(lang, 'strategies.undo')}</span>
              </Button>
            ) : null}
          </div>
        </div>
        {embedded && state.mode === 'vpn' ? (
          <p className="text-[12.5px] text-[var(--text-tertiary)] leading-snug">
            {t(lang, 'combined.strategyHint')}
          </p>
        ) : !embedded ? (
          <p className="text-[12.5px] text-[var(--text-tertiary)] leading-snug">
            {t(lang, state.mode === 'combined' ? 'combined.scanHint' : state.mode === 'vpn' ? 'combined.strategyHint' : 'strategies.beginnerHint')}
          </p>
        ) : null}
      </div>

      {/* Upstream Strategy Update Report (Flowseal + bol-van) */}
      {strategyUpdateReport && (() => {
        const r = strategyUpdateReport;
        const ru = lang === 'ru';
        const pendingItems = [...r.new_presets, ...r.updated_presets];
        const hasEngineUpdate = r.zapret2_update_available || r.zapret1_update_available;
        const dotColor = r.error
          ? 'var(--status-err)'
          : pendingItems.length > 0 || hasEngineUpdate
            ? 'var(--status-warn)'
            : 'var(--status-ok)';
        const summary = r.error
          ? r.error
          : pendingItems.length > 0
            ? ru
              ? `Найдены новые или обновлённые стратегии (${pendingItems.length})`
              : `New or updated strategies found (${pendingItems.length})`
            : ru
              ? 'Все стратегии актуальны'
              : 'All strategies are up to date';
        const metaParts = [
          r.flowseal_tag ? `Flowseal ${r.flowseal_tag}` : null,
          r.remote_count > 0 ? (ru ? `${r.remote_count} пресетов` : `${r.remote_count} presets`) : null,
          r.zapret2_latest ? `zapret2 ${r.zapret2_latest}` : null,
          r.zapret1_latest ? `zapret ${r.zapret1_latest}` : null,
        ].filter(Boolean);
        return (
          <section data-snow-surface="true" className="surface-card overflow-hidden divide-y divide-[var(--border-subtle)]">
            <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 min-w-0 flex-1">
                <span
                  className="w-2 h-2 rounded-full shrink-0 mt-1.5"
                  style={{ backgroundColor: dotColor }}
                  aria-hidden="true"
                />
                <div className="min-w-0">
                  <div className="text-[13px] font-medium text-[var(--text-primary)]">{summary}</div>
                  {metaParts.length > 0 ? (
                    <div className="mt-0.5 font-mono text-[11.5px] text-[var(--text-tertiary)]">
                      {metaParts.join(' · ')}
                    </div>
                  ) : null}
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                {pendingItems.length > 0 ? (
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={syncingStrategies}
                    loading={syncingStrategies}
                    onClick={() => void handleSyncUpstreamStrategies()}
                  >
                    <Download className="w-3.5 h-3.5" strokeWidth={1.6} />
                    <span>
                      {ru ? `Загрузить (${pendingItems.length})` : `Sync (${pendingItems.length})`}
                    </span>
                  </Button>
                ) : null}
                <Button
                  variant="ghost"
                  size="sm"
                  iconOnly
                  tooltip={t(lang, 'common.close')}
                  aria-label={t(lang, 'common.close')}
                  onClick={() => setStrategyUpdateReport(null)}
                >
                  <X className="w-3.5 h-3.5" strokeWidth={1.6} />
                </Button>
              </div>
            </div>

            {pendingItems.length > 0 ? (
              <div className="px-4 py-2.5 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[12px] font-mono text-[var(--text-secondary)]">
                {pendingItems.map((item) => (
                  <span key={item.filename} className="inline-flex items-center gap-1.5">
                    <span className={item.status === 'new' ? 'text-[var(--status-ok)]' : 'text-[var(--accent)]'}>
                      {item.status === 'new' ? '+' : '↻'}
                    </span>
                    <span>{item.name}</span>
                  </span>
                ))}
              </div>
            ) : null}

            {hasEngineUpdate ? (
              <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
                <div className="text-[12.5px] text-[var(--text-secondary)] font-mono">
                  {r.zapret2_update_available && r.zapret2_latest
                    ? `zapret2: ${r.zapret2_installed ?? '?'} → ${r.zapret2_latest}`
                    : null}
                  {r.zapret2_update_available && r.zapret1_update_available ? ' · ' : null}
                  {r.zapret1_update_available && r.zapret1_latest
                    ? `zapret: ${r.zapret1_installed ?? '?'} → ${r.zapret1_latest}`
                    : null}
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void installOfficialZapret()}
                >
                  <Download className="w-3.5 h-3.5" strokeWidth={1.6} />
                  <span>{ru ? 'Обновить движок' : 'Update engine'}</span>
                </Button>
              </div>
            ) : null}
          </section>
        );
      })()}

      {/* Inline Collapsible Import Strategy Card */}
      {importOpen && (
        <section data-snow-surface="true" className="surface-card overflow-hidden">
          <div className="px-5 py-3.5 flex items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-[14px] font-medium text-[var(--text-primary)]">
                <Upload className="w-4 h-4 text-[var(--text-secondary)] shrink-0" strokeWidth={1.6} />
                <span>{t(lang, 'strategies.importTitle')}</span>
              </div>
              <p className="text-[12.5px] text-[var(--text-tertiary)] mt-1 leading-relaxed">
                {t(lang, isLinux ? 'strategies.importDescLinux' : 'strategies.importDesc')}
              </p>
            </div>

            <Tooltip content={t(lang, 'common.close')}>
            <button
              type="button"
              onClick={() => {
                setImportOpen(false);
                setImportError(null);
              }}
              aria-label={t(lang, 'common.close')}
              className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors shrink-0"
            >
              <X className="w-4 h-4" strokeWidth={1.6} />
            </button>
            </Tooltip>
          </div>

          <form onSubmit={handleImportSubmit}>
            {/* File upload & drag-and-drop bar */}
            <div
              onDragOver={(e) => {
                e.preventDefault();
                if (!isDraggingFile) setIsDraggingFile(true);
              }}
              onDragLeave={(e) => {
                e.preventDefault();
                setIsDraggingFile(false);
              }}
              onDrop={(e) => {
                e.preventDefault();
                setIsDraggingFile(false);
                const file = e.dataTransfer.files?.[0];
                if (file) {
                  void readImportFile(file);
                }
              }}
              className={`px-5 py-3 border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3 transition-colors ${
                isDraggingFile ? 'bg-[var(--accent-soft)]/35' : 'bg-[var(--bg-input)]/45'
              }`}
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".config,.conf,.txt,.bat,.cmd,.sh,.json,.z2"
                  onChange={handleImportFileChange}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px] shrink-0"
                >
                  <FileUp className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                  <span>{t(lang, 'strategies.importFromFile')}</span>
                </button>
                <span className="text-[12px] text-[var(--text-tertiary)] truncate">
                  {t(lang, isLinux ? 'strategies.importDropHintLinux' : 'strategies.importDropHint')}
                </span>
              </div>
              <span className="tag-mono shrink-0">
                {isLinux ? '.config · .conf · zhub://' : '.config · .bat · zhub://'}
              </span>
            </div>

            {/* Name + Content fields */}
            <div className="px-5 py-4 border-t border-[var(--border-subtle)] space-y-3.5">
              <div>
                <label
                  htmlFor="strategy-import-name"
                  className="block text-[12.5px] font-medium text-[var(--text-secondary)] mb-1.5"
                >
                  {t(lang, 'strategies.importNameLabel')}
                </label>
                <input
                  id="strategy-import-name"
                  type="text"
                  value={importName}
                  onChange={(e) => {
                    setImportName(e.target.value);
                    if (importError) setImportError(null);
                  }}
                  placeholder={t(lang, 'strategies.importNamePlaceholder')}
                  spellCheck={false}
                  autoComplete="off"
                  className="input-field max-w-[420px]"
                />
              </div>

              <div>
                <label
                  htmlFor="strategy-import-content"
                  className="block text-[12.5px] font-medium text-[var(--text-secondary)] mb-1.5"
                >
                  {t(lang, 'strategies.importContentLabel')}
                </label>
                <textarea
                  id="strategy-import-content"
                  rows={5}
                  value={importContent}
                  onChange={(e) => {
                    setImportContent(e.target.value);
                    if (importError) setImportError(null);
                  }}
                  placeholder={t(
                    lang,
                    isLinux
                      ? 'strategies.importContentPlaceholderLinux'
                      : 'strategies.importContentPlaceholder',
                  )}
                  spellCheck={false}
                  autoComplete="off"
                  className="input-field font-mono text-[12px] leading-relaxed resize-y"
                />
              </div>

              {importError && (
                <div
                  role="alert"
                  className="text-[12.5px] text-[var(--status-err)] leading-snug"
                >
                  {importError}
                </div>
              )}
            </div>

            {/* Apply-now switch + submit */}
            <div className="px-5 py-3.5 border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  role="switch"
                  aria-checked={importApplyNow}
                  aria-label={t(lang, 'strategies.importApplyNow')}
                  onClick={() => setImportApplyNow((v) => !v)}
                  className={`relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors ${
                    importApplyNow
                      ? 'border-[var(--accent)] bg-[var(--accent)]'
                      : 'border-[var(--border-strong)] bg-[var(--bg-input)]'
                  }`}
                >
                  <span
                    className={`inline-block h-[16px] w-[16px] rounded-full transition-transform duration-150 ${
                      importApplyNow
                        ? 'translate-x-[18px] bg-[var(--accent-fg)]'
                        : 'translate-x-[2px] bg-[var(--text-secondary)]'
                    }`}
                  />
                </button>
                <span className="text-[13px] text-[var(--text-primary)]">
                  {t(lang, 'strategies.importApplyNow')}
                </span>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={importing}
                  onClick={() => {
                    resetImportForm();
                    setImportOpen(false);
                  }}
                  className="btn-ghost !min-h-[34px] !px-3 !text-[12.5px]"
                >
                  {t(lang, 'common.cancel')}
                </button>
                <button
                  type="submit"
                  disabled={importing}
                  className="btn-primary !min-h-[34px] !px-3.5 !text-[12.5px]"
                >
                  {importing ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                  ) : (
                    <Upload className="w-3.5 h-3.5" strokeWidth={1.6} />
                  )}
                  <span>{t(lang, 'strategies.importSubmit')}</span>
                </button>
              </div>
            </div>
          </form>
        </section>
      )}

      {/* Live Scan Monitor & Dismissible Summary */}
      <ScanMonitor />

      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[240px]">
          <div className="relative flex-1 min-w-[200px] max-w-[320px]">
            <Search
              className="w-4 h-4 text-[var(--text-tertiary)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              strokeWidth={1.6}
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t(lang, 'common.search')}
              aria-label={t(lang, 'common.search')}
              spellCheck={false}
              autoComplete="off"
              className="input-field !pl-9"
            />
          </div>

          <div
            role="tablist"
            aria-label={t(lang, 'strategies.title')}
            className="inline-flex items-center p-0.5 rounded-[var(--control-radius)] bg-[var(--bg-input)] border border-[var(--border-subtle)] gap-0.5 max-w-full overflow-x-auto"
          >
            {filterTabs.map((tab) => {
              const selected = filter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setFilter(tab.id)}
                  className={`px-3 min-h-[30px] inline-flex items-center justify-center rounded-[6px] text-[12.5px] font-medium leading-none whitespace-nowrap shrink-0 transition-colors ${
                    selected
                      ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="text-[12.5px] font-mono tabular-nums text-[var(--text-tertiary)]">
          {filteredStrategies.length} / {state.strategies.length}
        </div>
      </div>

      {/* Unified Hairline Strategy Table */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        {filteredStrategies.length === 0 ? (
          <div className="px-4 py-10 text-center text-[13px] text-[var(--text-tertiary)]">
            {t(lang, 'common.none')}
          </div>
        ) : (
          <div className="divide-y divide-[var(--border-subtle)]">
            {filteredStrategies.map((strat) => {
              const isActive = state.active_strategy === strat.id;
              const isFav = favSet.has(strat.id);
              const rating = state.ratings[strat.id];
              const isConfirmingDelete = confirmDeleteId === strat.id;

              return (
                <div
                  key={strat.id}
                  className={`transition-colors hover:bg-[var(--bg-hover)] ${
                    isActive ? 'bg-[var(--accent-soft)]/35' : ''
                  }`}
                >
                  <div className="min-h-[54px] px-4 py-2.5 flex items-center justify-between gap-4">
                    {/* Favorite + Identity */}
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      <button
                        type="button"
                        onClick={() => toggleFavorite(strat.id)}
                        aria-label={t(lang, 'services.favoritesOnly')}
                        aria-pressed={isFav}
                        className={`p-1.5 rounded-[var(--control-radius)] shrink-0 transition-colors hover:bg-[var(--bg-active)] ${
                          isFav
                            ? 'text-[var(--status-warn)]'
                            : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                        }`}
                      >
                        <Star
                          className="w-4 h-4"
                          strokeWidth={1.6}
                          fill={isFav ? 'currentColor' : 'none'}
                        />
                      </button>

                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[13.5px] font-medium text-[var(--text-primary)] truncate">
                            {strat.name}
                          </span>
                          <span
                            className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--tag-radius)] font-mono text-[11px] leading-tight ${
                              strat.engine === 'zapret2'
                                ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                                : 'bg-[var(--bg-input)] border border-[var(--border-subtle)] text-[var(--text-tertiary)]'
                            }`}
                          >
                            {strat.engine === 'zapret2'
                              ? t(lang, 'strategies.engineBadgeV2')
                              : t(lang, 'strategies.engineBadgeV1')}
                          </span>
                          <span
                            className={`inline-flex items-center px-1.5 py-0.5 rounded-[var(--tag-radius)] font-mono text-[11px] leading-tight ${
                              strat.custom
                                ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                                : 'bg-[var(--bg-input)] border border-[var(--border-subtle)] text-[var(--text-tertiary)]'
                            }`}
                          >
                            {strat.custom
                              ? t(lang, 'strategies.custom')
                              : t(lang, 'strategies.original')}
                          </span>
                          {isActive && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[var(--tag-radius)] font-mono text-[11px] leading-tight bg-[var(--accent-soft)] text-[var(--accent)]">
                              <Check className="w-3 h-3" strokeWidth={1.8} />
                              <span>{t(lang, 'strategies.active')}</span>
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-3 mt-0.5 text-[11.5px] font-mono text-[var(--text-muted)] truncate">
                          <span className="truncate">{strat.id}</span>
                          {rating && (
                            <span className="sm:hidden tabular-nums text-[var(--text-secondary)]">
                              {rating.ok}/{rating.total}
                              {rating.avg_ms > 0 ? ` · ${rating.avg_ms} ${t(lang, 'common.ms')}` : ''}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Rating Column (fixed width so columns never shift) */}
                    <Tooltip
                      content={
                        rating
                          ? `${t(lang, 'strategies.testedAt')}: ${formatRelativeTime(lang, rating.tested_at)}`
                          : ''
                      }
                    >
                    <div
                      className="hidden sm:flex items-center justify-end gap-4 shrink-0 w-[132px] text-right font-mono tabular-nums text-[12px]"
                    >
                      {rating ? (
                        <>
                          <span
                            className={`w-[42px] ${
                              rating.ok === rating.total && rating.total > 0
                                ? 'text-[var(--status-ok)]'
                                : rating.ok > 0
                                  ? 'text-[var(--text-primary)]'
                                  : 'text-[var(--status-err)]'
                            }`}
                          >
                            {rating.ok}/{rating.total}
                          </span>
                          <span className="text-[var(--text-secondary)] w-[68px]">
                            {rating.avg_ms > 0 ? `${rating.avg_ms} ${t(lang, 'common.ms')}` : '—'}
                          </span>
                        </>
                      ) : (
                        <span className="font-sans text-[12px] text-[var(--text-muted)] truncate">
                          {t(lang, 'strategies.notTested')}
                        </span>
                      )}
                    </div>
                    </Tooltip>

                    {/* Actions (fixed slot widths so buttons NEVER jump on click) */}
                    <div className="flex items-center justify-end gap-1.5 shrink-0">
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={isActive || applyingId === strat.id || state.scan.running}
                        onClick={() => handleApply(strat.id)}
                        className="w-[116px]"
                      >
                        {applyingId === strat.id ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                        ) : (
                          <span className="truncate">
                            {isActive ? t(lang, 'strategies.active') : t(lang, 'strategies.apply')}
                          </span>
                        )}
                      </Button>

                      <Button
                        variant="ghost"
                        size="sm"
                        iconOnly
                        onClick={() => void handleExportLink(strat.id)}
                        aria-label={t(lang, 'strategies.exportLink')}
                        tooltip={
                          copiedStrategyId === strat.id
                            ? t(lang, 'strategies.linkCopied')
                            : t(lang, 'strategies.exportLink')
                        }
                      >
                        {copiedStrategyId === strat.id ? (
                          <Check className="w-4 h-4 text-[var(--status-ok)]" strokeWidth={1.6} />
                        ) : (
                          <Link2 className="w-4 h-4" strokeWidth={1.6} />
                        )}
                      </Button>

                      <Button
                        variant="ghost"
                        size="sm"
                        iconOnly
                        onClick={() => handleOpenConfig(strat.id)}
                        aria-label={t(lang, 'strategies.editConfig')}
                        tooltip={t(lang, 'strategies.editConfig')}
                      >
                        <Sliders className="w-4 h-4" strokeWidth={1.6} />
                      </Button>

                      <div className="w-[32px] h-[32px] shrink-0 flex items-center justify-center">
                        {strat.custom ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            iconOnly
                            onClick={() =>
                              setConfirmDeleteId((cur) => (cur === strat.id ? null : strat.id))
                            }
                            aria-label={t(lang, 'common.delete')}
                            aria-expanded={isConfirmingDelete}
                            tooltip={t(lang, 'common.delete')}
                            className={
                              isConfirmingDelete
                                ? '!text-[var(--status-err)] !bg-[var(--status-err-soft)]'
                                : 'hover:!text-[var(--status-err)] hover:!bg-[var(--status-err-soft)]'
                            }
                          >
                            <Trash2 className="w-4 h-4" strokeWidth={1.6} />
                          </Button>
                        ) : null}
                      </div>
                    </div>
                  </div>

                  {/* Non-shifting inline delete confirmation bar */}
                  {strat.custom && isConfirmingDelete && (
                    <div className="px-4 py-2 border-t border-[var(--border-subtle)] bg-[var(--status-err-soft)]/45 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[12.5px] text-[var(--text-secondary)]">
                        {extra.confirmDelete}{' '}
                        <span className="font-mono text-[var(--text-primary)]">{strat.name}</span>
                      </span>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => handleDeleteCustom(strat.id)}
                          className="btn-secondary !min-h-[28px] !px-2.5 !text-[12px] !border-[var(--status-err)]/40 !text-[var(--status-err)]"
                        >
                          {t(lang, 'common.delete')}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="btn-ghost !min-h-[28px] !px-2.5 !text-[12px]"
                        >
                          {t(lang, 'common.cancel')}
                        </button>
                      </div>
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
