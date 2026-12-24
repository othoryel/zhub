import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Loader2, RefreshCw, Square, X } from 'lucide-react';
import { api } from '../api';
import type { ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { ConflictTarget, DiagnosticItem } from '../types';

const STARTUP_CONFLICT_IDS = new Set([
  'dpi_conflict',
  'vpn_conflict',
  'system_proxy_conflict',
  'network_accelerator_conflict',
  'stuck_zhub_conflict',
  'driver_conflict',
  'bfe_disabled',
  'dual_nftables',
]);

export function formatConflictItem(
  item: DiagnosticItem,
  lang: ResolvedLang,
): { label: string; detail: string } {
  const detected = item.detail.replace(/^Detected:\s*/i, '').trim();
  const proxyAddr = item.detail.replace(/^Proxy:\s*/i, '').trim();

  if (lang !== 'ru') {
    switch (item.id) {
      case 'vpn_conflict':
        return {
          label: 'VPN or proxy process detected',
          detail: detected
            ? `Running: ${detected}. Process ownership is not confirmed. Check whether it belongs to a previous session or another app; this warning remains while the process is detected.`
            : item.detail,
        };
      case 'dpi_conflict':
        return {
          label: 'Conflicting DPI bypass process',
          detail: detected
            ? `Running: ${detected}. Close competing Zapret/GoodbyeDPI/ByeDPI tools.`
            : item.detail,
        };
      case 'system_proxy_conflict':
        return {
          label: 'Windows system proxy enabled',
          detail: proxyAddr
            ? `Active proxy: ${proxyAddr}. Disable it in Windows Settings if sites fail to open.`
            : item.detail,
        };
      case 'network_accelerator_conflict':
        return {
          label: 'Network accelerator detected',
          detail: detected
            ? `Running: ${detected}. These utilities rewrite TCP packets and break Zapret desync.`
            : item.detail,
        };
      case 'stuck_zhub_conflict':
        return {
          label: 'Multiple ZHub processes running',
          detail: detected
            ? `Found: ${detected}. Close stuck ZHub copies in Task Manager so drivers do not conflict.`
            : item.detail,
        };
      case 'driver_conflict':
        return {
          label: 'WinDivert driver conflict',
          detail: detected
            ? `Detected: ${detected}. Stop the legacy/foreign WinDivert driver or restart Zapret to reset it.`
            : item.detail,
        };
      case 'bfe_disabled':
        return {
          label: 'Base Filtering Engine (BFE) stopped',
          detail: 'Windows service BFE is not running — WinDivert cannot filter packets. Enable BFE in services.msc.',
        };
      default:
        return { label: item.label, detail: item.detail };
    }
  }

  switch (item.id) {
    case 'dpi_conflict':
      return {
        label: 'Конфликтующий DPI-инструмент',
        detail: detected
          ? `Найдено: ${detected}. Закройте сторонний Zapret / GoodbyeDPI / ByeDPI, чтобы не было двойной фильтрации.`
          : 'Закройте другие программы обхода DPI (GoodbyeDPI, ByeDPI, дубли winws/nfqws).',
      };
    case 'vpn_conflict':
      return {
        label: 'Обнаружен процесс VPN или прокси',
        detail: detected
          ? `Найдено: ${detected}. ZHub ещё не подтвердил принадлежность процесса. Проверьте, остался ли он от предыдущего запуска; предупреждение сохраняется, пока процесс виден.`
          : item.detail,
      };
    case 'system_proxy_conflict':
      return {
        label: 'Включён системный прокси Windows',
        detail: proxyAddr
          ? `Адрес: ${proxyAddr}. Выключите прокси в Параметрах Windows, если сайты не открываются.`
          : 'Выключите оставшийся системный прокси в Параметрах Windows.',
      };
    case 'network_accelerator_conflict':
      return {
        label: 'Обнаружен игровой «ускоритель сети»',
        detail: detected
          ? `Найдено: ${detected}. Такие утилиты пересобирают TCP-пакеты и полностью ломают обход Zapret.`
          : 'Отключите Killer Network / GameFirst / cFosSpeed / LAN Manager перед запуском Zapret.',
      };
    case 'stuck_zhub_conflict':
      return {
        label: 'Запущено несколько копий ZHub',
        detail: detected
          ? `Найдено: ${detected}. Закройте зависшие процессы ZHub в Диспетчере задач.`
          : 'Закройте лишние копии ZHub в Диспетчере задач.',
      };
    case 'driver_conflict':
      return {
        label: 'Конфликт драйвера WinDivert',
        detail: detected
          ? `Найдено: ${detected}. Остановите старый драйвер WinDivert или перезапустите Zapret для авто-очистки.`
          : 'Обнаружен конфликт драйвера WinDivert.',
      };
    case 'bfe_disabled':
      return {
        label: 'Остановлена служба фильтрации Windows (BFE)',
        detail: 'Без службы Base Filtering Engine (BFE) драйвер WinDivert не работает. Включите BFE в services.msc.',
      };
    case 'ipv6_active':
      return {
        label: 'Активен глобальный IPv6',
        detail: 'IPv6 может идти мимо части правил Zapret. При проблемах отключите IPv6 в адаптере или проверьте обход.',
      };
    case 'tcp_timestamps_disabled':
      return {
        label: 'Отключены TCP timestamps',
        detail: 'Некоторые стратегии badseq/ts требуют включённых RFC 1323 TCP timestamps в Windows.',
      };
    case 'doh_hosts_conflict':
      return {
        label: 'Включён зашифрованный DNS (DoH/DoT)',
        detail: 'Системный или браузерный DoH/DoT может игнорировать записи hosts для SNI-прокси.',
      };
    case 'dual_nftables':
      return {
        label: 'Конфликт таблиц nftables',
        detail: 'Найдены лишние таблицы zapret/zapret2. Используйте «Переустановить начисто» в Настройках.',
      };
    default:
      return { label: item.label, detail: item.detail };
  }
}

export function conflictSignature(items: DiagnosticItem[]): string {
  // Dismissing a finding applies to its current processes, not the next
  // process that happens to have the same executable name.
  return JSON.stringify(items.map((it) => JSON.stringify([
    it.id, it.detail,
    (it.targets ?? []).map((t) => JSON.stringify([t.pid, t.service, t.process, t.name])).sort(),
  ])).sort());
}

// Only one diagnostic request runs at a time. A newer refresh invalidates
// the earlier snapshot, and a failed scan never clears an existing warning.
export function createConflictPoller<T>(
  read: () => Promise<T>,
  publish: (result: T) => void,
  onBusy: (busy: boolean) => void,
) {
  let generation = 0;
  let active = false;
  let queued = false;
  return {
    async refresh(force = true) {
      if (active && !force) return;
      generation++;
      if (active) {
        queued = true;
        return;
      }
      active = true;
      onBusy(true);
      try {
        do {
          queued = false;
          const token = generation;
          try {
            const result = await read();
            if (token === generation) publish(result);
          } catch {
            // Diagnostics may be temporarily unavailable, e.g. daemon startup.
            // Retain the last confirmed state and retry on the next refresh.
          }
        } while (queued);
      } finally {
        active = false;
        onBusy(false);
      }
    },
    invalidate() {
      generation++;
      queued = false;
    },
  };
}

export function StartupConflictsBanner() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const showToast = useZhubStore((s) => s.showToast);
  const [items, setItems] = useState<DiagnosticItem[]>([]);
  const [checking, setChecking] = useState(false);
  const [hasSnapshot, setHasSnapshot] = useState(false);
  const [stoppingKey, setStoppingKey] = useState<string | null>(null);
  const [dismissedSig, setDismissedSig] = useState<string | null>(null);
  const lastCheckAt = useRef(0);
  const mountedRef = useRef(true);
  const stoppingRef = useRef(false);
  const poller = useMemo(() => createConflictPoller(
    () => api.checkNetworkConflicts(),
    (list) => {
      if (mountedRef.current) {
        const relevant = list.filter((it) => STARTUP_CONFLICT_IDS.has(it.id) && !it.ok);
        setItems(relevant);
        setHasSnapshot(true);
        setDismissedSig((previous) => previous === conflictSignature(relevant) ? previous : null);
      }
    },
    (busy) => { if (mountedRef.current) setChecking(busy); },
  ), []);


  const targetKey = (target: ConflictTarget) =>
    `${target.pid ?? ''}:${target.service ?? ''}:${target.name}`;

  const handleStopTarget = async (target: ConflictTarget) => {
    const key = targetKey(target);
    if (stoppingRef.current || checking) return;
    stoppingRef.current = true;
    poller.invalidate();
    setStoppingKey(key);
    try {
      const updated = await api.stopConflictTarget(
        target.pid ?? null,
        target.service ?? null,
      );
      if (!mountedRef.current) return;
      const relevant = updated.filter((it) => STARTUP_CONFLICT_IDS.has(it.id) && !it.ok);
      setItems(relevant);
      const label = target.pid != null ? `${target.name} (PID ${target.pid})` : target.name;
      showToast(
        lang === 'ru' ? `Остановлено: ${label}` : `Stopped: ${label}`,
        'ok',
      );
    } catch (err) {
      if (!mountedRef.current) return;
      showToast(
        lang === 'ru'
          ? `Не удалось остановить ${target.name}: ${String(err)}`
          : `Failed to stop ${target.name}: ${String(err)}`,
        'error',
      );
    } finally {
      stoppingRef.current = false;
      if (mountedRef.current) setStoppingKey(null);
    }
  };

  const runCheck = useCallback(async (force = false) => {
    if (!mountedRef.current || stoppingRef.current) return;
    const now = Date.now();
    if (!force && now - lastCheckAt.current < 5000) return;
    lastCheckAt.current = now;
    await poller.refresh(force);
  }, [poller]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      poller.invalidate();
    };
  }, [poller]);

  useEffect(() => {
    void runCheck(true);
  }, [runCheck, state?.mode, state?.zapret_active, state?.active_profile]);

  // A stale previous-session process can exit without any mode change.
  // Refresh while the warning exists, including if its banner was dismissed.
  useEffect(() => {
    if (hasSnapshot && items.length === 0) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) void runCheck(false);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [runCheck, items.length, hasSnapshot]);

  useEffect(() => {
    const onFocus = () => void runCheck(false);
    window.addEventListener('focus', onFocus);
    return () => window.removeEventListener('focus', onFocus);
  }, [runCheck]);

  if (items.length === 0) {
    if (state && !hasSnapshot) {
      return (
        <p role="status" className="text-[11px] text-[var(--text-secondary)] mb-3">
          {lang === 'ru' ? 'Проверка возможных конфликтующих процессов. Результат ещё не подтверждён.' : 'Checking for conflicting processes. The result is not yet confirmed.'}
        </p>
      );
    }
    return null;
  }
  const sig = conflictSignature(items);
  if (dismissedSig === sig) return null;

  return (
    <div
      role="alert"
      className="surface-card mb-4 px-4 py-3 flex items-start justify-between gap-3"
      style={{ borderColor: 'var(--status-warn)', backgroundColor: 'var(--status-warn-soft)' }}
    >
      <div className="flex items-start gap-2.5 min-w-0 flex-1">
        <AlertTriangle
          className="w-4 h-4 shrink-0 mt-0.5"
          style={{ color: 'var(--status-warn)' }}
          strokeWidth={1.7}
          aria-hidden="true"
        />
        <div className="min-w-0 space-y-1">
          <div className="text-[13px] font-semibold text-[var(--text-primary)]">
            {lang === 'ru'
              ? `Обнаружены конфликтующие программы (${items.length})`
              : `Conflicting software detected (${items.length})`}
          </div>
          <ul className="space-y-1.5 text-[12.5px] text-[var(--text-secondary)]">
            {items.map((it) => {
              const text = formatConflictItem(it, lang);
              const targets = it.targets ?? [];
              return (
                <li key={it.id} className="leading-snug break-words space-y-1">
                  <div>
                    <span className="font-medium text-[var(--text-primary)]">{text.label}:</span>{' '}
                    {text.detail}
                  </div>
                  {targets.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                      {targets.map((target) => {
                        const key = targetKey(target);
                        const isStopping = stoppingKey === key;
                        const isUnverifiedSingbox = ['sing-box', 'sing-box.exe'].includes((target.process ?? target.name).toLowerCase());
                        const canStop = !isUnverifiedSingbox && (target.pid != null || Boolean(target.service));
                        return (
                          <div
                            key={key}
                            title={
                              target.service
                                ? `${lang === 'ru' ? 'Служба' : 'Service'}: ${target.service}`
                                : target.process || undefined
                            }
                            className="inline-flex items-center gap-1.5 rounded-[7px] border border-[var(--border-subtle)] bg-[var(--bg-input)] px-2 py-1 text-[11.5px]"
                          >
                            <span className="font-medium text-[var(--text-primary)]">
                              {target.name}
                            </span>
                            {target.process &&
                            target.process.toLowerCase() !== target.name.toLowerCase() ? (
                              <span className="font-mono text-[11px] text-[var(--text-tertiary)]">
                                {target.process}
                              </span>
                            ) : null}
                            {target.pid != null ? (
                              <span className="font-mono text-[11px] tabular-nums text-[var(--text-secondary)] bg-[var(--bg-hover)] px-1.5 py-0.5 rounded-[4px]">
                                PID {target.pid}
                              </span>
                            ) : target.service ? (
                              <span className="font-mono text-[11px] text-[var(--text-secondary)] bg-[var(--bg-hover)] px-1.5 py-0.5 rounded-[4px]">
                                {target.service}
                              </span>
                            ) : null}
                            {canStop ? (
                              <button
                                type="button"
                                disabled={stoppingKey !== null || checking}
                                onClick={() => void handleStopTarget(target)}
                                className="inline-flex items-center gap-1 rounded-[5px] px-1.5 py-0.5 text-[11px] font-medium text-[var(--status-err)] hover:bg-[var(--status-err-soft)] transition-colors disabled:opacity-50"
                              >
                                {isStopping ? (
                                  <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.8} />
                                ) : (
                                  <Square className="w-2.5 h-2.5 fill-current" strokeWidth={1.8} />
                                )}
                                <span>{lang === 'ru' ? 'Остановить' : 'Stop'}</span>
                              </button>
                            ) : null}
                          </div>
                        );
                      })}
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        </div>
      </div>

      <div className="flex items-center gap-1.5 shrink-0">
        <button
          type="button"
          disabled={checking}
          onClick={() => void runCheck(true)}
          className="btn-secondary !min-h-[30px] !px-2.5 !text-[12px]"
        >
          <RefreshCw
            className={`w-3.5 h-3.5 ${checking ? 'animate-spin' : ''}`}
            strokeWidth={1.6}
            aria-hidden="true"
          />
          <span>{lang === 'ru' ? 'Проверить' : 'Recheck'}</span>
        </button>
        <button
          type="button"
          aria-label={lang === 'ru' ? 'Скрыть предупреждение' : 'Dismiss warning'}
          onClick={() => setDismissedSig(sig)}
          className="p-1.5 rounded-[7px] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors"
        >
          <X className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
