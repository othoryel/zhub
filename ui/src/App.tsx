import { invoke, isTauri } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { Component, useCallback, useEffect, useLayoutEffect, useRef, useState, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, Info, RefreshCw, X, XCircle } from 'lucide-react';
import { EffectsCanvas } from './components/EffectsCanvas';
import { Sidebar } from './components/Sidebar';
import { StartupConflictsBanner } from './components/StartupConflictsBanner';
import { UpdateBubble } from './components/UpdateBubble';
import { ZapretBanner } from './components/ZapretBanner';
import { t } from './i18n';
import { AppsPage } from './pages/AppsPage';
import { HomePage } from './pages/HomePage';
import { ServicesPage } from './pages/ServicesPage';
import { SettingsPage } from './pages/SettingsPage';
import { TelegramPage } from './pages/TelegramPage';
import { VpnPage } from './pages/VpnPage';
import { GamesPage } from './pages/GamesPage';
import { ZapretHubPage } from './pages/ZapretHubPage';
import {
  canGoBackPage,
  canGoForwardPage,
  getPageFromHash,
  initPageHistory,
  isValidPageId,
  useZhubStore,
  type PageId,
} from './store';
import {
  applyAppearanceToDocument,
  BACKGROUND_PRESETS,
  loadAppearance,
  subscribeAppearance,
  type AppearanceSettings,
} from './utils/appearance';

function LoadingSkeleton({ label }: { label: string }) {
  return (
    <div className="space-y-5" aria-busy="true" aria-label={label}>
      {/* Header placeholder */}
      <div className="flex items-center justify-between gap-4">
        <div className="skeleton-block h-7 w-44" />
        <div className="skeleton-block h-9 w-36" />
      </div>

      {/* 2-column Precision Control Deck placeholder */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="skeleton-block lg:col-span-5 h-[312px]" />
        <div className="skeleton-block lg:col-span-7 h-[312px]" />
      </div>

      {/* Secondary quiet strip */}
      <div className="skeleton-block h-[116px]" />
    </div>
  );
}

class AppErrorBoundary extends Component<
  { children: ReactNode },
  { hasError: boolean; message: string }
> {
  state = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error?.message || 'Unexpected error' };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('UI render error:', error, info);
  }

  render() {
    if (!this.state.hasError) return this.props.children;
    const lang = useZhubStore.getState().lang;
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-[var(--bg-canvas)] text-[var(--text-primary)] p-6">
        <div className="surface-card max-w-[440px] w-full p-6 text-center space-y-3">
          <AlertTriangle
            className="w-6 h-6 mx-auto"
            style={{ color: 'var(--status-err)' }}
            strokeWidth={1.6}
            aria-hidden="true"
          />
          <div className="text-[15px] font-semibold">
            {lang === 'ru' ? 'Произошла ошибка интерфейса' : 'Interface error'}
          </div>
          <p className="text-[13px] text-[var(--text-secondary)] break-words">
            {this.state.message}
          </p>
          <button
            type="button"
            className="btn-primary mx-auto"
            onClick={() => window.location.reload()}
          >
            <RefreshCw className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
            <span>{lang === 'ru' ? 'Перезагрузить' : 'Reload'}</span>
          </button>
        </div>
      </div>
    );
  }
}

export function App() {
  const state = useZhubStore((s) => s.state);
  const error = useZhubStore((s) => s.error);
  const lang = useZhubStore((s) => s.lang);
  const activePage = useZhubStore((s) => s.activePage);
  const mainRef = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    if (mainRef.current) mainRef.current.scrollTop = 0;
  }, [activePage]);
  const setPage = useZhubStore((s) => s.setPage);
  const syncPageFromHistory = useZhubStore((s) => s.syncPageFromHistory);
  const toast = useZhubStore((s) => s.toast);
  const init = useZhubStore((s) => s.init);
  const clearToast = useZhubStore((s) => s.clearToast);

  const [initAttempt, setInitAttempt] = useState(0);
  const [configStrategyId, setConfigStrategyId] = useState<string | null>(null);
  const [appearance, setAppearance] = useState<AppearanceSettings>(() => loadAppearance());

  useEffect(() => {
    applyAppearanceToDocument(appearance);
    return subscribeAppearance((next) => {
      setAppearance(next);
      applyAppearanceToDocument(next);
    });
  }, []);

  const handleOpenStrategyConfig = useCallback(
    (strategyId: string) => {
      setConfigStrategyId(strategyId);
      setPage('zapret');
    },
    [setPage],
  );

  const handleConsumedInitialStrategy = useCallback(() => {
    setConfigStrategyId(null);
  }, []);

  useEffect(() => init(), [init, initAttempt]);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  useEffect(() => {
    initPageHistory();

    let fallbackTimer: number | null = null;
    const clearFallback = () => {
      if (fallbackTimer !== null) {
        window.clearTimeout(fallbackTimer);
        fallbackTimer = null;
      }
    };

    const onPopState = (e: PopStateEvent) => {
      clearFallback();
      const histState = e.state as { zhubPage?: unknown; idx?: unknown } | null;
      const statePage = isValidPageId(histState?.zhubPage) ? histState.zhubPage : null;
      const page = statePage ?? getPageFromHash();
      if (page) {
        syncPageFromHistory(page, typeof histState?.idx === 'number' ? histState.idx : undefined);
      }
    };

    const onAuxClick = (e: MouseEvent) => {
      if (e.button === 3 || e.button === 4) {
        e.preventDefault();
      }
    };

    const onMouseUp = (e: MouseEvent) => {
      if (e.button === 3) {
        e.preventDefault();
        clearFallback();
        if (canGoBackPage()) {
          fallbackTimer = window.setTimeout(() => {
            fallbackTimer = null;
            window.history.back();
          }, 40);
        }
      } else if (e.button === 4) {
        e.preventDefault();
        clearFallback();
        if (canGoForwardPage()) {
          fallbackTimer = window.setTimeout(() => {
            fallbackTimer = null;
            window.history.forward();
          }, 40);
        }
      }
    };

    const isEditableTarget = (target: EventTarget | null): boolean => {
      if (!(target instanceof HTMLElement)) return false;
      const tag = target.tagName;
      return tag === 'INPUT' || tag === 'TEXTAREA' || target.isContentEditable;
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'BrowserBack') {
        e.preventDefault();
        if (canGoBackPage()) window.history.back();
        return;
      }
      if (e.key === 'BrowserForward') {
        e.preventDefault();
        if (canGoForwardPage()) window.history.forward();
        return;
      }
      if (e.altKey && !e.ctrlKey && !e.metaKey && !e.shiftKey && !isEditableTarget(e.target)) {
        if (e.key === 'ArrowLeft') {
          e.preventDefault();
          if (canGoBackPage()) window.history.back();
        } else if (e.key === 'ArrowRight') {
          e.preventDefault();
          if (canGoForwardPage()) window.history.forward();
        }
      }
    };

    window.addEventListener('popstate', onPopState);
    window.addEventListener('auxclick', onAuxClick);
    window.addEventListener('mouseup', onMouseUp);
    window.addEventListener('keydown', onKeyDown);

    return () => {
      clearFallback();
      window.removeEventListener('popstate', onPopState);
      window.removeEventListener('auxclick', onAuxClick);
      window.removeEventListener('mouseup', onMouseUp);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [syncPageFromHistory]);

  useEffect(() => {
    if (!isTauri()) return;
    let active = true;
    const navigate = async () => {
      if (!active) return;
      const target = await invoke<string | null>('take_tray_target');
      if (active && isValidPageId(target)) setPage(target);
    };
    const subscription = listen('tray-navigate', () => void navigate());
    void subscription.then(navigate);
    return () => {
      active = false;
      void subscription.then((unlisten) => unlisten());
    };
  }, [setPage]);

  const renderActivePage = (page: PageId) => {
    switch (page) {
      case 'home':
        return <HomePage />;
      case 'services':
        return <ServicesPage />;
      case 'games':
        return <GamesPage />;
      case 'strategies':
      case 'zapret':
        return (
          <ZapretHubPage
            initialStrategyId={configStrategyId}
            onConsumedInitialStrategy={handleConsumedInitialStrategy}
            onOpenStrategyConfig={handleOpenStrategyConfig}
          />
        );
      case 'telegram':
        return <TelegramPage />;
      case 'vpn':
        return <VpnPage />;
      case 'apps':
        return <AppsPage />;
      case 'history':
      case 'settings':
        return <SettingsPage />;
      default:
        return <HomePage />;
    }
  };

  // HomePage already renders <ZapretBanner /> below its page header, and SettingsPage
  // hosts the dedicated Zapret installer & zhub update cards.
  const showTopBanner =
    Boolean(state) && activePage !== 'home' && activePage !== 'settings' && activePage !== 'history';

  const activeBgPreset =
    !appearance.customBgDataUrl && appearance.bgPreset !== 'none'
      ? BACKGROUND_PRESETS.find((p) => p.id === appearance.bgPreset)
      : null;
  const hasCustomBackground = Boolean(appearance.customBgDataUrl || activeBgPreset?.cssBackground);

  return (
    <AppErrorBoundary>
    <div className="relative flex h-screen w-screen overflow-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      {hasCustomBackground && (
        <div className="pointer-events-none fixed inset-0 z-0 overflow-hidden" aria-hidden="true">
          {appearance.customBgDataUrl ? (
            <div
              className="absolute -inset-6 bg-cover bg-center transition-[filter] duration-200"
              style={{
                backgroundImage: `url("${appearance.customBgDataUrl}")`,
                filter: appearance.bgBlur > 0 ? `blur(${appearance.bgBlur}px)` : undefined,
              }}
            />
          ) : activeBgPreset?.cssBackground ? (
            <div
              className="absolute -inset-6 transition-[filter] duration-200"
              style={{
                backgroundImage: activeBgPreset.cssBackground,
                filter: appearance.bgBlur > 0 ? `blur(${appearance.bgBlur}px)` : undefined,
              }}
            />
          ) : null}
          <div
            className="absolute inset-0 transition-opacity duration-200"
            style={{
              backgroundColor: 'var(--bg-canvas)',
              opacity: appearance.customBgDataUrl
                ? appearance.bgDim / 100
                : Math.min(0.6, (appearance.bgDim / 100) * 0.45),
            }}
          />
        </div>
      )}
      <div className="relative z-10 flex h-full w-full min-w-0">
      <Sidebar />
      <UpdateBubble />

      <main
        ref={mainRef}
        className="flex-1 min-w-0 h-full overflow-y-auto custom-scrollbar relative"
        style={hasCustomBackground ? { backgroundImage: 'none' } : undefined}
      >
        <div className="max-w-[1160px] mx-auto px-7 py-6 pb-12">
          {!state ? (
            error ? (
              <div className="surface-card p-6 max-w-[460px] mx-auto mt-16 text-center space-y-3">
                <AlertTriangle
                  className="w-6 h-6 mx-auto"
                  style={{ color: 'var(--status-err)' }}
                  strokeWidth={1.6}
                  aria-hidden="true"
                />
                <div className="text-[15px] font-semibold text-[var(--text-primary)]">
                  {t(lang, 'common.error')}
                </div>
                <p className="text-[13px] text-[var(--text-secondary)] break-words leading-relaxed">
                  {error}
                </p>
                <button
                  type="button"
                  onClick={() => setInitAttempt((attempt) => attempt + 1)}
                  className="btn-primary mx-auto focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
                >
                  <RefreshCw className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
                  <span>{t(lang, 'common.refresh')}</span>
                </button>
              </div>
            ) : (
              <LoadingSkeleton label={t(lang, 'common.loading')} />
            )
          ) : (
            <>
              <StartupConflictsBanner />
              {showTopBanner && <ZapretBanner />}
              {renderActivePage(activePage)}
            </>
          )}
        </div>
      </main>

      <EffectsCanvas />
      </div>

      {/* Toast notification */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 max-w-[380px] flex items-center gap-2.5 pl-3.5 pr-2 py-2.5 rounded-[var(--card-radius)] bg-[var(--bg-elevated)]"
          style={{
            boxShadow: 'var(--popover-shadow)',
          }}
        >
          {toast.kind === 'ok' ? (
            <CheckCircle2
              className="w-4 h-4 shrink-0"
              style={{ color: 'var(--status-ok)' }}
              strokeWidth={1.6}
              aria-hidden="true"
            />
          ) : toast.kind === 'error' ? (
            <XCircle
              className="w-4 h-4 shrink-0"
              style={{ color: 'var(--status-err)' }}
              strokeWidth={1.6}
              aria-hidden="true"
            />
          ) : (
            <Info
              className="w-4 h-4 shrink-0 text-[var(--accent)]"
              strokeWidth={1.6}
              aria-hidden="true"
            />
          )}

          <span className="text-[13px] font-medium text-[var(--text-primary)] leading-snug break-words">
            {toast.text}
          </span>

          <button
            type="button"
            onClick={clearToast}
            aria-label={t(lang, 'common.close')}
            className="p-1 rounded-[6px] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] shrink-0 ml-1 transition-colors duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
          >
            <X className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
    </AppErrorBoundary>
  );
}
