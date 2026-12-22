import {
  AppWindow,
  Clock,
  FlaskConical,
  Gamepad2,
  Globe,
  Home,
  Layers,
  Send,
  Settings,
  Shield,
  SlidersHorizontal,
} from 'lucide-react';
import { t, type ResolvedLang } from '../i18n';
import { useZhubStore, type PageId } from '../store';

interface NavItem {
  id: PageId;
  icon: typeof Home;
  labelKey: string;
  advanced?: boolean;
}

interface NavSection {
  id: 'primary' | 'routing' | 'system';
  items: NavItem[];
}

const SECTION_LABELS: Record<ResolvedLang, Record<NavSection['id'], string>> = {
  ru: {
    primary: 'Обзор',
    routing: 'Маршрутизация',
    system: 'Система',
  },
  en: {
    primary: 'Overview',
    routing: 'Routing',
    system: 'System',
  },
};

const NAV_SECTIONS: NavSection[] = [
  {
    id: 'primary',
    items: [
      { id: 'home', icon: Home, labelKey: 'nav.home' },
      { id: 'services', icon: Globe, labelKey: 'nav.services' },
      { id: 'strategies', icon: Layers, labelKey: 'nav.strategies' },
      { id: 'games', icon: Gamepad2, labelKey: 'nav.games' },
    ],
  },
  {
    id: 'routing',
    items: [
      { id: 'zapret', icon: SlidersHorizontal, labelKey: 'nav.zapret', advanced: true },
      { id: 'telegram', icon: Send, labelKey: 'nav.telegram' },
      { id: 'vpn', icon: Shield, labelKey: 'nav.vpn' },
      { id: 'apps', icon: AppWindow, labelKey: 'nav.apps' },
    ],
  },
  {
    id: 'system',
    items: [
      { id: 'history', icon: Clock, labelKey: 'nav.history', advanced: true },
      { id: 'settings', icon: Settings, labelKey: 'nav.settings' },
    ],
  },
];

export function Sidebar() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const activePage = useZhubStore((s) => s.activePage);
  const setPage = useZhubStore((s) => s.setPage);

  const mode = state?.mode ?? 'off';
  const missingZapret = state ? !state.zapret_install.installed : false;
  const experimentalGamesTitle =
    lang === 'ru'
      ? 'Экспериментальные настройки'
      : 'Experimental settings';
  const hasUpdate = Boolean(
    state?.updates.zhub_update_available ||
      (state?.zapret_engine === 'zapret2'
        ? state?.updates.zapret2_update_available
        : state?.updates.zapret_update_available),
  );
  const platformLabel =
    state?.platform === 'linux' ? state.distro_pretty || 'Linux' : 'Windows';

  const modeDotColor =
    mode === 'zapret'
      ? 'var(--status-ok)'
      : mode === 'vpn' || mode === 'combined'
        ? 'var(--accent)'
        : 'var(--text-muted)';

  const modeLabel =
    mode === 'zapret'
      ? state?.zapret_engine === 'zapret2'
        ? 'Zapret 2'
        : 'Zapret 1'
      : mode === 'combined' ? t(lang, 'mode.combined')
      : mode === 'vpn'
        ? t(lang, 'mode.vpn')
        : t(lang, 'mode.off');

  const modeStateLabel =
    mode === 'off' ? '—' : t(lang, 'common.active');

  return (
    <aside className="w-[var(--sidebar-width)] shrink-0 h-full flex flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] select-none">
      {/* Brand header — flat monogram directly on the rail */}
      <div className="px-4 pt-5 pb-3.5 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <svg
            width="18"
            height="18"
            viewBox="0 0 24 24"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
            aria-hidden="true"
            className="shrink-0"
          >
            <path
              d="M4.5 6.5H19.5L5.5 17.5H19.5"
              stroke="var(--text-primary)"
              strokeWidth="2.1"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <circle cx="19.5" cy="6.5" r="2" fill="var(--accent)" />
          </svg>
          <span className="text-[15px] font-semibold tracking-[-0.015em] leading-none text-[var(--text-primary)]">
            zhub
          </span>
        </div>
        <span className="font-mono text-[11px] leading-none text-[var(--text-tertiary)] tabular-nums shrink-0">
          {platformLabel}
        </span>
      </div>

      {/* Compact live mode status indicator */}
      <div className="px-3 pb-2">
        <div className="flex items-center justify-between gap-2 px-2.5 h-8 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-card)] shadow-[var(--specular-top)]">
          <span className="flex items-center gap-2 min-w-0">
            <span
              className="w-1.5 h-1.5 rounded-full shrink-0"
              style={{ backgroundColor: modeDotColor }}
              aria-hidden="true"
            />
            <span className="text-[12.5px] font-medium text-[var(--text-primary)] truncate">
              {modeLabel}
            </span>
          </span>
          <span className="font-mono text-[11px] leading-none text-[var(--text-tertiary)] tabular-nums shrink-0">
            {modeStateLabel}
          </span>
        </div>
      </div>

      {/* Grouped navigation */}
      <nav
        aria-label="Navigation"
        className="flex-1 overflow-y-auto custom-scrollbar px-3 pb-3"
      >
        {NAV_SECTIONS.map((section, sectionIndex) => {
          const items = section.items;
          if (items.length === 0) return null;

          return (
            <div key={section.id} className={sectionIndex === 0 ? 'mt-3' : ''}>
              <div
                className={`px-2.5 text-[11.5px] font-medium text-[var(--text-muted)] ${
                  sectionIndex === 0 ? 'mb-1.5' : 'mt-5 mb-1.5'
                }`}
              >
                {SECTION_LABELS[lang][section.id]}
              </div>
              <div className="space-y-0.5">
                {items.map((item) => {
                  const Icon = item.icon;
                  const active = activePage === item.id;
                  const showWarnDot = item.id === 'zapret' && missingZapret;
                  const showUpdateDot = item.id === 'settings' && hasUpdate;
                  const showTgLiveDot = item.id === 'telegram' && Boolean(state?.tg_proxy?.running);
                  const showExpIcon = item.id === 'games';

                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setPage(item.id)}
                      aria-current={active ? 'page' : undefined}
                      style={
                        active
                          ? {
                              backgroundImage:
                                'linear-gradient(90deg, color-mix(in srgb, var(--accent) 11%, transparent) 0%, transparent 62%)',
                              boxShadow: 'var(--nav-active-shadow)',
                            }
                          : undefined
                      }
                      className={`relative overflow-hidden w-full h-9 flex items-center justify-between gap-2 px-2.5 rounded-[var(--control-radius)] border text-[13.5px] font-medium leading-[1.45] transition-[background-color,border-color,color,box-shadow] duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] ${
                        active
                          ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] border-[var(--border-card)]'
                          : 'bg-transparent text-[var(--text-secondary)] border-transparent hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                      }`}
                    >
                      {active && (
                        <span
                          className="pointer-events-none absolute left-0 top-[7px] bottom-[7px] w-[2.5px] rounded-r-full bg-[var(--accent)]"
                          aria-hidden="true"
                        />
                      )}
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Icon
                          className={`w-4 h-4 shrink-0 ${
                            active ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'
                          }`}
                          strokeWidth={1.6}
                          aria-hidden="true"
                        />
                        <span title={t(lang, item.labelKey)} className="truncate py-0.5 leading-[1.45]">{t(lang, item.labelKey)}</span>
                      </span>
                      {showWarnDot && (
                        <>
                          <span
                            className="w-1.5 h-1.5 rounded-full shrink-0"
                            style={{ backgroundColor: 'var(--status-warn)' }}
                            aria-hidden="true"
                          />
                          <span className="sr-only">
                            {t(lang, 'banner.zapretMissingTitle')}
                          </span>
                        </>
                      )}
                      {!showWarnDot && showUpdateDot && (
                        <>
                          <span
                            className="w-1.5 h-1.5 rounded-full shrink-0"
                            style={{ backgroundColor: 'var(--accent)' }}
                            aria-hidden="true"
                          />
                          <span className="sr-only">
                            {t(lang, 'settings.updateAvailable')}
                          </span>
                        </>
                      )}
                      {!showWarnDot && !showUpdateDot && showTgLiveDot && (
                        <>
                          <span
                            className="w-1.5 h-1.5 rounded-full shrink-0"
                            style={{ backgroundColor: 'var(--status-ok)' }}
                            aria-hidden="true"
                          />
                          <span className="sr-only">{t(lang, 'common.active')}</span>
                        </>
                      )}
                      {showExpIcon && (
                        <span
                          className="inline-flex items-center shrink-0 text-[var(--status-warn)]"
                          title={experimentalGamesTitle}
                        >
                          <FlaskConical className="w-3.5 h-3.5" strokeWidth={1.7} aria-hidden="true" />
                          <span className="sr-only">{experimentalGamesTitle}</span>
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}

      </nav>

      {/* Quiet version + detected OS accent footer */}
      <div className="px-4 py-2.5 border-t border-[var(--border-subtle)] flex items-center justify-between gap-2">
        <span className="text-[11.5px] font-mono tabular-nums text-[var(--text-tertiary)] shrink-0">
          v{state?.version ?? '1.1.3'}
        </span>
        {state?.detected_theme && (
          <span
            className="inline-flex items-center gap-1.5 text-[11.5px] text-[var(--text-tertiary)] min-w-0 max-w-[132px]"
            title={
              state.detected_theme.source === 'preset'
                ? state.detected_theme.accent
                : state.detected_theme.source_label
            }
          >
            <span
              className="w-2 h-2 rounded-[2px] shrink-0"
              style={{ backgroundColor: state.detected_theme.accent }}
              aria-hidden="true"
            />
            {state.detected_theme.source !== 'preset' && (
              <span className="truncate">{state.detected_theme.source_label}</span>
            )}
          </span>
        )}
      </div>
    </aside>
  );
}
