import { FlaskConical } from 'lucide-react';
import { t } from '../i18n';
import { useZhubStore } from '../store';
import { GameFixesPanel } from '../components/GameFixesPanel';

export function GamesPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);

  if (!state) return null;

  const zapret2Active = state.zapret_active && state.zapret_engine === 'zapret2';
  const expLabel =
    lang === 'ru'
      ? 'Экспериментальные настройки'
      : 'Experimental settings';
  const engineHint =
    lang === 'ru'
      ? zapret2Active
        ? 'Zapret 2 активен — все переключатели применяются сразу.'
        : 'Работает при включённом Zapret 2 — настройки сохраняются заранее.'
      : zapret2Active
          ? 'Zapret 2 is active — switches apply immediately.'
          : 'Applies when Zapret 2 is enabled — settings are saved ahead of time.';

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-[20px] font-medium tracking-[-0.02em] text-[var(--text-primary)] leading-tight">
              {t(lang, 'games.pageTitle')}
            </h1>
            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--tag-radius)] border border-[var(--status-warn)]/35 bg-[var(--status-warn-soft)]/50 text-[var(--status-warn)] text-[11.5px] font-medium">
              <FlaskConical className="w-3.5 h-3.5 shrink-0" strokeWidth={1.7} />
              <span>{expLabel}</span>
            </span>
          </div>
          <p className="text-[13px] text-[var(--text-secondary)] leading-snug">
            {t(lang, 'games.pageSubtitle')}
          </p>
        </div>

        <span className="inline-flex items-center gap-1.5 text-[12px] text-[var(--text-tertiary)] pt-1 shrink-0">
          <span
            className="w-1.5 h-1.5 rounded-full shrink-0"
            style={{
              backgroundColor: zapret2Active ? 'var(--status-ok)' : 'var(--text-muted)',
            }}
          />
          <span>{engineHint}</span>
        </span>
      </header>

      <GameFixesPanel />
    </div>
  );
}
