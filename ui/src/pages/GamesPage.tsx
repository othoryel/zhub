import { FlaskConical } from 'lucide-react';
import { GameFixesPanel } from '../components/GameFixesPanel';
import { PageHeader, StatusBadge } from '../components/ui';
import { t } from '../i18n';
import { useZhubStore } from '../store';

export interface GamesPageProps {
  embedded?: boolean;
}

export function GamesPage({ embedded = false }: GamesPageProps = {}) {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);

  if (!state) return null;

  const ru = lang === 'ru';
  const zapret2Active = state.zapret_active && state.zapret_engine === 'zapret2';
  const expLabel = ru ? 'Экспериментальные настройки' : 'Experimental settings';
  const engineHint = ru
    ? zapret2Active
      ? 'Zapret 2 активен — изменения применяются сразу.'
      : 'Работает в Zapret 2 — настройки сохраняются заранее.'
    : zapret2Active
      ? 'Zapret 2 is active — switches apply immediately.'
      : 'Applies in Zapret 2 — settings are saved ahead of time.';

  return (
    <div className="space-y-4">
      {embedded ? (
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <StatusBadge
              tone="warn"
              label={
                <span className="inline-flex items-center gap-1.5">
                  <FlaskConical className="w-3.5 h-3.5 shrink-0" strokeWidth={1.7} aria-hidden="true" />
                  <span>{expLabel}</span>
                </span>
              }
            />
            <span className="text-[12.5px] text-[var(--text-secondary)]">
              {t(lang, 'games.pageSubtitle')}
            </span>
          </div>
          <StatusBadge tone={zapret2Active ? 'ok' : 'muted'} dot label={engineHint} />
        </div>
      ) : (
        <PageHeader
          title={t(lang, 'games.pageTitle')}
          subtitle={t(lang, 'games.pageSubtitle')}
          badge={
            <StatusBadge
              tone="warn"
              label={
                <span className="inline-flex items-center gap-1.5">
                  <FlaskConical className="w-3.5 h-3.5 shrink-0" strokeWidth={1.7} aria-hidden="true" />
                  <span>{expLabel}</span>
                </span>
              }
            />
          }
          meta={<StatusBadge tone={zapret2Active ? 'ok' : 'muted'} dot label={engineHint} />}
        />
      )}

      <GameFixesPanel />
    </div>
  );
}
