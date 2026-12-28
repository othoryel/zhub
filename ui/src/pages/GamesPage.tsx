import { GameFixesPanel } from '../components/GameFixesPanel';
import { PageHeader, StatusBadge } from '../components/ui';
import { t } from '../i18n';
import { useZhubStore } from '../store';

export function GamesPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);

  if (!state) return null;

  return (
    <div className="space-y-4">
      <PageHeader
        title={t(lang, 'games.pageTitle')}
        subtitle={t(lang, 'games.pageSubtitle')}
        badge={<StatusBadge tone="warn" label="Beta" />}
      />
      <GameFixesPanel />
    </div>
  );
}
