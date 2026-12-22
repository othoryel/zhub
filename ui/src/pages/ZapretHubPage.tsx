import { FlaskConical, Layers, SlidersHorizontal } from 'lucide-react';
import { PageHeader, StatusBadge, Tabs, type TabItem } from '../components/ui';
import { useZhubStore, type ZapretTabId } from '../store';
import { GamesPage } from './GamesPage';
import { StrategiesPage } from './StrategiesPage';
import { ZapretConfigPage } from './ZapretConfigPage';

export interface ZapretHubPageProps {
  initialStrategyId?: string | null;
  onConsumedInitialStrategy?: () => void;
  onOpenStrategyConfig?: (strategyId: string) => void;
}

export function ZapretHubPage({
  initialStrategyId,
  onConsumedInitialStrategy,
  onOpenStrategyConfig,
}: ZapretHubPageProps) {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const zapretTab = useZhubStore((s) => s.zapretTab);
  const setZapretTab = useZhubStore((s) => s.setZapretTab);
  const ru = lang === 'ru';

  if (!state) return null;

  const isV2 = state.zapret_engine === 'zapret2';
  const engineLabel = isV2 ? 'Zapret 2' : 'Zapret 1';

  const tabs: TabItem<ZapretTabId>[] = [
    {
      id: 'strategies',
      label: ru ? 'Стратегии' : 'Strategies',
      icon: Layers,
      count: state.strategies.length,
    },
    {
      id: 'fixes',
      label: ru ? 'Фиксы' : 'Fixes',
      icon: FlaskConical,
      badge: (
        <span className="px-1.5 py-0.5 rounded-[var(--tag-radius)] bg-[var(--status-warn-soft)] text-[var(--status-warn)] text-[10.5px] font-medium leading-none">
          Beta
        </span>
      ),
    },
    {
      id: 'config',
      label: ru ? 'Конфигуратор' : 'Configurator',
      icon: SlidersHorizontal,
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Zapret"
        subtitle={
          ru
            ? 'Подбор рабочих стратегий, точечные фиксы для игр и сервисов и ручная настройка параметров.'
            : 'Find working bypass strategies, toggle service fixes, and fine-tune Zapret parameters.'
        }
        badge={
          <StatusBadge
            tone={state.zapret_active ? 'ok' : state.zapret_install.installed ? 'muted' : 'warn'}
            dot
            label={
              state.zapret_active
                ? `${engineLabel} · ${ru ? 'активен' : 'active'}`
                : state.zapret_install.installed
                  ? `${engineLabel} · ${ru ? 'выключен' : 'off'}`
                  : `${engineLabel} · ${ru ? 'не установлен' : 'missing'}`
            }
          />
        }
      />

      <Tabs
        items={tabs}
        value={zapretTab}
        onChange={setZapretTab}
        ariaLabel="Zapret"
        variant="underline"
      />

      <div>
        {zapretTab === 'strategies' ? (
          <StrategiesPage embedded onOpenConfig={onOpenStrategyConfig} />
        ) : zapretTab === 'fixes' ? (
          <GamesPage embedded />
        ) : (
          <ZapretConfigPage
            embedded
            initialStrategyId={initialStrategyId}
            onConsumedInitialStrategy={onConsumedInitialStrategy}
          />
        )}
      </div>
    </div>
  );
}
