import { Layers, SlidersHorizontal } from 'lucide-react';
import { PageHeader, StatusBadge, Tabs, type TabItem } from '../components/ui';
import { useZhubStore, type ZapretTabId } from '../store';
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
            ? 'Подбор стратегий и ручная настройка Zapret.'
            : 'Find working strategies and fine-tune Zapret settings.'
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
