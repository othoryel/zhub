import { Shield } from 'lucide-react';
import { t } from '../i18n';
import { useZhubStore } from '../store';
import { acceptsCombined } from '../utils/routing';
import { Select } from './Select';
import { StatusBadge, Switch } from './ui';

export function StartupOptions() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const ru = lang === 'ru';
  const update = useZhubStore((s) => s.updateSettings);
  if (!state) return null;

  const vpn = state.startup_vpn_profile || '';
  const zapret = state.zapret_on_boot ?? true;
  const preferredProfiles = state.profiles.filter((p) => !zapret || acceptsCombined(p.kind, p.native_only));
  // Retain an existing incompatible selection in the UI for explicit review.
  const selected = state.profiles.find((p) => p.id === vpn);
  const profiles = state.profiles.filter((p) => !zapret || acceptsCombined(p.kind, p.native_only) || p.id === vpn);
  const canCombine = !vpn || state.profiles.some((p) => p.id === vpn && acceptsCombined(p.kind, p.native_only));
  const preferred = preferredProfiles.find((p) => p.id === state.active_profile) ?? preferredProfiles[0];
  const mode = zapret ? (vpn ? 'Zapret + VPN' : 'Zapret') : vpn ? 'VPN' : ru ? 'Выключен' : 'Off';

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Shield size={16} className="text-[var(--accent)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
          <h3 className="text-[13.5px] font-medium text-[var(--text-primary)]">
            {ru ? 'Что запускать автоматически' : 'Auto-start components'}
          </h3>
        </div>
        <StatusBadge tone={zapret || vpn ? 'accent' : 'muted'} label={<span className="font-mono">{mode}</span>} />
      </div>

      <div className="space-y-2.5">
        <div className="flex items-center justify-between gap-3 py-1">
          <div className="min-w-0">
            <div className="text-[13px] font-medium text-[var(--text-primary)]">Zapret</div>
            <div className="text-[12px] text-[var(--text-tertiary)]">
              {ru
                ? 'Запускать обход блокировок автоматически при старте.'
                : 'Start bypass automatically on launch.'}
            </div>
          </div>
          <Switch
            checked={zapret}
            disabled={!zapret && !canCombine}
            ariaLabel={ru ? 'Автозапуск Zapret' : 'Start Zapret automatically'}
            onChange={(next) => void update({ zapret_on_boot: next })}
          />
        </div>

        <div className="flex items-center justify-between gap-3 py-1">
          <div className="min-w-0">
            <div className="text-[13px] font-medium text-[var(--text-primary)]">VPN</div>
            <div className="text-[12px] text-[var(--text-tertiary)]">
              {ru
                ? 'Подключать выбранный сервер. Вместе с Zapret включится совместный режим.'
                : 'Connect the chosen server. Enable both for combined mode.'}
            </div>
          </div>
          <Switch
            checked={Boolean(vpn)}
            disabled={!vpn && !preferred}
            ariaLabel={ru ? 'Автозапуск VPN' : 'Start VPN automatically'}
            onChange={(next) => void update({ startup_vpn_profile: next && preferred ? preferred.id : '' })}
          />
        </div>
      </div>

      {Boolean(vpn) ? (
        <div className="max-w-sm">
          <Select
            value={selected?.id ?? ''}
            options={profiles.map((p) => ({
              value: p.id,
              label: p.name,
              description: p.kind,
            }))}
            placeholder={ru ? 'Выберите профиль VPN' : 'Choose a VPN profile'}
            ariaLabel={ru ? 'Профиль для автозапуска' : 'Startup profile'}
            onChange={(id) => void update({ startup_vpn_profile: id })}
          />
        </div>
      ) : null}

      <p className="text-[12px] text-[var(--text-tertiary)] leading-relaxed">
        {state.platform === 'windows'
          ? ru
            ? 'Срабатывает при открытии ZHub.'
            : 'Runs when ZHub opens.'
          : ru
            ? 'Срабатывает при запуске службы ZHub.'
            : 'Runs when the ZHub service starts.'}
      </p>

      {(vpn && !selected) || !profiles.length || !canCombine ? (
        <p className="text-[12px] text-[var(--status-warn)] leading-relaxed">
          {!state.profiles.length
            ? ru
              ? 'Для VPN сначала добавьте профиль в разделе VPN.'
              : 'Add a VPN profile first.'
            : vpn && !selected
              ? ru
                ? 'Выберите доступный профиль VPN.'
                : 'Choose an available VPN profile.'
              : t(ru ? 'ru' : 'en', 'combined.profileHelp')}
        </p>
      ) : null}
    </div>
  );
}
