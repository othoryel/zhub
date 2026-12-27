import { useEffect, useRef, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { api } from '../../api';
import { t, type ResolvedLang } from '../../i18n';
import { useZhubStore } from '../../store';
import type { DiscordRpcConfig, DiscordRpcStatus } from '../../types';
import { Switch } from '../ui';

interface DiscordRpcSectionProps {
  lang: ResolvedLang;
  active: boolean;
}

export function DiscordRpcSection({ lang, active }: DiscordRpcSectionProps) {
  const ru = lang === 'ru';
  const mode = useZhubStore((s) => s.state?.mode);
  const activeStrategy = useZhubStore((s) => s.state?.active_strategy);
  const activeProfile = useZhubStore((s) => s.state?.active_profile);
  const tgRunning = useZhubStore((s) => s.state?.tg_proxy.running);
  const windowPaused = useZhubStore((s) => s.windowPaused);
  const showToast = useZhubStore((s) => s.showToast);

  const [rpcStatus, setRpcStatus] = useState<DiscordRpcStatus | null>(null);
  const [rpcSaving, setRpcSaving] = useState(false);
  const reqIdRef = useRef(0);
  const savingRef = useRef(false);

  useEffect(() => {
    if (!active || windowPaused) return;
    let alive = true;
    let inFlight = false;
    const loadRpc = async () => {
      if (inFlight || savingRef.current || (typeof document !== 'undefined' && document.hidden)) return;
      inFlight = true;
      const reqId = ++reqIdRef.current;
      try {
        const st = await api.discordRpcStatus();
        if (!alive || reqId !== reqIdRef.current) return;
        setRpcStatus(st);
      } catch {
        // ignore if backend does not support discord_rpc yet
      } finally {
        inFlight = false;
      }
    };
    void loadRpc();
    const timer = window.setInterval(() => {
      void loadRpc();
    }, 3500);
    const onVisibility = () => {
      if (!document.hidden) void loadRpc();
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      alive = false;
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [active, windowPaused, mode, activeStrategy, activeProfile, tgRunning]);

  const saveRpc = async (patch: Partial<DiscordRpcConfig>) => {
    if (!rpcStatus) return;
    const next: DiscordRpcConfig = {
      ...rpcStatus.config,
      ...patch,
    };
    const reqId = ++reqIdRef.current;
    savingRef.current = true;
    setRpcSaving(true);
    try {
      const updated = await api.discordRpcUpdate(next);
      if (reqId === reqIdRef.current) {
        setRpcStatus(updated);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
      try {
        const latest = await api.discordRpcStatus();
        if (reqId === reqIdRef.current) {
          setRpcStatus(latest);
        }
      } catch {
        // ignore secondary status fetch error
      }
    } finally {
      savingRef.current = false;
      setRpcSaving(false);
    }
  };

  const controlsDisabled = rpcSaving || !rpcStatus;

  return (
    <section data-snow-surface="true" className="surface-card overflow-hidden">
      <div className="px-5 py-3.5 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 text-[14px] font-medium text-[var(--text-primary)] min-w-0">
          <span className="w-7 h-7 rounded-[8px] bg-[#5865F2]/15 text-[#7289da] flex items-center justify-center shrink-0">
            <svg viewBox="0 0 24 24" className="w-4 h-4 fill-current" aria-hidden="true">
              <path d="M20.317 4.37a19.791 19.791 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028c.462-.63.874-1.295 1.226-1.994.021-.041.001-.09-.041-.106a13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.028zM8.02 15.33c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.956-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.956 2.418-2.157 2.418zm7.975 0c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418z" />
            </svg>
          </span>
          <div className="min-w-0">
            <div className="leading-tight">Discord RPC</div>
            <div className="text-[11.5px] font-normal text-[var(--text-tertiary)] mt-0.5">
              {ru
                ? 'Показывает статус Zapret 2, VPN и TG Proxy в профиле Discord'
                : 'Show live Zapret 2, VPN and TG Proxy status in your Discord profile'}
            </div>
          </div>
        </div>

        <span
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium border shrink-0 ${
            rpcStatus?.connected && !rpcStatus.last_error
              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25'
              : rpcStatus?.config.enabled
                ? 'bg-amber-500/10 text-amber-400 border-amber-500/25'
                : 'bg-[var(--bg-input)] text-[var(--text-tertiary)] border-[var(--border-subtle)]'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full ${
              rpcStatus?.connected && !rpcStatus.last_error
                ? 'bg-emerald-400'
                : rpcStatus?.config.enabled
                  ? 'bg-amber-400 animate-pulse'
                  : 'bg-[var(--text-tertiary)]'
            }`}
          />
          {rpcStatus?.connected && !rpcStatus.last_error
            ? ru ? 'Подключён' : 'Connected'
            : rpcStatus?.connected && rpcStatus.last_error
              ? ru ? 'Ошибка публикации' : 'Publish error'
              : rpcStatus?.config.enabled
                ? ru ? 'Ожидание Discord' : 'Waiting for Discord'
                : ru ? 'Выключен' : 'Off'}
        </span>
      </div>

      {/* Enable toggle */}
      <div className="px-5 py-3.5 border-t border-[var(--border-subtle)] flex items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="text-[13px] font-medium text-[var(--text-primary)]">
            {ru ? 'Включить Discord RPC' : 'Enable Discord RPC'}
          </div>
          <div className="text-[11.5px] text-[var(--text-tertiary)] mt-0.5">
            {ru
              ? 'Автоматически подключается к локальному клиенту Discord и обновляет статус.'
              : 'Automatically connects to your local Discord client and syncs status.'}
          </div>
        </div>
        <Switch
          checked={Boolean(rpcStatus?.config.enabled)}
          disabled={controlsDisabled}
          onChange={(checked) => {
            void saveRpc({ enabled: checked });
          }}
          ariaLabel="Discord RPC"
        />
      </div>

      {rpcStatus?.last_error && (
        <div className="px-5 py-3 border-t border-[var(--border-subtle)]">
          <div className="px-3 py-2 rounded-[9px] border border-amber-500/25 bg-amber-500/10 text-[11.5px] text-amber-300 flex items-start gap-2">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
            <span className="break-words">{rpcStatus.last_error}</span>
          </div>
        </div>
      )}

      {/* Display / Privacy Toggles */}
      <div className="px-5 py-3.5 border-t border-[var(--border-subtle)] space-y-3">
        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
              {ru ? 'Показывать статус подключения' : 'Show connection status'}
            </div>
            <div className="text-[11px] text-[var(--text-tertiary)]">
              {ru ? 'Одна настройка для VPN, Zapret и Telegram. Выключите, чтобы оставить только ZHub и описание.' : 'One setting for VPN, Zapret, and Telegram. Turn it off to keep only ZHub and its description.'}
            </div>
          </div>
          <Switch
            checked={rpcStatus?.config.show_connection_status ?? true}
            disabled={controlsDisabled}
            onChange={(checked) => void saveRpc({ show_connection_status: checked })}
            ariaLabel={ru ? 'Показывать статус подключения' : 'Show connection status'}
          />
        </div>

        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
              {ru ? 'Показывать стратегию Zapret' : 'Show Zapret strategy'}
            </div>
            <div className="text-[11px] text-[var(--text-tertiary)]">
              {ru ? 'Название активной стратегии в статусе' : 'Active strategy name in status line'}
            </div>
          </div>
          <Switch
            checked={rpcStatus?.config.show_strategy ?? false}
            disabled={controlsDisabled}
            onChange={(checked) => void saveRpc({ show_strategy: checked })}
            ariaLabel={ru ? 'Показывать стратегию Zapret' : 'Show Zapret strategy'}
          />
        </div>

        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
              {ru ? 'Показывать профиль VPN' : 'Show VPN profile'}
            </div>
            <div className="text-[11px] text-[var(--text-tertiary)]">
              {ru
                ? 'Имя активного VPN-профиля (может содержать адрес сервера)'
                : 'Active VPN profile name (may contain server host)'}
            </div>
          </div>
          <Switch
            checked={rpcStatus?.config.show_vpn ?? false}
            disabled={controlsDisabled}
            onChange={(checked) => void saveRpc({ show_vpn: checked })}
            ariaLabel={ru ? 'Показывать профиль VPN' : 'Show VPN profile'}
          />
        </div>

        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
              {ru ? 'Показывать таймер сессии' : 'Show elapsed timer'}
            </div>
            <div className="text-[11px] text-[var(--text-tertiary)]">
              {ru ? 'Время работы текущего режима' : 'Elapsed time in current mode'}
            </div>
          </div>
          <Switch
            checked={rpcStatus?.config.show_timer ?? true}
            disabled={controlsDisabled}
            onChange={(checked) => void saveRpc({ show_timer: checked })}
            ariaLabel={ru ? 'Показывать таймер сессии' : 'Show elapsed timer'}
          />
        </div>
      </div>

      {/* Live Activity Preview */}
      {rpcStatus && (
        <div className="px-5 py-3.5 border-t border-[var(--border-subtle)] bg-[var(--bg-input)]/45">
          <div className="text-[10.5px] uppercase tracking-wider font-semibold text-[var(--text-tertiary)] mb-2">
            {ru ? 'Предпросмотр в Discord' : 'Discord preview'}
          </div>
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-[10px] bg-gradient-to-br from-[#5865F2] to-[var(--accent)] flex items-center justify-center text-white font-bold text-[14px] shrink-0 shadow-sm">
              ZH
            </div>
            <div className="min-w-0">
              <div className="text-[13px] font-semibold text-[var(--text-primary)] leading-tight">
                ZHub
              </div>
              <div className="text-[12px] text-[var(--text-secondary)] truncate mt-0.5">
                {rpcStatus.details}
              </div>
              <div className="text-[11.5px] text-[var(--text-tertiary)] truncate">
                {rpcStatus.state_line}
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
