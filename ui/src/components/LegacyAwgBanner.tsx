import { useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { Loader2, Sparkles, Trash2, X } from 'lucide-react';
import { useZhubStore } from '../store';
import type { AppState } from '../types';

const DISMISS_KEY = 'zhub:dismissedLegacyAwgBanner';

export function LegacyAwgBanner() {
  const state = useZhubStore((s) => s.state);
  const ru = useZhubStore((s) => s.lang) === 'ru';
  const showToast = useZhubStore((s) => s.showToast);
  const [removing, setRemoving] = useState(false);
  const [dismissed, setDismissed] = useState(() => {
    try {
      return localStorage.getItem(DISMISS_KEY) === '1';
    } catch {
      return false;
    }
  });

  if (
    dismissed ||
    !state ||
    state.platform !== 'windows' ||
    !state.capabilities.amneziawg_found ||
    !state.capabilities.singbox_found
  ) {
    return null;
  }

  const handleDismiss = () => {
    setDismissed(true);
    try {
      localStorage.setItem(DISMISS_KEY, '1');
    } catch {
      // ignore storage errors
    }
  };

  const handleUninstall = async () => {
    if (removing || !isTauri()) return;
    setRemoving(true);
    try {
      const next = await invoke<AppState>('uninstall_amneziawg');
      useZhubStore.getState().applyState(next);
      showToast(
        ru ? 'Клиент AmneziaWG удалён' : 'AmneziaWG client uninstalled',
        'ok',
      );
    } catch (err) {
      showToast(String(err), 'error');
    } finally {
      setRemoving(false);
    }
  };

  return (
    <div
      role="status"
      className="surface-card mb-4 px-4 py-3 flex flex-wrap items-center justify-between gap-3"
      style={{ borderColor: 'var(--border-strong)' }}
    >
      <div className="flex items-start gap-2.5 min-w-0 flex-1">
        <Sparkles
          className="w-4 h-4 shrink-0 mt-0.5 text-[var(--accent)]"
          strokeWidth={1.7}
          aria-hidden="true"
        />
        <div className="min-w-0 space-y-0.5">
          <div className="text-[13px] font-semibold text-[var(--text-primary)]">
            {ru
              ? 'Отдельный AmneziaWG больше не нужен'
              : 'Standalone AmneziaWG is no longer required'}
          </div>
          <p className="text-[12.5px] text-[var(--text-secondary)] leading-snug">
            {ru
              ? 'Теперь ZHub запускает AmneziaWG 1.0–3.x напрямую через встроенный sing-box-lx — отдельный клиент можно безопасно удалить.'
              : 'ZHub now runs AmneziaWG 1.0–3.x natively via built-in sing-box-lx, so the standalone client can be safely removed.'}
          </p>
        </div>
      </div>

      <div className="flex items-center gap-1.5 shrink-0">
        <button
          type="button"
          disabled={removing}
          onClick={() => void handleUninstall()}
          className="btn-secondary !min-h-[30px] !px-2.5 !text-[12px] text-[var(--status-err)]"
        >
          {removing ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.7} aria-hidden="true" />
          ) : (
            <Trash2 className="w-3.5 h-3.5" strokeWidth={1.7} aria-hidden="true" />
          )}
          <span>
            {removing
              ? ru ? 'Удаление…' : 'Removing…'
              : ru ? 'Удалить AmneziaWG' : 'Uninstall AmneziaWG'}
          </span>
        </button>
        <button
          type="button"
          disabled={removing}
          aria-label={ru ? 'Скрыть подсказку' : 'Dismiss notice'}
          onClick={handleDismiss}
          className="p-1.5 rounded-[7px] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors"
        >
          <X className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
