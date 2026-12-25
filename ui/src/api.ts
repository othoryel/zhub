import { isTauri } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { openUrl } from '@tauri-apps/plugin-opener';
import type { AppState, DownloadProgress, ScanProgress } from './types';
import { coreApi } from './api/coreApi';
import { vpnApi } from './api/vpnApi';
import { extrasApi } from './api/extrasApi';
import { mockListeners, setMockListeners } from './api/mockState';

export interface EventHandlers {
  onState: (s: AppState) => void;
  onScan: (p: ScanProgress) => void;
  onDownload: (d: DownloadProgress) => void;
  onWindowPaused?: (paused: boolean) => void;
}

export const api = {
  ...coreApi,
  ...vpnApi,
  ...extrasApi,
};

export async function openExternalUrl(url: string): Promise<void> {
  if (!url) return;
  if (isTauri()) {
    await openUrl(url);
    return;
  }
  window.open(url, '_blank', 'noopener,noreferrer');
}

export async function subscribeEvents(handlers: EventHandlers): Promise<() => void> {
  if (isTauri()) {
    const listeners: (() => void)[] = [];
    // Tauri unlisten is asynchronous at runtime. Release every handle even if one fails.
    const release = () => Promise.allSettled(listeners.splice(0).map(async (unlisten) => unlisten()));
    try {
      listeners.push(await listen<AppState>('state-changed', (e) => handlers.onState(e.payload)));
      listeners.push(await listen<ScanProgress>('scan-progress', (e) => handlers.onScan(e.payload)));
      listeners.push(await listen<DownloadProgress>('download-progress', (e) => handlers.onDownload(e.payload)));
      listeners.push(await listen<boolean>('window-paused', (e) =>
        handlers.onWindowPaused?.(Boolean(e.payload)),
      ));
    } catch (error) {
      await release();
      throw error;
    }
    return () => { void release(); };
  }
  mockListeners.push(handlers);
  return () => {
    setMockListeners(mockListeners.filter((h) => h !== handlers));
  };
}
