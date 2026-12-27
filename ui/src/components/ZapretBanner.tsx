import { useEffect, useState } from 'react';
import { AlertTriangle, Check, Copy, Download, Loader2, RefreshCw } from 'lucide-react';
import { t } from '../i18n';
import { useZhubStore } from '../store';
import { Button } from './ui';

interface DownloadProgressBarProps {
  label: string;
  detail?: string;
  percent: number;
  standalone?: boolean;
}

function DownloadProgressBar({
  label,
  detail,
  percent,
  standalone = false,
}: DownloadProgressBarProps) {
  return (
    <div className={standalone ? '' : 'mt-3 pt-3 border-t border-[var(--border-subtle)]'}>
      <div className="flex items-center justify-between gap-3 text-[12.5px] mb-1.5">
        <span className="flex items-center gap-2 text-[var(--text-secondary)] min-w-0">
          {standalone && (
            <Loader2
              className="w-3.5 h-3.5 animate-spin text-[var(--accent)] shrink-0"
              strokeWidth={1.6}
              aria-hidden="true"
            />
          )}
          <span className="truncate">
            {label}
            {detail ? ` · ${detail}` : ''}
          </span>
        </span>
        <span className="font-mono text-[12px] tabular-nums text-[var(--text-primary)] shrink-0">
          {percent}%
        </span>
      </div>
      <div
        role="progressbar"
        aria-valuenow={percent}
        aria-valuemin={0}
        aria-valuemax={100}
        className="h-1.5 w-full rounded-[var(--tag-radius)] bg-[var(--bg-input)] border border-[var(--border-subtle)] overflow-hidden"
      >
        <div
          className="h-full rounded-[var(--tag-radius)] bg-[var(--accent)] transition-[width] duration-200 ease-[var(--ease-out)]"
          style={{ width: `${percent}%` }}
        />
      </div>
    </div>
  );
}

const DAEMON_ENABLE_CMD = 'sudo systemctl enable --now zhub-daemon.socket';

export async function copyDaemonEnableCommand(clipboard: Pick<Clipboard, 'writeText'> | undefined): Promise<boolean> {
  if (!clipboard) return false;
  try {
    await clipboard.writeText(DAEMON_ENABLE_CMD);
    return true;
  } catch {
    return false;
  }
}

export function ZapretBanner() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const downloadProgress = useZhubStore((s) => s.downloadProgress);
  const installSingbox = useZhubStore((s) => s.installSingbox);
  const installingSingbox = useZhubStore((s) => s.installingSingbox);
  const installOfficialZapret = useZhubStore((s) => s.installOfficialZapret);
  const reconnectDaemon = useZhubStore((s) => s.reconnectDaemon);
  const [installing, setInstalling] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [copyFeedback, setCopyFeedback] = useState<'idle' | 'copied' | 'manual'>('idle');
  const copiedCmd = copyFeedback === 'copied';
  useEffect(() => {
    if (!copiedCmd) return;
    const timer = window.setTimeout(() => setCopyFeedback('idle'), 1800);
    return () => window.clearTimeout(timer);
  }, [copiedCmd]);

  if (!state) return null;

  const isLinux = state.platform === 'linux';
  const daemonMissing =
    isLinux && !state.capabilities.is_admin && !state.capabilities.daemon_connected;
  const isV2 = state.zapret_engine === 'zapret2';
  const singboxMissing = !state.capabilities.singbox_found;
  const singboxUpdate = !singboxMissing && Boolean(state.updates.singbox_update_available);
  const singboxBusy = installingSingbox || state.busy === 'install_singbox';
  const missing = !state.zapret_install.installed;
  const zapretUpdate =
    !missing &&
    (isV2 ? state.updates.zapret2_update_available : state.updates.zapret_update_available);


  if (!daemonMissing && !singboxMissing && !singboxUpdate && !missing && !zapretUpdate && !downloadProgress) {
    return null;
  }

  const handleInstall = async () => {
    setInstalling(true);
    try {
      await installOfficialZapret();
    } finally {
      setInstalling(false);
    }
  };

  const handleReconnect = async () => {
    setReconnecting(true);
    try {
      await reconnectDaemon();
    } finally {
      setReconnecting(false);
    }
  };

  const handleCopyCmd = async () => {
    const copied = await copyDaemonEnableCommand(navigator.clipboard);
    setCopyFeedback(copied ? 'copied' : 'manual');
  };

  const progressStageKey = downloadProgress
    ? `banner.downloadStage.${downloadProgress.stage}`
    : '';
  const progressLabel = downloadProgress
    ? t(lang, progressStageKey) !== progressStageKey
      ? t(lang, progressStageKey)
      : downloadProgress.message
    : '';
  const progressDetail =
    downloadProgress?.message && downloadProgress.message !== progressLabel
      ? downloadProgress.message
      : undefined;
  const percent = downloadProgress
    ? Math.max(0, Math.min(100, Math.round(downloadProgress.percent)))
    : 0;

  return (
    <div className="space-y-2.5 mb-5">
      {/* (0) Linux daemon not connected */}
      {daemonMissing && (
        <div
          data-snow-surface="true"
          className="rounded-[var(--card-radius)] border px-4 py-3.5"
          style={{
            borderColor: 'rgba(229, 169, 60, 0.3)',
            backgroundColor: 'var(--status-warn-soft)',
          }}
        >
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3.5">
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle
                className="w-4 h-4 shrink-0 mt-0.5"
                style={{ color: 'var(--status-warn)' }}
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <div className="min-w-0 space-y-1.5">
                <div className="text-[13.5px] font-semibold text-[var(--text-primary)] leading-snug">
                  {t(lang, 'banner.daemonTitle')}
                </div>
                <p className="text-[13px] text-[var(--text-secondary)] leading-relaxed">
                  {t(lang, 'banner.daemonDesc')}
                </p>
                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  <code className="tag-mono select-all">{DAEMON_ENABLE_CMD}</code>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={handleCopyCmd}
                    tooltip={t(lang, copiedCmd ? 'common.copied' : 'common.copy')}
                  >
                    {copiedCmd ? (
                      <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" strokeWidth={1.8} />
                    ) : (
                      <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                    )}
                    <span>{t(lang, copiedCmd ? 'common.copied' : 'common.copy')}</span>
                  </Button>
                </div>
                <p aria-live="polite" className="text-[11.5px] text-[var(--text-tertiary)]">
                  {copyFeedback === 'manual'
                    ? lang === 'ru'
                      ? 'Не удалось скопировать. Выделите команду выше и скопируйте её вручную.'
                      : 'Copy failed. Select the command above and copy it manually.'
                    : t(lang, 'banner.daemonCmdHint')}
                </p>
              </div>
            </div>

            <button
              type="button"
              disabled={reconnecting}
              onClick={handleReconnect}
              className="btn-secondary shrink-0 self-start focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
            >
              {reconnecting ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <RefreshCw className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
              )}
              <span>{t(lang, 'banner.daemonAction')}</span>
            </button>
          </div>
        </div>
      )}

      {singboxMissing && (
        <div
          id="singbox-install"
          role="status"
          data-snow-surface="true"
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-3.5 rounded-[var(--card-radius)] border border-[var(--status-warn)]/30 bg-[var(--status-warn-soft)] px-4 py-3.5"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[var(--status-warn)]" strokeWidth={1.6} aria-hidden="true" />
            <div className="min-w-0">
              <div className="text-[13.5px] font-semibold text-[var(--text-primary)] leading-snug">
                {t(lang, 'banner.singboxMissing')}
              </div>
              <p className="text-[13px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                {t(lang, 'banner.singboxDescription')}
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={singboxBusy || installing || Boolean(state.busy) || Boolean(state.tunnel_started_at)}
            onClick={() => void installSingbox()}
            className="btn-secondary shrink-0 self-start sm:self-center focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
          >
            {singboxBusy ? (
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
            ) : (
              <Download className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
            )}
            {t(lang, singboxBusy ? 'banner.singboxInstalling' : 'banner.singboxInstall')}
          </button>
        </div>
      )}

      {singboxUpdate && (
        <div data-snow-surface="true" className="surface-card px-4 py-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-start sm:items-center gap-2.5 min-w-0">
              <Download
                className="w-4 h-4 shrink-0 mt-0.5 sm:mt-0 text-[var(--accent)]"
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <div className="min-w-0 flex flex-col sm:flex-row sm:items-baseline sm:gap-2">
                <span className="text-[13.5px] font-semibold text-[var(--text-primary)] shrink-0">
                  {t(lang, 'banner.singboxUpdateTitle')}
                </span>
                <span className="text-[13px] text-[var(--text-secondary)] tabular-nums truncate">
                  {t(lang, 'banner.zapretUpdateDesc', {
                    installed: state.updates.singbox_installed ?? '—',
                    latest: state.updates.singbox_latest ?? '—',
                  })}
                </span>
              </div>
            </div>

            <button
              type="button"
              disabled={singboxBusy || installing || Boolean(state.busy) || Boolean(state.tunnel_started_at)}
              onClick={() => void installSingbox()}
              className="btn-secondary shrink-0 self-start sm:self-center focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
            >
              {singboxBusy ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <Download className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
              )}
              <span>{t(lang, singboxBusy ? 'banner.singboxInstalling' : 'banner.singboxUpdateNow')}</span>
            </button>
          </div>
        </div>
      )}

      {/* (a) Missing Zapret components */}
      {missing && (
        <div
          data-snow-surface="true"
          className="rounded-[var(--card-radius)] border px-4 py-3.5"
          style={{
            borderColor: 'rgba(229, 169, 60, 0.3)',
            backgroundColor: 'var(--status-warn-soft)',
          }}
        >
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3.5">
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle
                className="w-4 h-4 shrink-0 mt-0.5"
                style={{ color: 'var(--status-warn)' }}
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <div className="min-w-0">
                <div className="text-[13.5px] font-semibold text-[var(--text-primary)] leading-snug">
                  {t(lang, isV2 ? 'banner.zapret2MissingTitle' : 'banner.zapret1MissingTitle')}
                </div>
                <p className="text-[13px] text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                  {t(lang, isV2 ? 'banner.zapret2MissingDesc' : 'banner.zapret1MissingDesc')}
                  {isLinux ? ` (${isV2 ? 'nfqws2' : 'nfqws'})` : ''}
                </p>
                {state.zapret_install.missing_files.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mt-2">
                    {state.zapret_install.missing_files.map((file) => (
                      <span key={file} className="tag-mono">
                        {file}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <button
              type="button"
              disabled={installing || singboxBusy || Boolean(downloadProgress)}
              onClick={handleInstall}
              className="btn-primary shrink-0 self-start focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
            >
              {installing || (downloadProgress && !singboxBusy) ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <Download className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
              )}
              <span>{t(lang, isV2 ? 'banner.installV2Now' : 'banner.installV1Now')}</span>
            </button>
          </div>

          {downloadProgress && !singboxBusy && (
            <DownloadProgressBar
              label={progressLabel}
              detail={progressDetail}
              percent={percent}
            />
          )}
        </div>
      )}

      {/* (b) Zapret update available */}
      {zapretUpdate && (
        <div
          data-snow-surface="true"
          className="surface-card px-4 py-3"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-start sm:items-center gap-2.5 min-w-0">
              <Download
                className="w-4 h-4 shrink-0 mt-0.5 sm:mt-0 text-[var(--accent)]"
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <div className="min-w-0 flex flex-col sm:flex-row sm:items-baseline sm:gap-2">
                <span className="text-[13.5px] font-semibold text-[var(--text-primary)] shrink-0">
                  {t(lang, isV2 ? 'banner.zapret2UpdateTitle' : 'banner.zapret1UpdateTitle')}
                </span>
                <span className="text-[13px] text-[var(--text-secondary)] tabular-nums truncate">
                  {t(lang, 'banner.zapretUpdateDesc', {
                    installed: isV2
                      ? state.updates.zapret2_installed ??
                        state.zapret_install.v2_version ??
                        state.zapret_install.installed_version ??
                        '—'
                      : state.updates.zapret_installed ??
                        state.zapret_install.v1_version ??
                        state.zapret_install.installed_version ??
                        '—',
                    latest: isV2
                      ? state.updates.zapret2_latest ?? '—'
                      : state.updates.zapret_latest ?? '—',
                  })}
                </span>
              </div>
            </div>

            <button
              type="button"
              disabled={installing || singboxBusy || Boolean(downloadProgress)}
              onClick={handleInstall}
              className="btn-secondary shrink-0 self-start sm:self-center focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
            >
              {installing || (downloadProgress && !singboxBusy) ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} aria-hidden="true" />
              ) : (
                <Download className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
              )}
              <span>{t(lang, isV2 ? 'banner.updateV2Now' : 'banner.updateV1Now')}</span>
            </button>
          </div>

          {downloadProgress && !singboxBusy && !missing && (
            <DownloadProgressBar
              label={progressLabel}
              detail={progressDetail}
              percent={percent}
            />
          )}
        </div>
      )}

      {/* (c) Standalone download progress when neither missing nor update banner is active */}
      {downloadProgress && (singboxBusy || (!missing && !zapretUpdate)) && (
        <div data-snow-surface="true" className="surface-card px-4 py-3">
          <DownloadProgressBar
            label={progressLabel}
            detail={progressDetail}
            percent={percent}
            standalone
          />
        </div>
      )}

    </div>
  );
}
