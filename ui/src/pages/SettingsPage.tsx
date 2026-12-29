import { browseLocalFile } from '../utils/localFile';
import { isTauri } from '@tauri-apps/api/core';
import { installableTag, localUpdateMethod, officialReleasePage, showUpdate } from '../components/UpdateBubble';
import { StartupOptions } from '../components/StartupOptions';
import { HistoryPage } from './HistoryPage';
import { Button, PageHeader, SectionCard, Switch, Tabs, type TabItem } from '../components/ui';
import type { SettingsTabId } from '../store';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileUp,
  Info,
  Loader2,
  Lock,
  Monitor,
  Moon,
  Palette,
  Power,
  RefreshCw,
  Shield,
  Sliders,
  Sun,
  Upload,
  XCircle,
} from 'lucide-react';
import { AppearanceSection } from '../components/settings/AppearanceSection';
import { DiscordRpcSection } from '../components/settings/DiscordRpcSection';
import { Hint } from '../components/Hint';
import { VpnComponents } from '../components/VpnComponents';
import { api, openExternalUrl } from '../api';
import { Select, type SelectOption } from '../components/Select';
import {
  LANGUAGES,
  formatDiagnosticLabel,
  formatHistoryDetail,
  formatRelativeTime,
  t,
  type ResolvedLang,
} from '../i18n';
import { useZhubStore } from '../store';
import type {
  DiagnosticItem,
  DiagnosticReport,
  NetworkReport,
} from '../types';

const PRESET_SWATCHES = [
  { hex: '#2dd4bf', name: 'Teal' },
  { hex: '#38bdf8', name: 'Sky' },
  { hex: '#10b981', name: 'Emerald' },
  { hex: '#f59e0b', name: 'Amber' },
  { hex: '#f43f5e', name: 'Crimson' },
  { hex: '#6366f1', name: 'Indigo' },
];

function SeverityIcon({ severity, ok }: { severity: string; ok: boolean }) {
  const sev = (severity || '').toLowerCase();
  if (sev === 'error' || (!ok && sev !== 'warn' && sev !== 'warning' && sev !== 'info')) {
    return <XCircle className="w-4 h-4 shrink-0 text-[var(--status-err)]" strokeWidth={1.6} />;
  }
  if (sev === 'warn' || sev === 'warning') {
    return (
      <AlertTriangle className="w-4 h-4 shrink-0 text-[var(--status-warn)]" strokeWidth={1.6} />
    );
  }
  if (sev === 'info') {
    return <Info className="w-4 h-4 shrink-0 text-[var(--text-secondary)]" strokeWidth={1.6} />;
  }
  return <CheckCircle2 className="w-4 h-4 shrink-0 text-[var(--status-ok)]" strokeWidth={1.6} />;
}

function DiagnosticList({
  items,
  lang,
  platform,
}: {
  items: DiagnosticItem[];
  lang: ResolvedLang;
  platform?: string;
}) {
  return (
    <div className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)]">
      {items.map((item) => (
        <div
          key={item.id}
          className="px-5 py-2.5 flex items-start justify-between gap-3 text-[13px]"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="mt-0.5">
              <SeverityIcon severity={item.severity} ok={item.ok} />
            </div>
            <div className="min-w-0">
              <div className="font-medium text-[var(--text-primary)]">
                {formatDiagnosticLabel(lang, item.id, item.label, platform)}
              </div>
              <div className="text-[12px] font-mono text-[var(--text-tertiary)] break-all mt-0.5">
                {item.detail}
              </div>
            </div>
          </div>
          <span
            className={`tag-mono shrink-0 ${
              item.ok
                ? '!text-[var(--status-ok)]'
                : item.severity === 'warn' || item.severity === 'warning'
                  ? '!text-[var(--status-warn)]'
                  : item.severity === 'info'
                    ? '!text-[var(--text-secondary)]'
                    : '!text-[var(--status-err)]'
            }`}
          >
            {(item.severity || (item.ok ? 'ok' : 'error')).toLowerCase()}
          </span>
        </div>
      ))}
    </div>
  );
}

export function BackupRestoreNotice({ru, error}: {ru: boolean; error: string}) {
  return <>
    <p id="backup-restore-warning" className="text-xs text-[var(--status-warn)]" role="note">
      {ru ? 'Восстановление заменит текущие настройки и правила. Если в копии есть список VPN-профилей, он полностью заменит текущий. Пустой список удалит все текущие профили.' : 'Restoring replaces your current settings and rules. If the backup includes a VPN profile list, it replaces your current list rather than merging with it. An empty list clears your existing profiles.'}
    </p>
    {error && <p className="text-xs text-[var(--status-err)]" role="alert">{error}</p>}
  </>;
}

export function SettingsPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const downloadProgress = useZhubStore((s) => s.downloadProgress);
  const applyState = useZhubStore((s) => s.applyState);
  const showToast = useZhubStore((s) => s.showToast);
  const updateUiPrefs = useZhubStore((s) => s.updateUiPrefs);
  const updateSettings = useZhubStore((s) => s.updateSettings);
  const refreshSystemTheme = useZhubStore((s) => s.refreshSystemTheme);
  const checkUpdates = useZhubStore((s) => s.checkUpdates);
  const installOfficialZapret = useZhubStore((s) => s.installOfficialZapret);
  const reconnectDaemon = useZhubStore((s) => s.reconnectDaemon);
  const recoverNetwork = useZhubStore((s) => s.recoverNetwork);
  const settingsTab = useZhubStore((s) => s.settingsTab);
  const setSettingsTab = useZhubStore((s) => s.setSettingsTab);
  const [recoverConfirm, setRecoverConfirm] = useState(false);

  const [refreshingTheme, setRefreshingTheme] = useState(false);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [installingZapret, setInstallingZapret] = useState(false);
  const [confirmCleanReinstall, setConfirmCleanReinstall] = useState(false);
  const [reinstallingClean, setReinstallingClean] = useState(false);
  const [reconnectingDaemon, setReconnectingDaemon] = useState(false);
  const [copiedDaemonCmd, setCopiedDaemonCmd] = useState(false);
  const colorInput = useRef<HTMLInputElement>(null);
  const [hexDraft, setHexDraft] = useState(state?.ui_prefs.custom_accent ?? '#2dd4bf');

  const [diagInstall, setDiagInstall] = useState<DiagnosticReport | null>(null);
  const [diagNet, setDiagNet] = useState<NetworkReport | null>(null);
  const [runningInstallDiag, setRunningInstallDiag] = useState(false);
  const [runningNetDiag, setRunningNetDiag] = useState(false);

  // Encrypted backup state
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [exported, setExported] = useState('');
  const [restore, setRestore] = useState(false);
  const [paste, setPaste] = useState(false);
  const [fileName, setFileName] = useState('');
  const [backupError, setBackupError] = useState('');
  const ru = lang === 'ru';
  const [importBlob, setImportBlob] = useState('');
  const [exporting, setExporting] = useState(false);
  const [importing, setImporting] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (state?.ui_prefs.custom_accent) {
      setHexDraft(state.ui_prefs.custom_accent);
    }
  }, [state?.ui_prefs.custom_accent]);

  // React onChange also fires for every input event while dragging the native picker.
  useEffect(() => {
    const input = colorInput.current;
    if (!input) return;
    const commit = () => {
      const val = input.value;
      setHexDraft(val);
      void updateUiPrefs({ accent_source: 'custom', custom_accent: val });
    };
    input.addEventListener('change', commit);
    return () => input.removeEventListener('change', commit);
  }, [state?.ui_prefs.accent_source, updateUiPrefs]);

  useEffect(() => {
    if (colorInput.current && /^#[0-9a-fA-F]{6}$/.test(hexDraft)) {
      colorInput.current.value = hexDraft;
    }
  }, [hexDraft]);

  const languageOptions: SelectOption[] = useMemo(
    () =>
      LANGUAGES.map((opt) => ({
        value: opt.code,
        label: opt.native,
      })),
    [],
  );

  if (!state) return null;
  const canInstallZHub = !!installableTag(state);
  const localMethod = localUpdateMethod(state);
  const updateMethodNote = localMethod === 'package_manager'
    ? (ru ? 'Обновите ZHub через пакетный менеджер.' : 'Use your package manager to update this installation.')
    : localMethod === 'manual' ? (ru ? 'Обновите эту копию вручную.' : 'Update this copy manually.')
    : localMethod === 'missing_pkexec' ? (ru ? 'Для обновлений из приложения установите pkexec и перезапустите ZHub.' : 'Install pkexec to enable in-app updates. Restart ZHub afterwards.')
    : null;
  const onZHubRelease = () => {
    if (canInstallZHub) showUpdate();
    else {
      try { void openExternalUrl(officialReleasePage(state.updates)); }
      catch (e) { showToast(t(lang, 'toast.errorPrefix', { msg: String(e) }), 'error'); }
    }
  };
  const zhubActionLabel = canInstallZHub ? (ru ? 'Обновить ZHub' : 'Update ZHub') : (ru ? 'Открыть выпуск' : 'Open release');

  const isLinux = state.platform === 'linux';
  const daemonCmd = 'sudo systemctl enable --now zhub-daemon.socket zhub-daemon.service';
  const daemonOk = state.capabilities.daemon_connected || state.capabilities.is_admin;

  const handleReconnectDaemon = async () => {
    setReconnectingDaemon(true);
    try {
      await reconnectDaemon();
    } finally {
      setReconnectingDaemon(false);
    }
  };

  const handleCopyDaemonCmd = async () => {
    try {
      await navigator.clipboard.writeText(daemonCmd);
      setCopiedDaemonCmd(true);
      window.setTimeout(() => setCopiedDaemonCmd(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleRefreshTheme = async () => {
    setRefreshingTheme(true);
    try {
      await refreshSystemTheme();
    } finally {
      setRefreshingTheme(false);
    }
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdates(true);
    try {
      await checkUpdates();
    } finally {
      setCheckingUpdates(false);
    }
  };

  const handleInstallZapret = async () => {
    setInstallingZapret(true);
    try {
      await installOfficialZapret();
    } finally {
      setInstallingZapret(false);
    }
  };

  const handleRunInstallDiag = async () => {
    setRunningInstallDiag(true);
    try {
      const report = await api.diagnoseInstallation();
      setDiagInstall(report);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setRunningInstallDiag(false);
    }
  };

  const handleRunNetDiag = async () => {
    setRunningNetDiag(true);
    try {
      const report = await api.diagnoseNetwork();
      setDiagNet(report);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setRunningNetDiag(false);
    }
  };

  const passphraseValid = passphrase.length >= 12;

  const handleExportBackup = async () => {
    if (!passphraseValid) return;
    setExporting(true);
    try {
      const blob = await api.exportEncryptedBackup(passphrase);
      setExported(blob);
      handleDownloadBackupFile(blob);
      setPassphrase('');
      setShowPassphrase(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setExporting(false);
    }
  };

  const handleDownloadBackupFile = (exportedBlob: string) => {
    const blob = new Blob([exportedBlob], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zhub-backup-${new Date().toISOString().slice(0, 10)}.zhub`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 30000);
  };

  const handleFilePick = async (file: File) => {
    setImportBlob('');
    setFileName('');
    setBackupError('');
    setImporting(true);
    try {
      if (file.size > 2 * 1024 * 1024) throw new Error();
      const data = (await file.text()).trim();
      if (!data || !/^[A-Za-z0-9+/]+=*$/.test(data)) throw new Error();
      setImportBlob(data);
      setFileName(file.name);
    } catch {
      setBackupError(ru ? 'Выберите файл копии .zhub' : 'Choose a valid .zhub backup');
    } finally {
      setImporting(false);
    }
  };

  const handleImportBackup = async () => {
    if (!importBlob.trim() || !passphrase) return;
    setImporting(true);
    try {
      const next = await api.importEncryptedBackup(importBlob.trim(), passphrase);
      applyState(next);
      setImportBlob('');
      setFileName('');
      setPassphrase('');
      setShowPassphrase(false);
      const entry = next.history[0];
      if (entry?.event === 'backup' && entry.detail.startsWith('Backup restored, skipped')) {
        showToast(formatHistoryDetail(next.ui_prefs.language, entry.event, entry.detail), 'info');
      } else {
        showToast(t(next.ui_prefs.language, 'toast.saved'), 'ok');
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setImporting(false);
    }
  };

  const isV2 = state.zapret_engine === 'zapret2';
  const activeEngineLatest = isV2 ? state.updates.zapret2_latest : state.updates.zapret_latest;
  const activeEngineUpdateAvailable = isV2
    ? state.updates.zapret2_update_available
    : state.updates.zapret_update_available;
  const activeEngineRepo = isV2 ? 'bol-van/zapret2' : 'bol-van/zapret';
  const activeEngineReleaseUrl = isV2
    ? state.updates.zapret2_release_url
    : state.updates.zapret_release_url;
  const activeEngineVersion = isV2
    ? state.zapret_install.v2_version ?? state.zapret_install.installed_version
    : state.zapret_install.v1_version ?? state.zapret_install.installed_version;

  const progressStageKey = downloadProgress
    ? `banner.downloadStage.${downloadProgress.stage}`
    : '';
  const progressLabel = downloadProgress
    ? t(lang, progressStageKey) !== progressStageKey
      ? t(lang, progressStageKey)
      : downloadProgress.message
    : '';
  const downloadPct = downloadProgress
    ? Math.max(0, Math.min(100, Math.round(downloadProgress.percent)))
    : 0;

  const settingsTabs: TabItem<SettingsTabId>[] = [
    { id: 'general', label: ru ? 'Основные' : 'General', icon: Palette },
    { id: 'engine', label: ru ? 'Движок и обновления' : 'Engine & updates', icon: Power },
    { id: 'history', label: ru ? 'История' : 'History', icon: Activity },
    { id: 'backup', label: ru ? 'Резервные копии' : 'Backups', icon: Lock },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title={t(lang, 'settings.title')}
        subtitle={
          ru
            ? 'Оформление, автозапуск, движок Zapret, журнал событий и резервные копии.'
            : 'Appearance, startup, Zapret engine, event history, and encrypted backups.'
        }
      />

      {state.updates.zhub_update_available ? (
        <div className="surface-card px-4 py-3 flex flex-wrap items-center justify-between gap-3 border-[var(--accent)]/35 bg-[var(--accent-soft)]/40">
          <div className="text-[13px] text-[var(--text-primary)]">
            {ru
              ? `Доступно обновление ZHub ${state.updates.zhub_latest ?? ''}`.trim()
              : `ZHub update ${state.updates.zhub_latest ?? ''} is available`.trim()}
            {updateMethodNote && <div className="text-[12px] text-[var(--text-secondary)]">{updateMethodNote}</div>}
          </div>
          <Button variant="primary" size="sm" onClick={onZHubRelease}>
            {zhubActionLabel}
          </Button>
        </div>
      ) : null}

      <Tabs
        items={settingsTabs}
        value={settingsTab}
        onChange={setSettingsTab}
        ariaLabel={t(lang, 'settings.title')}
        variant="underline"
      />

      {/* Tab: General — Appearance & Language */}
      <div hidden={settingsTab !== 'general'} className="space-y-4">
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-3.5 flex items-center gap-2.5 text-[14px] font-medium text-[var(--text-primary)]">
          <span className="w-7 h-7 rounded-[8px] bg-[var(--accent-soft)] text-[var(--accent)] flex items-center justify-center shrink-0">
            <Palette className="w-4 h-4" strokeWidth={1.7} />
          </span>
          <div className="min-w-0">
            <div className="leading-tight">{t(lang, 'settings.appearance')}</div>
            <div className="text-[11.5px] font-normal text-[var(--text-tertiary)] mt-0.5">
              {ru ? 'Язык, тема оформления, акцент и фоновые эффекты' : 'Language, theme, accent color and background effects'}
            </div>
          </div>
        </div>

        {/* Language & Theme */}
        <div className="px-5 py-4 border-t border-[var(--border-subtle)] grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-[12.5px] font-medium text-[var(--text-secondary)] mb-1.5">
              {t(lang, 'settings.language')}
            </label>
            <Select
              value={state.ui_prefs.language}
              onChange={(val) => void updateUiPrefs({ language: val === 'en' ? 'en' : 'ru' })}
              options={languageOptions}
              ariaLabel={t(lang, 'settings.language')}
              triggerClassName="min-h-[38px] leading-[1.45]"
            />
          </div>

          <div>
            <label className="block text-[12.5px] font-medium text-[var(--text-secondary)] mb-1.5">
              {t(lang, 'settings.theme')}
            </label>
            <div className="grid grid-cols-3 p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 min-h-[38px]">
              {(
                [
                  { id: 'auto', label: t(lang, 'settings.themeAuto'), icon: Monitor },
                  { id: 'dark', label: t(lang, 'settings.themeDark'), icon: Moon },
                  { id: 'light', label: t(lang, 'settings.themeLight'), icon: Sun },
                ] as const
              ).map((opt) => {
                const Icon = opt.icon;
                const selected = state.ui_prefs.theme_mode === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => void updateUiPrefs({ theme_mode: opt.id })}
                    className={`inline-flex items-center justify-center gap-1 px-1.5 rounded-[7px] text-[12px] font-medium transition-colors whitespace-nowrap ${
                      selected
                        ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" strokeWidth={1.6} />
                    <span className="truncate">{opt.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Accent Source */}
        <div className="px-5 py-4 border-t border-[var(--border-subtle)] space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <span className="text-[13px] font-medium text-[var(--text-primary)] flex-1 min-w-0">
              {t(lang, 'settings.accentSource')}
            </span>
            <div
              role="radiogroup"
              aria-label={t(lang, 'settings.accentSource')}
              className="inline-flex p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 shrink-0"
            >
              {(
                [
                  { id: 'system', label: t(lang, 'settings.accentSystem') },
                  { id: 'preset', label: t(lang, 'settings.accentPreset') },
                  { id: 'custom', label: t(lang, 'settings.accentCustom') },
                ] as const
              ).map((opt) => {
                const selected = state.ui_prefs.accent_source === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    onClick={() => void updateUiPrefs({ accent_source: opt.id })}
                    className={`px-3 py-1 rounded-[7px] text-[12.5px] font-medium transition-colors whitespace-nowrap ${
                      selected
                        ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          {state.ui_prefs.accent_source === 'system' && (
            <div className="space-y-2 pt-1">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
                  <span
                    className="w-4 h-4 rounded-full border border-[var(--border-strong)] shrink-0"
                    style={{ backgroundColor: state.detected_theme.accent }}
                  />
                  <span className="font-mono text-[12px] text-[var(--text-tertiary)] tabular-nums">
                    {state.detected_theme.accent} · WCAG{' '}
                    {state.detected_theme.contrast_ratio.toFixed(1)}:1
                  </span>
                </div>
                <button
                  type="button"
                  disabled={refreshingTheme}
                  onClick={handleRefreshTheme}
                  className="btn-secondary !min-h-[32px] !px-2.5 !text-[12.5px] shrink-0"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 text-[var(--text-secondary)] ${refreshingTheme ? 'animate-spin' : ''}`}
                    strokeWidth={1.6}
                  />
                  <span>{t(lang, 'common.refresh')}</span>
                </button>
              </div>
              {isLinux && state.detected_theme.source === 'fallback' && (
                <p className="text-[11.5px] text-[var(--text-tertiary)] leading-snug">
                  {t(lang, 'settings.themeLinuxHint')}
                </p>
              )}
            </div>
          )}

          {state.ui_prefs.accent_source === 'preset' && (
            <div className="flex flex-wrap items-center gap-2 pt-1">
              {PRESET_SWATCHES.map((sw) => {
                const selected =
                  state.ui_prefs.custom_accent.toLowerCase() === sw.hex.toLowerCase();
                return (
                  <button
                    key={sw.hex}
                    type="button"
                    onClick={() =>
                      void updateUiPrefs({ accent_source: 'preset', custom_accent: sw.hex })
                    }
                    className={`inline-flex items-center gap-2 px-2.5 py-1.5 rounded-[8px] border text-[12.5px] font-medium transition-[background-color,border-color] ${
                      selected
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    <span
                      className="w-3 h-3 rounded-full shrink-0"
                      style={{ backgroundColor: sw.hex }}
                    />
                    <span>{sw.name}</span>
                  </button>
                );
              })}
            </div>
          )}

          {state.ui_prefs.accent_source === 'custom' && (
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <input
                type="color"
                aria-label={t(lang, 'settings.accentCustom')}
                ref={colorInput}
                defaultValue={/^#[0-9a-fA-F]{6}$/.test(hexDraft) ? hexDraft : '#2dd4bf'}
                className="w-9 h-9 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-input)] cursor-pointer p-0.5 shrink-0"
              />
              <input
                type="text"
                value={hexDraft}
                onChange={(e) => {
                  const val = e.target.value;
                  setHexDraft(val);
                  if (/^#[0-9a-fA-F]{6}$/.test(val)) {
                    void updateUiPrefs({ accent_source: 'custom', custom_accent: val });
                  }
                }}
                placeholder="#2dd4bf"
                spellCheck={false}
                autoComplete="off"
                className="input-field font-mono !w-[124px] !min-h-[36px]"
              />
              <span className="tag-mono tabular-nums">
                WCAG {state.detected_theme.contrast_ratio.toFixed(1)}:1
              </span>
            </div>
          )}
        </div>

        {/* Visual Effects */}
        <div className="px-5 py-4 border-t border-[var(--border-subtle)] flex flex-col gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-[13px] font-medium text-[var(--text-primary)]">
              <Sliders className="w-4 h-4 text-[var(--text-secondary)] shrink-0" strokeWidth={1.6} />
              <span>{t(lang, 'settings.effects')}</span>
            </div>
            <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5 pl-6 leading-snug">
              {t(lang, 'settings.effectsDesc')}
            </div>
          </div>

          <div
            role="radiogroup"
            aria-label={t(lang, 'settings.effects')}
            className="inline-flex flex-wrap self-start p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5"
          >
            {(
              [
                { id: 'off', label: t(lang, 'settings.effectOff') },
                { id: 'snow', label: t(lang, 'settings.effectSnow') },
                { id: 'rain', label: t(lang, 'settings.effectRain') },
                { id: 'ambient', label: t(lang, 'settings.effectAmbient') },
                { id: 'telemetry', label: t(lang, 'settings.effectTelemetry') },
                { id: 'matrix', label: t(lang, 'settings.effectMatrix') },
                { id: 'sakura', label: t(lang, 'settings.effectSakura') },
                { id: 'fireflies', label: t(lang, 'settings.effectFireflies') },
                { id: 'stars', label: t(lang, 'settings.effectStars') },
              ] as const
            ).map((eff) => {
              const active = state.ui_prefs.effect_mode === eff.id;
              return (
                <button
                  key={eff.id}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onClick={() => void updateUiPrefs({ effect_mode: eff.id })}
                  className={`px-3 py-1 rounded-[7px] text-[12.5px] font-medium transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {eff.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Notifications Switch */}
        <div className="px-5 py-3.5 border-t border-[var(--border-subtle)] flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
              {t(lang, 'settings.notifications')}
            </div>
            <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5">
              {t(lang, 'settings.notificationsDesc')}
            </div>
          </div>
          <Switch
            checked={state.notifications}
            onChange={(next) => void updateSettings({ notifications: next })}
            ariaLabel={t(lang, 'settings.notifications')}
          />
        </div>
      </section>

      <AppearanceSection lang={lang} />
      <DiscordRpcSection lang={lang} active={settingsTab === 'general'} />
      </div>

      {/* Tab: Engine & Network — System, Autostart, Zapret Engine, Recovery */}
      <div hidden={settingsTab !== 'engine'} className="space-y-4">
      {/* 2. System & Autostart */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-3.5 flex items-center gap-2.5 text-[14px] font-medium text-[var(--text-primary)]">
          <span className="w-7 h-7 rounded-[8px] bg-[var(--accent-soft)] text-[var(--accent)] flex items-center justify-center shrink-0">
            <Power className="w-4 h-4" strokeWidth={1.7} />
          </span>
          <div className="min-w-0">
            <div className="leading-tight">{t(lang, 'settings.systemSection')}</div>
            <div className="text-[11.5px] font-normal text-[var(--text-tertiary)] mt-0.5">
              {ru ? 'Автозапуск, поведение окна и работа в трее' : 'Autostart, window behavior and tray mode'}
            </div>
          </div>
        </div>

        {/* Linux-only Daemon / Privileges Row */}
        {isLinux && (
          <div className="px-5 py-4 border-t border-[var(--border-subtle)] space-y-2.5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className="w-2 h-2 rounded-full shrink-0"
                    style={{
                      backgroundColor: daemonOk ? 'var(--status-ok)' : 'var(--status-warn)',
                    }}
                  />
                  <span className="text-[13.5px] font-medium text-[var(--text-primary)]">
                    {t(lang, 'settings.daemonTitle')}
                  </span>
                  <span
                    className={`tag-mono ${
                      daemonOk ? '!text-[var(--status-ok)]' : '!text-[var(--status-warn)]'
                    }`}
                  >
                    zhub-daemon.service
                  </span>
                </div>
                <div className="text-[12px] text-[var(--text-tertiary)] leading-snug">
                  {daemonOk
                    ? t(lang, 'settings.daemonConnectedDesc')
                    : t(lang, 'settings.daemonDisconnectedDesc')}
                </div>
              </div>

              <button
                type="button"
                disabled={reconnectingDaemon}
                onClick={() => void handleReconnectDaemon()}
                className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px] shrink-0"
              >
                {reconnectingDaemon ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                ) : (
                  <RefreshCw className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                )}
                <span>{t(lang, 'settings.daemonReconnect')}</span>
              </button>
            </div>

            {!daemonOk && (
              <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]">
                <code className="font-mono text-[12px] text-[var(--text-primary)] break-all">
                  {daemonCmd}
                </code>
                <button
                  type="button"
                  onClick={() => void handleCopyDaemonCmd()}
                  className="btn-ghost !min-h-[28px] !px-2 !text-[12px] shrink-0"
                >
                  {copiedDaemonCmd ? (
                    <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" strokeWidth={1.6} />
                  ) : (
                    <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                  )}
                  <span>{copiedDaemonCmd ? t(lang, 'common.copied') : t(lang, 'common.copy')}</span>
                </button>
              </div>
            )}
          </div>
        )}

        {/* Row 1: OS Autostart */}
        <div className="px-5 py-3.5 border-t border-[var(--border-subtle)] flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
              {t(lang, 'settings.autostart')}
            </div>
            <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5">
              {t(lang, 'settings.autostartDesc')}
            </div>
            {state.autostart_report?.detail && (
              <div className="text-[11.5px] text-[var(--text-tertiary)] mt-1 leading-[16px]">
                <span className="font-medium">{t(lang, 'settings.autostartStatus')}:</span>{' '}
                {formatAutostartDetail(state.autostart_report.detail, ru)}
              </div>
            )}
          </div>
          <Switch
            checked={state.autostart}
            onChange={(next) => void updateSettings({ autostart: next })}
            ariaLabel={t(lang, 'settings.autostart')}
          />
        </div>

        <div className="px-5 py-3.5 border-t border-[var(--border-subtle)]"><StartupOptions/></div>

        <div className='px-5 py-3.5 border-t border-[var(--border-subtle)] flex items-center justify-between gap-4'>
          <div className='min-w-0'>
            <div className='text-[13.5px] font-medium text-[var(--text-primary)]'>{t(lang, 'settings.autoFixSites')}</div>
            <div className='text-[12px] text-[var(--text-tertiary)] mt-0.5'>{t(lang, 'settings.autoFixSitesDesc')}</div>
          </div>
          <Switch checked={state.auto_fix_sites ?? true} onChange={(next) => void updateSettings({ auto_fix_sites: next })} ariaLabel={t(lang, 'settings.autoFixSites')} />
        </div>

        {/* Row 2: Start Minimized to Tray */}
        <div
          className={`px-5 py-3.5 border-t border-[var(--border-subtle)] flex items-center justify-between gap-4 transition-opacity ${
            !state.autostart ? 'opacity-50' : ''
          }`}
        >
          <div className="min-w-0">
            <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
              {t(lang, 'settings.startMinimized')}
            </div>
            <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5">
              {t(lang, 'settings.startMinimizedDesc')}
            </div>
          </div>
          <Switch
            checked={state.start_minimized}
            disabled={!state.autostart}
            onChange={(next) => void updateSettings({ start_minimized: next })}
            ariaLabel={t(lang, 'settings.startMinimized')}
          />
        </div>

        {/* Row 3: Minimize Button Behavior (Tray Smart-Unload vs Taskbar Pause) */}
        <div className="px-5 py-3.5 border-t border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
          <div className="flex-1 min-w-0">
            <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
              {t(lang, 'settings.minimizeAction')}
            </div>
            <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-[18px] min-h-[36px]">
              {state.minimize_to_tray
                ? t(lang, 'settings.minimizeTrayDesc')
                : t(lang, 'settings.minimizeTaskbarDesc')}
            </div>
          </div>
          <Tabs
            variant="segmented"
            size="sm"
            ariaLabel={t(lang, 'settings.minimizeAction')}
            value={state.minimize_to_tray ? 'tray' : 'taskbar'}
            onChange={(v) => void updateSettings({ minimize_to_tray: v === 'tray' })}
            items={[
              { id: 'taskbar', label: t(lang, 'settings.minimizeTaskbar') },
              { id: 'tray', label: t(lang, 'settings.minimizeTray') },
            ]}
          />
        </div>

        {/* Row 4: Close Button Behavior (Tray Smart-Unload vs Full Quit) */}
        <div className="px-5 py-3.5 border-t border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
          <div className="flex-1 min-w-0">
            <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
              {t(lang, 'settings.closeAction')}
            </div>
            <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-[18px] min-h-[36px]">
              {state.close_to_tray
                ? t(lang, 'settings.closeTrayDesc')
                : t(lang, 'settings.closeQuitDesc')}
            </div>
          </div>
          <Tabs<'tray' | 'quit'>
            variant="segmented"
            size="sm"
            ariaLabel={t(lang, 'settings.closeAction')}
            value={state.close_to_tray ? 'tray' : 'quit'}
            onChange={(val) => void updateSettings({ close_to_tray: val === 'tray' })}
            items={[
              { id: 'tray', label: t(lang, 'settings.closeTray') },
              { id: 'quit', label: t(lang, 'settings.closeQuit') },
            ]}
          />
        </div>
      </section>

      {/* 3. Updates & Zapret Engine — Unified Two-Row Hairline Panel */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-[14px] font-medium text-[var(--text-primary)]">
            <span className="w-7 h-7 rounded-[8px] bg-[var(--accent-soft)] text-[var(--accent)] flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4" strokeWidth={1.7} />
            </span>
            <div className="min-w-0">
              <div className="leading-tight">{t(lang, 'settings.updates')}</div>
              <div className="text-[11.5px] font-normal text-[var(--text-tertiary)] mt-0.5">
                {ru ? 'Версия ZHub, движок Zapret и проверка релизов' : 'ZHub version, Zapret engine and release checks'}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {state.updates.checked_at && (
              <span className="font-mono text-[12px] text-[var(--text-muted)] tabular-nums">
                {formatRelativeTime(lang, state.updates.checked_at)}
              </span>
            )}
            <button
              type="button"
              disabled={checkingUpdates}
              onClick={handleCheckUpdates}
              className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px]"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 text-[var(--text-secondary)] ${checkingUpdates ? 'animate-spin' : ''}`}
                strokeWidth={1.6}
              />
              <span>{t(lang, 'settings.checkUpdates')}</span>
            </button>
          </div>
        </div>

        {/* Row 0: DPI Engine Selector */}
        <div className="px-5 py-4 border-t border-[var(--border-subtle)] space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4">
            <div className="flex-1 min-w-0">
              <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
                {t(lang, 'settings.engineLabel')}
                <Hint text={isV2 ? t(lang, isLinux ? 'settings.engineV2HintLinux' : 'settings.engineV2Hint')
                  : t(lang, isLinux ? 'settings.engineV1HintLinux' : 'settings.engineV1Hint')}/>
              </div>
            </div>

            <div
              role="radiogroup"
              aria-label={t(lang, 'settings.engineLabel')}
              className="inline-flex p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 shrink-0"
            >
              {(
                [
                  { id: 'zapret2', label: t(lang, 'settings.engineV2') },
                  { id: 'zapret1', label: t(lang, 'settings.engineV1') },
                ] as const
              ).map((opt) => {
                const selected = state.zapret_engine === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    onClick={() => {
                      if (!selected) {
                        void updateSettings({ zapret_engine: opt.id });
                      }
                    }}
                    className={`px-3 py-1 rounded-[7px] text-[12.5px] font-medium transition-colors whitespace-nowrap ${
                      selected
                        ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          <p className="text-[12px] text-[var(--text-tertiary)] leading-snug">
            {t(lang, 'settings.engineBeginnerHint')}
          </p>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="tag-mono gap-1.5 tabular-nums">
              <span
                className="w-1.5 h-1.5 rounded-full"
                style={{
                  backgroundColor: state.zapret_install.v2_installed
                    ? 'var(--status-ok)'
                    : 'var(--status-warn)',
                }}
              />
              <span>
                v2:{' '}
                {state.zapret_install.v2_installed
                  ? state.zapret_install.v2_version || t(lang, 'common.installed')
                  : t(lang, 'common.missing')}
              </span>
            </span>

            <span className="tag-mono gap-1.5 tabular-nums">
              <span
                className="w-1.5 h-1.5 rounded-full"
                style={{
                  backgroundColor: state.zapret_install.v1_installed
                    ? 'var(--status-ok)'
                    : 'var(--status-warn)',
                }}
              />
              <span>
                v1:{' '}
                {state.zapret_install.v1_installed
                  ? state.zapret_install.v1_version || t(lang, 'common.installed')
                  : t(lang, 'common.missing')}
              </span>
            </span>

            {isV2 && (
              <span
                className={`tag-mono gap-1.5 ${
                  state.zapret_install.lua_ready
                    ? '!text-[var(--status-ok)]'
                    : '!text-[var(--status-warn)]'
                }`}
              >
                <span
                  className="w-1.5 h-1.5 rounded-full"
                  style={{
                    backgroundColor: state.zapret_install.lua_ready
                      ? 'var(--status-ok)'
                      : 'var(--status-warn)',
                  }}
                />
                <span>
                  {state.zapret_install.lua_ready
                    ? t(lang, 'settings.luaReady')
                    : t(lang, 'settings.luaMissing')}
                </span>
              </span>
            )}
          </div>
        </div>

        {/* Row 1: Active Zapret Engine Install / Update */}
        <div className="px-5 py-4 border-t border-[var(--border-subtle)] space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex-1 min-w-[220px] space-y-1">
              <div className="flex items-center gap-2 flex-wrap">
                <span
                  className="w-2 h-2 rounded-full shrink-0"
                  style={{
                    backgroundColor: state.zapret_install.installed
                      ? 'var(--status-ok)'
                      : 'var(--status-warn)',
                  }}
                />
                <span className="text-[13.5px] font-medium text-[var(--text-primary)]">
                  {isV2 ? t(lang, 'settings.engineV2') : t(lang, 'settings.engineV1')}
                </span>
                <span
                  className={`tag-mono ${
                    state.zapret_install.installed
                      ? '!text-[var(--status-ok)]'
                      : '!text-[var(--status-warn)]'
                  }`}
                >
                  {state.zapret_install.installed
                    ? t(lang, 'common.installed')
                    : t(lang, 'common.missing')}
                </span>
              </div>

              <div className="text-[12.5px] font-mono tabular-nums text-[var(--text-secondary)]">
                {activeEngineUpdateAvailable && activeEngineLatest ? (
                  <>
                    {activeEngineVersion ?? '—'}
                    <span className="text-[var(--text-muted)]">
                      {' '}
                      → {activeEngineLatest} ({activeEngineRepo})
                    </span>
                  </>
                ) : state.zapret_install.installed ? (
                  <>
                    {activeEngineVersion ?? '—'}
                    <span className="text-[var(--text-muted)]">
                      {' '}
                      · {t(lang, 'settings.upToDate')} ({activeEngineRepo})
                    </span>
                  </>
                ) : (
                  <>
                    {activeEngineVersion ?? '—'}
                    {activeEngineLatest && (
                      <span className="text-[var(--text-muted)]">
                        {' '}
                        → {activeEngineLatest} ({activeEngineRepo})
                      </span>
                    )}
                  </>
                )}
              </div>

              {state.zapret_install.installed && state.zapret_install.missing_files.length === 0 ? (
                <div className="text-[12px] text-[var(--status-ok)]">
                  {ru
                    ? 'Все файлы движка на месте и готовы к работе.'
                    : 'All engine components are installed and ready.'}
                </div>
              ) : state.zapret_install.missing_files.length > 0 ? (
                <div className="text-[12px] text-[var(--status-err)]">
                  {ru ? 'Не хватает файлов: ' : 'Missing files: '}
                  {state.zapret_install.missing_files.join(', ')}
                </div>
              ) : null}
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {!state.zapret_install.installed ? (
                <button
                  type="button"
                  disabled={installingZapret || Boolean(downloadProgress)}
                  onClick={handleInstallZapret}
                  className="btn-primary !min-h-[32px] !px-3 !text-[12.5px]"
                >
                  {installingZapret || downloadProgress ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                  ) : (
                    <Download className="w-3.5 h-3.5" strokeWidth={1.6} />
                  )}
                  <span>{t(lang, isV2 ? 'banner.installV2Now' : 'banner.installV1Now')}</span>
                </button>
              ) : activeEngineUpdateAvailable ? (
                <button
                  type="button"
                  disabled={installingZapret || Boolean(downloadProgress)}
                  onClick={handleInstallZapret}
                  className="btn-primary !min-h-[32px] !px-3 !text-[12.5px]"
                >
                  {installingZapret || downloadProgress ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                  ) : (
                    <Download className="w-3.5 h-3.5" strokeWidth={1.6} />
                  )}
                  <span>{t(lang, isV2 ? 'banner.updateV2Now' : 'banner.updateV1Now')}</span>
                </button>
              ) : confirmCleanReinstall ? (
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={reinstallingClean || state.busy === 'install' || Boolean(downloadProgress)}
                    onClick={async () => {
                      setConfirmCleanReinstall(false);
                      setReinstallingClean(true);
                      try {
                        await useZhubStore.getState().reinstallZapret();
                      } finally {
                        setReinstallingClean(false);
                      }
                    }}
                    className="btn-primary !min-h-[32px] !px-3 !text-[12.5px]"
                  >
                    {lang === 'ru' ? 'Подтвердить сброс' : 'Confirm clean reset'}
                  </button>
                  <button
                    type="button"
                    disabled={reinstallingClean}
                    onClick={() => setConfirmCleanReinstall(false)}
                    className="btn-secondary !min-h-[32px] !px-2.5 !text-[12.5px]"
                  >
                    {lang === 'ru' ? 'Отмена' : 'Cancel'}
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  disabled={installingZapret || reinstallingClean || state.busy === 'install' || Boolean(downloadProgress)}
                  onClick={() => setConfirmCleanReinstall(true)}
                  className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px]"
                >
                  {installingZapret || reinstallingClean || state.busy === 'install' || downloadProgress ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
                  ) : (
                    <RefreshCw className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
                  )}
                  <span>{lang === 'ru' ? 'Переустановить начисто' : 'Clean reinstall'}</span>
                </button>
              )}

              {activeEngineReleaseUrl && (
                <button
                  type="button"
                  onClick={() => openExternalUrl(activeEngineReleaseUrl)}
                  className="btn-ghost !min-h-[32px] !px-2.5 !text-[12.5px]"
                >
                  <span className="sr-only">{t(lang, 'settings.openRelease')}</span>
                  <ArrowUpRight className="w-3.5 h-3.5" strokeWidth={1.6} />
                </button>
              )}
            </div>
          </div>

          <details className="group">
            <summary className="cursor-pointer select-none text-[12px] text-[var(--text-tertiary)] hover:text-[var(--text-secondary)] list-none inline-flex items-center gap-1.5">
              <span className="transition-transform group-open:rotate-90 inline-block">▸</span>
              <span>{ru ? 'Технические подробности' : 'Technical details'}</span>
            </summary>
            <div className="mt-2.5 space-y-2 pt-2 border-t border-[var(--border-subtle)]/70">
              {state.zapret_install.binary_path && (
                <div className="text-[11.5px] font-mono text-[var(--text-muted)] break-all">
                  {state.zapret_install.binary_path}
                </div>
              )}
              <div className="flex flex-wrap gap-1.5">
            {(isLinux
              ? ([
                  [isV2 ? 'nfqws2' : 'nfqws', state.zapret_install.windivert_found],
                  [
                    state.capabilities.firewall_backend || 'nftables',
                    Boolean(state.capabilities.firewall_backend),
                  ],
                  ...(isV2 ? ([['Lua', state.zapret_install.lua_ready]] as const) : []),
                  ['Config', state.zapret_install.config_exists],
                  ['Hostlist', state.zapret_install.hostlist_exists],
                  [
                    state.capabilities.daemon_connected ? 'systemd' : 'Daemon',
                    state.zapret_install.service_active,
                  ],
                ] as const)
              : ([
                  ['WinDivert', state.zapret_install.windivert_found],
                  ['Cygwin', state.zapret_install.cygwin_found],
                  ...(isV2 ? ([['Lua', state.zapret_install.lua_ready]] as const) : []),
                  ['Config', state.zapret_install.config_exists],
                  ['Hostlist', state.zapret_install.hostlist_exists],
                  ['Service', state.zapret_install.service_active],
                ] as const)
            ).map(([label, ok]) => (
              <span key={label} className="tag-mono gap-1.5">
                <span
                  className="w-1.5 h-1.5 rounded-full"
                  style={{
                    backgroundColor: ok ? 'var(--status-ok)' : 'var(--status-warn)',
                  }}
                />
                {label}
              </span>
            ))}

            {state.zapret_install.missing_files.map((f) => (
              <span key={f} className="tag-mono !text-[var(--status-err)]">
                {f}
              </span>
            ))}
              </div>
            </div>
          </details>

          {downloadProgress && (
            <div className="pt-2 space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-[12px]">
                <span className="text-[var(--text-secondary)] truncate">{progressLabel}</span>
                <span className="font-mono tabular-nums text-[var(--text-primary)] shrink-0">
                  {downloadPct}%
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-[var(--bg-input)] overflow-hidden">
                <div
                  className="h-full rounded-full bg-[var(--accent)] transition-[width] duration-200"
                  style={{ width: `${downloadPct}%` }}
                />
              </div>
            </div>
          )}
        </div>

        {/* Row 2: zhub Releases */}
        <div className="px-5 py-4 border-t border-[var(--border-subtle)] flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-1 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span
                className="w-2 h-2 rounded-full shrink-0"
                style={{
                  backgroundColor: state.updates.zhub_update_available
                    ? 'var(--accent)'
                    : 'var(--status-ok)',
                }}
              />
              <span className="text-[13.5px] font-medium text-[var(--text-primary)]">
                {t(lang, 'settings.zhubVersion')}
              </span>
              <span
                className={`tag-mono ${
                  state.updates.zhub_update_available
                    ? '!text-[var(--accent)]'
                    : '!text-[var(--status-ok)]'
                }`}
              >
                {state.updates.zhub_update_available
                  ? t(lang, 'settings.updateAvailable')
                  : t(lang, 'settings.upToDate')}
              </span>
            </div>

            <div className="text-[12.5px] font-mono tabular-nums text-[var(--text-secondary)]">
              <div>
                v{state.version || state.updates.zhub_current}
                {state.updates.zhub_update_available && state.updates.zhub_latest ? (
                  <span className="text-[var(--text-muted)]">
                    {' '}
                    → v{state.updates.zhub_latest.replace(/^v/, '')} (othoryel/zhub)
                  </span>
                ) : (
                  <span className="text-[var(--text-muted)]">
                    {' '}
                    · {t(lang, 'settings.upToDate')} (othoryel/zhub)
                  </span>
                )}
              </div>
              <div className="mt-1 text-[11px] text-[var(--text-tertiary)]">
                IP geolocation by DB-IP · db-ip.com · CC BY 4.0
              </div>
            </div>

            {state.updates.zhub_release_notes && (
              <p className="text-[12.5px] text-[var(--text-tertiary)] leading-relaxed line-clamp-2 pt-0.5">
                {formatReleaseNotesPreview(state.updates.zhub_release_notes)}
              </p>
            )}

            {state.updates.error && (
              <div className="text-[12px] text-[var(--status-err)]">
                {state.updates.error}
              </div>
            )}
          </div>

          {state.updates.zhub_update_available && (
            <button type="button" className="btn-primary shrink-0" onClick={onZHubRelease}>
              {zhubActionLabel}
            </button>
          )}
        </div>
      </section>

      <VpnComponents />

      {/* Diagnostics */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-[14px] font-medium text-[var(--text-primary)]">
            <span className="w-7 h-7 rounded-[8px] bg-[var(--accent-soft)] text-[var(--accent)] flex items-center justify-center shrink-0">
              <Activity className="w-4 h-4" strokeWidth={1.7} />
            </span>
            <div className="min-w-0">
              <div className="leading-tight">{t(lang, 'settings.diagnostics')}</div>
              <div className="text-[11.5px] font-normal text-[var(--text-tertiary)] mt-0.5">
                {ru ? 'Проверка компонентов, прав и сетевой доступности' : 'Component, permission and network checks'}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={runningInstallDiag}
              onClick={handleRunInstallDiag}
              className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px]"
            >
              {runningInstallDiag ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
              ) : (
                <Shield className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
              )}
              <span>{t(lang, 'settings.runDiagInstall')}</span>
            </button>
            <button
              type="button"
              disabled={runningNetDiag}
              onClick={handleRunNetDiag}
              className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px]"
            >
              {runningNetDiag ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
              ) : (
                <Activity className="w-3.5 h-3.5 text-[var(--text-secondary)]" strokeWidth={1.6} />
              )}
              <span>{t(lang, 'settings.runDiagNet')}</span>
            </button>
          </div>
        </div>

        {diagInstall && (
          <DiagnosticList items={diagInstall.items} lang={lang} platform={state.platform} />
        )}

        {diagNet && (
          <div className="border-t border-[var(--border-subtle)]">
            <div className="px-5 py-3 flex flex-wrap items-center gap-2 font-mono text-[12px] tabular-nums">
              <span className="tag-mono">Interface: {diagNet.interface || '—'}</span>
              <span className="tag-mono">IP: {diagNet.local_ip || '—'}</span>
              <span className="tag-mono">DNS: {diagNet.dns_servers.join(', ') || '—'}</span>
              <span className="tag-mono">
                IPv6: {diagNet.ipv6_available ? t(lang, 'common.yes') : t(lang, 'common.no')}
              </span>
              <span
                className={`tag-mono ${
                  diagNet.dns_hijack_suspected
                    ? '!text-[var(--status-err)]'
                    : '!text-[var(--status-ok)]'
                }`}
              >
                DNS hijack:{' '}
                {diagNet.dns_hijack_suspected ? t(lang, 'common.yes') : t(lang, 'common.no')}
              </span>
              <span className="tag-mono">
                Control:{' '}
                {diagNet.control_ms !== null
                  ? `${diagNet.control_ms} ${t(lang, 'common.ms')}`
                  : '—'}
              </span>
            </div>
            <DiagnosticList items={diagNet.items} lang={lang} platform={state.platform} />
          </div>
        )}
      </section>

      {/* Emergency Network Recovery (moved from HomePage) */}
      <SectionCard
        padding="sm"
        title={ru ? 'Аварийное восстановление сети' : 'Emergency network recovery'}
        subtitle={
          ru
            ? 'Если пропал интернет или застряли маршруты — полностью останавливает Zapret, VPN и очищает временные правила.'
            : 'If internet access breaks or routes get stuck, stops Zapret and VPN and clears temporary routing rules.'
        }
        actions={
          <Button
            variant="danger"
            size="sm"
            onClick={() => {
              if (!recoverConfirm) {
                setRecoverConfirm(true);
                return;
              }
              setRecoverConfirm(false);
              void recoverNetwork();
            }}
          >
            {recoverConfirm
              ? ru
                ? 'Точно остановить всё?'
                : 'Really stop everything?'
              : ru
                ? 'Восстановить сеть'
                : 'Recover network'}
          </Button>
        }
      >
        <p className="text-[12px] text-[var(--text-tertiary)] leading-relaxed">
          {ru
            ? 'Ваши сохранённые стратегии, профили VPN и правила приложений не удаляются.'
            : 'Your saved strategies, VPN profiles, and app routing rules are preserved.'}
        </p>
      </SectionCard>
      </div>

      {/* Tab: History */}
      <div hidden={settingsTab !== 'history'}>
        <HistoryPage embedded />
      </div>

      {/* Tab: Backup & Updates */}
      <div hidden={settingsTab !== 'backup'} className="space-y-4">
      {!isTauri() ? (
        <section className="surface-card px-5 py-4">
          <h2 className="font-semibold text-sm">{ru ? 'Резервная копия' : 'Backup'}</h2>
          <p className="mt-1 text-[13px] text-[var(--text-secondary)]">
            {ru ? 'Создавать и восстанавливать резервные копии можно в приложении ZHub.' : 'Create and restore backups in the ZHub desktop app.'}
          </p>
        </section>
      ) : (
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="flex items-center flex-wrap gap-3 px-5 py-4 border-b border-[var(--border-subtle)]">
          <div className="grid place-items-center w-9 h-9 rounded-xl bg-[var(--accent-soft)] text-[var(--accent)]">
            <Lock size={17} />
          </div>
          <div className="flex-1 min-w-[180px]">
            <div className="flex items-center gap-2 font-semibold text-sm">
              {ru ? 'Резервная копия' : 'Backup'}
              <Hint text={ru ? 'В копии есть ключи VPN. Пароль защищает их при переносе. Без него восстановить данные нельзя.' : 'The backup contains VPN credentials. Keep your password safe. You need it to restore your data.'} />
            </div>
            <p className="text-xs text-[var(--text-secondary)] mt-1">
              {ru ? 'Настройки, правила и профили VPN в зашифрованном файле .zhub' : 'Settings, rules and VPN profiles in an encrypted .zhub file'}
            </p>
          </div>
          <div className="flex p-1 rounded-lg bg-[var(--bg-input)] border border-[var(--border-subtle)]">
            {[false,true].map(mode => (
              <button key={String(mode)} aria-pressed={restore === mode} disabled={exporting || importing}
                className="px-3 py-1.5 rounded-md text-xs font-medium text-[var(--text-secondary)] aria-pressed:bg-[var(--accent-soft)] aria-pressed:text-[var(--accent)]"
                onClick={() => {
                  if (restore === mode) return;
                  setRestore(mode); setExported(''); setPaste(false); setImportBlob(''); setFileName('');
                  setPassphrase(''); setShowPassphrase(false); setBackupError('');
                }}>
                {mode ? (ru ? 'Восстановить' : 'Restore') : (ru ? 'Создать' : 'Create')}
              </button>
            ))}
          </div>
        </div>
        <div className="px-5 py-4 space-y-3">
          {restore && <>
            <div className="flex items-center gap-3">
              {paste ? (
                <input type="password" autoComplete="off" disabled={importing} maxLength={2097152} className="input-field flex-1 min-w-0"
                  aria-label={ru ? 'Код копии' : 'Backup code'}
                  placeholder={ru ? 'Вставьте код копии' : 'Paste backup code'}
                  value={importBlob} onChange={e => setImportBlob(e.target.value.trim())} />
              ) : (
                <button className="btn-secondary flex-1 min-w-0 !border-dashed" disabled={importing} onClick={() => void browseLocalFile('backup', fileInputRef.current, lang === 'ru', handleFilePick, setBackupError)}>
                  <FileUp size={15} /><span className="truncate">{fileName || (ru ? 'Выбрать файл .zhub' : 'Choose .zhub file')}</span>
                </button>
              )}
              <input ref={fileInputRef} type="file" hidden accept=".zhub,.txt" onChange={e => { const f = e.target.files?.[0]; e.target.value = ""; if (f) void handleFilePick(f); }} />
              <button className="btn-ghost text-xs" disabled={importing} onClick={() => {
                setPaste(!paste); setFileName(''); setImportBlob(''); setBackupError('');
              }}>{paste ? (ru ? 'Из файла' : 'Use file') : (ru ? 'Вставить код' : 'Paste code')}</button>
            </div>
            <BackupRestoreNotice ru={ru} error={backupError}/>
          </>}
          <div className="flex items-end gap-3">
            <div className="flex-1 min-w-0">
              <label htmlFor="backup-password" className="block text-xs text-[var(--text-secondary)] mb-2">
                {restore ? (ru ? 'Пароль от копии' : 'Backup password') : (ru ? 'Придумайте пароль · минимум 12 символов' : 'Create a password · at least 12 characters')}
              </label>
              <div className="relative">
                <input id="backup-password" className="input-field !pr-10" placeholder="••••••••••••"
                  autoComplete={restore ? 'current-password' : 'new-password'} disabled={importing || exporting}
                  type={showPassphrase ? 'text' : 'password'} value={passphrase} onChange={e => { setPassphrase(e.target.value); setExported(''); }} />
                <button className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)]"
                  aria-label={showPassphrase ? (ru ? 'Скрыть пароль' : 'Hide password') : (ru ? 'Показать пароль' : 'Show password')}
                  onClick={() => setShowPassphrase(!showPassphrase)}>
                  {showPassphrase ? <EyeOff size={16}/> : <Eye size={16}/>}
                </button>
              </div>
            </div>
            <button className="btn-primary !min-h-[38px]" disabled={exporting || importing || (restore ? !passphrase || !importBlob.trim() : !passphraseValid)}
              aria-describedby={restore ? 'backup-restore-warning' : undefined}
              onClick={restore ? handleImportBackup : handleExportBackup}>
              {exporting || importing ? <Loader2 className="animate-spin" size={15}/> : restore ? <Upload size={15}/> : <Download size={15}/>}
              {restore ? (ru ? 'Восстановить копию' : 'Restore backup') : (ru ? 'Скачать .zhub' : 'Download .zhub')}
            </button>
          </div>
          {exported && !restore && (
            <div className="flex items-center gap-2 text-xs text-[var(--text-secondary)]">
              <CheckCircle2 size={15} className="text-[var(--status-ok)]"/>
              <span className="flex-1">{ru ? 'Копия готова' : 'Backup ready'}</span>
              <button className="btn-ghost" onClick={() => handleDownloadBackupFile(exported)}>
                {ru ? 'Скачать ещё раз' : 'Download again'}
              </button>
              <button className="btn-ghost" onClick={async () => {
                try {
                  await navigator.clipboard.writeText(exported);
                  showToast(ru ? 'Код скопирован' : 'Code copied', 'ok');
                } catch {
                  showToast(ru ? 'Буфер обмена недоступен' : 'Clipboard unavailable', 'error');
                }
              }}><Copy size={14}/>{ru ? 'Копировать код' : 'Copy code'}</button>
            </div>
          )}
        </div>
      </section>
      )}
      </div>
    </div>
  );
}

function formatAutostartDetail(detail: string, ru: boolean): string {
  const lower = detail.trim().toLowerCase();
  if (!lower) return '';
  if (lower.includes('autostart is enabled') || lower.includes('registry autostart is enabled')) {
    return ru ? 'включён в автозагрузке Windows' : 'Enabled in Windows startup';
  }
  if (lower.includes('autostart is disabled') || lower.includes('registry autostart is disabled')) {
    return ru ? 'выключен' : 'Disabled';
  }
  if (lower.includes('xdg autostart') && lower.includes('enabled')) {
    return ru ? 'включён в автозагрузке системы' : 'Enabled in system autostart';
  }
  if (lower.includes('xdg autostart') && lower.includes('disabled')) {
    return ru ? 'выключен' : 'Disabled';
  }
  return detail;
}

function formatReleaseNotesPreview(raw: string): string {
  return raw
    .replace(/^#{1,6}\s+/gm, '')
    .replace(/\*\*(.+?)\*\*/g, '$1')
    .replace(/__(.+?)__/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/^\s*[-*]\s+/gm, '• ')
    .replace(/\s+/g, ' ')
    .trim();
}
