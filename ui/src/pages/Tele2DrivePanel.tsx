import { create } from 'zustand';
import { useEffect, useRef, useState } from 'react';
import {
  ArrowUpRight,
  Check,
  Copy,
  Download,
  HardDrive,
  Loader2,
  Play,
  Power,
  RefreshCw,
  Save,
} from 'lucide-react';
import { api, openExternalUrl } from '../api';
import { Button, Disclosure, StatusBadge, Switch } from '../components/ui';
import { t } from '../i18n';
import { useZhubStore } from '../store';
import type { TgProxySettingsPatch, TgProxyStatus } from '../types';

const release = 'https://github.com/Mahmud0808/TeleDrive/releases/latest';
const preference = 'zhub.tele2drive.expanded';

const useDriveInstall = create<{
  progress: number | null;
  finished: boolean;
  current: boolean;
  errorCode: string;
  install: () => Promise<void>;
}>((set, get) => ({
  progress: null,
  finished: false,
  current: false,
  errorCode: '',
  async install() {
    if (get().progress !== null) return;
    set({ progress: 0, finished: false, errorCode: '' });
    try {
      const downloaded = await api.installTele2drive((progress) => set({ progress }));
      set({ finished: true, current: !downloaded });
    } catch (e) {
      set({ errorCode: String(e) });
    } finally {
      set({ progress: null });
    }
  },
}));

export function Tele2DrivePanel({
  tg,
  linux,
  copied,
  onCopy,
}: {
  tg: TgProxyStatus;
  linux: boolean;
  copied: boolean;
  onCopy: () => void;
}) {
  const lang = useZhubStore((s) => s.lang);
  const update = useZhubStore((s) => s.updateTgProxySettings);
  const replace = useZhubStore((s) => s.replaceTele2DriveConfig);
  const tr = (ru: string, en: string) => (lang === 'ru' ? ru : en);

  const [expanded, setExpanded] = useState(() => {
    try {
      return localStorage.getItem(preference) === '1';
    } catch {
      return false;
    }
  });
  const [busy, setBusy] = useState(false);
  const { progress, finished, current, errorCode, install } = useDriveInstall();
  const [verInfo, setVerInfo] = useState<{
    installed: boolean;
    current: string | null;
    latest: string | null;
    update: boolean;
  }>({ installed: false, current: null, latest: null, update: false });
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [checkedOnline, setCheckedOnline] = useState(false);
  const [confirmReplace, setConfirmReplace] = useState(false);
  const [checkError, setCheckError] = useState('');
  const [port, setPort] = useState(String(tg.settings.port));
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => setPort(String(tg.settings.port)), [tg.settings.port]);
  useEffect(() => {
    let active = true;
    void api
      .tele2driveVersionInfo(false)
      .then((info) => {
        if (!active) return;
        setVerInfo((prev) => ({
          installed: info.installed,
          current: info.current,
          latest: prev.latest,
          update:
            checkedOnline && prev.latest
              ? info.current !== prev.latest
                ? prev.update
                : false
              : info.update,
        }));
      })
      .catch(() => {
        void api
          .tele2driveInstalled()
          .then((ok) => {
            if (active) setVerInfo((prev) => ({ ...prev, installed: ok }));
          })
          .catch(() => {});
      });
    return () => {
      active = false;
    };
  }, [finished, checkedOnline]);

  const checkForUpdates = async () => {
    if (checkingUpdate) return;
    setCheckingUpdate(true);
    setCheckError('');
    try {
      const info = await api.tele2driveVersionInfo(true);
      if (!mountedRef.current) return;
      setVerInfo(info);
      setCheckedOnline(true);
    } catch {
      if (!mountedRef.current) return;
      setCheckError(
        tr(
          'Не удалось проверить обновления. Проверьте доступ к GitHub.',
          'Could not check for updates. Check GitHub access.',
        ),
      );
    } finally {
      if (mountedRef.current) setCheckingUpdate(false);
    }
  };

  const installed = verInfo.installed;
  const bridge = tg.settings.tele2drive_bridge ?? true;
  const info = tg.tele2drive;
  const conflict = bridge && tg.running && info?.state === 'conflict';
  const failed = bridge && tg.running && info?.state === 'error';
  const ready = bridge && tg.running && info?.state === 'published' && info.listener_ok;
  const label = !bridge
    ? tr('Мост выключен', 'Bridge off')
    : !tg.running
      ? tr('Прокси выключен', 'Proxy off')
      : conflict
        ? tr('Конфликт настроек', 'Config conflict')
        : failed
          ? tr('Ошибка моста', 'Bridge error')
          : ready
            ? tr('Мост готов', 'Bridge ready')
            : tr('Ожидание прокси', 'Waiting for proxy');
  const statusTone = ready ? 'ok' : conflict || failed ? 'warn' : 'muted';
  const valid = /^\d{1,5}$/.test(port) && Number(port) >= 1024 && Number(port) <= 65535;
  const changed = Number(port) !== tg.settings.port;
  const host = tg.host === '0.0.0.0' ? '127.0.0.1' : tg.host === '::' ? '::1' : tg.host;

  const errors: Record<string, string> = {
    release: tr(
      'В последнем выпуске нет подходящего проверяемого пакета.',
      'No verifiable package for this platform.',
    ),
    network: tr(
      'Не удалось скачать клиент. Проверьте доступ к GitHub.',
      'Download failed. Check access to GitHub.',
    ),
    storage: tr(
      'Не удалось записать файл. Проверьте права и свободное место.',
      'Cannot write the file. Check permissions and free space.',
    ),
    desktop: tr(
      'TeleDrive скачан, но не удалось добавить его в меню приложений. Проверьте права на домашний каталог.',
      'TeleDrive was downloaded, but could not be added to the app menu. Check home directory permissions.',
    ),
    integrity: tr(
      'Файл не прошёл проверку SHA-256. Установка остановлена.',
      'SHA-256 verification failed. Installation stopped.',
    ),
    unknown_version: tr(
      'TeleDrive найден, но определить версию не удалось. Проверьте обновления в самом TeleDrive.',
      'Unable to determine the installed version. Check for updates in TeleDrive.',
    ),
    running: tr(
      'TeleDrive уже запущен. Откройте его окно через значок в трее.',
      'TeleDrive is already running. Open it from the system tray.',
    ),
    appimage: tr(
      'Не удалось открыть AppImage. Проверьте FUSE или переустановите клиент.',
      'Unable to open the AppImage. Check FUSE or reinstall.',
    ),
    launch: tr('Не удалось запустить приложение.', 'Could not launch the application.'),
    platform: tr('Нужна Windows или Linux x64.', 'Windows or Linux x64 required.'),
    busy: tr('Установка уже идёт.', 'Installation already in progress.'),
    cancelled: tr(
      'Мастер закрылся без завершения установки.',
      'Setup closed without completing the installation.',
    ),
  };
  const error = errorCode
    ? errors[errorCode] ?? tr('Не удалось установить клиент.', 'Installation failed.')
    : '';

  async function save(patch: TgProxySettingsPatch) {
    setBusy(true);
    try {
      await update(patch);
    } finally {
      setBusy(false);
    }
  }
  async function replaceConfig() {
    setConfirmReplace(false);
    setBusy(true);
    try {
      await replace();
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  }

  const action = !tg.running;
  const versionBadgeText = verInfo.current
    ? `v${verInfo.current}`
    : installed
      ? tr('Установлен', 'Installed')
      : tr('Не установлен', 'Not installed');

  return (
    <Disclosure
      variant="card"
      snowSurface
      controlsId="drive-settings"
      open={expanded}
      onOpenChange={(next) => {
        setExpanded(next);
        try {
          localStorage.setItem(preference, next ? '1' : '0');
        } catch {
          /* private browsing */
        }
      }}
      icon={
        <HardDrive
          className="w-[18px] h-[18px] text-[var(--accent)]"
          strokeWidth={1.6}
          aria-hidden="true"
        />
      }
      title={
        <span className="inline-flex flex-wrap items-center gap-2">
          <span>TeleDrive</span>
          <span className="tag-mono">{versionBadgeText}</span>
        </span>
      }
      subtitle={tr(
        'Клиент облачного диска поверх Telegram и мост с локальным прокси.',
        'Telegram cloud drive client and local proxy bridge.',
      )}
      status={
        <StatusBadge
          tone={statusTone}
          dot
          label={
            progress !== null
              ? progress < 100
                ? `${progress}%`
                : tr('Установка…', 'Installing…')
              : label
          }
        />
      }
    >
      <div className="divide-y divide-[var(--border-subtle)] text-[13px]">
        <div className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium text-[var(--text-primary)]">
                {tr('Клиент TeleDrive', 'TeleDrive client')}
              </span>
              <span className="tag-mono">{versionBadgeText}</span>
              {checkedOnline && verInfo.latest ? (
                <span
                  className={`text-[12px] font-mono ${
                    verInfo.update ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'
                  }`}
                >
                  {verInfo.update
                    ? `${tr('Доступна', 'Available')} v${verInfo.latest}`
                    : tr('Актуальная версия', 'Up to date')}
                </span>
              ) : null}
            </div>
            <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
              {installed
                ? tr(
                    'Клиент установлен. Можно проверить наличие обновлений на GitHub.',
                    'Client is installed. You can check GitHub for updates.',
                  )
                : linux
                  ? tr(
                      'AppImage для Linux x64 · последний выпуск. Для запуска может понадобиться FUSE.',
                      'Linux x64 AppImage · latest release. FUSE may be required.',
                    )
                  : tr(
                      'Windows x64 · последний выпуск. Откроется мастер установки.',
                      'Windows x64 · latest release. Opens the installation wizard.',
                    )}
            </p>
            <button
              type="button"
              className="inline-flex items-center gap-1 text-[12px] text-[var(--accent)] hover:underline"
              onClick={() => void openExternalUrl(release)}
            >
              <span>GitHub · Mahmud0808/TeleDrive</span>
              <ArrowUpRight className="w-3 h-3" strokeWidth={1.7} aria-hidden="true" />
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {installed && linux ? (
              <Button
                variant="secondary"
                size="sm"
                disabled={progress !== null}
                onClick={() => {
                  useDriveInstall.setState({ errorCode: '' });
                  void api
                    .openTele2drive()
                    .catch((e) => useDriveInstall.setState({ errorCode: String(e) }));
                }}
              >
                <Play className="w-3.5 h-3.5" strokeWidth={1.7} aria-hidden="true" />
                <span>{tr('Открыть', 'Open')}</span>
              </Button>
            ) : null}

            {installed ? (
              <Button
                variant="secondary"
                size="sm"
                disabled={checkingUpdate || progress !== null}
                onClick={() => void checkForUpdates()}
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${checkingUpdate ? 'animate-spin' : ''}`}
                  strokeWidth={1.7}
                  aria-hidden="true"
                />
                <span>{tr('Проверить обновления', 'Check for updates')}</span>
              </Button>
            ) : null}

            {!installed || verInfo.update || progress !== null ? (
              <Button
                variant={verInfo.update ? 'primary' : 'secondary'}
                size="sm"
                disabled={progress !== null}
                onClick={() => void install()}
              >
                {progress !== null ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.7} aria-hidden="true" />
                ) : (
                  <Download className="w-3.5 h-3.5" strokeWidth={1.7} aria-hidden="true" />
                )}
                <span>
                  {progress !== null
                    ? progress === 100
                      ? tr('Установка…', 'Installing…')
                      : progress === 0
                        ? tr('Проверка…', 'Checking…')
                        : `${progress}%`
                    : verInfo.update
                      ? tr('Установить обновление', 'Install update')
                      : tr('Установить', 'Install')}
                </span>
              </Button>
            ) : null}
          </div>
        </div>

        {checkError ? (
          <p className="px-4 py-2.5 text-[12px] text-[var(--status-err)]" role="alert">
            {checkError}
          </p>
        ) : null}

        {progress !== null ? (
          <div className="px-4 py-2">
            <progress
              className="block w-full h-1.5 accent-[var(--accent)]"
              max="100"
              value={progress}
              aria-label={tr('Загрузка клиента', 'Downloading client')}
            />
          </div>
        ) : null}

        {error ? (
          <p className="px-4 py-2.5 text-[12px] text-[var(--status-err)]" role="alert">
            {error}
          </p>
        ) : null}

        {finished && !error ? (
          <p className="px-4 py-2.5 text-[12px] text-[var(--status-ok)]" role="status">
            {current
              ? tr('Установлена актуальная версия TeleDrive.', 'TeleDrive is up to date.')
              : linux
                ? tr('TeleDrive добавлен в меню приложений. Нажмите «Открыть».', 'TeleDrive was added to the app menu. Select Open.')
                : tr(
                    'Мастер закрыт. После установки запустите TeleDrive из меню «Пуск».',
                    'Setup closed. After installation, run TeleDrive from Start.',
                  )}
          </p>
        ) : null}

        <div className="px-4 py-3.5">
          <Switch
            checked={bridge}
            disabled={busy}
            ariaLabel={t(lang, 'tg.tele2driveTitle')}
            label={tr('Мост с TG WS Proxy', 'TG WS Proxy bridge')}
            description={tr(
              'Сохраняет локальный конфиг. Для TeleDrive скопируйте ссылку ниже.',
              'Publishes local settings. Copy the link below into TeleDrive.',
            )}
            onChange={() => void save({ tele2drive_bridge: !bridge })}
          />
        </div>

        {conflict ? (
          <div className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3 bg-[var(--status-warn-soft)]/50">
            <p className="text-[12.5px] text-[var(--status-warn)] flex-1 min-w-[200px]">
              {tr(
                'Найден чужой конфиг. Перед заменой ZHub сохранит резервную копию.',
                'Existing config detected. ZHub will back it up before replacing it.',
              )}
            </p>
            {confirmReplace ? (
              <div className="flex items-center gap-2 shrink-0">
                <Button variant="primary" size="sm" disabled={busy} onClick={() => void replaceConfig()}>
                  {tr('Подтвердить', 'Confirm')}
                </Button>
                <Button variant="ghost" size="sm" disabled={busy} onClick={() => setConfirmReplace(false)}>
                  {tr('Отмена', 'Cancel')}
                </Button>
              </div>
            ) : (
              <Button variant="secondary" size="sm" disabled={busy} onClick={() => setConfirmReplace(true)}>
                {t(lang, 'tg.tele2driveReplace')}
              </Button>
            )}
          </div>
        ) : null}

        {failed ? (
          <p className="px-4 py-2.5 text-[12px] text-[var(--status-err)]" role="alert">
            {tr(
              'Не удалось создать конфиг. Проверьте права на папку.',
              'Unable to create the config. Check folder permissions.',
            )}
          </p>
        ) : null}

        <form
          className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (!busy && valid && (action || changed)) {
              void save({
                port: Number(port),
                ...(action ? { enabled: true, tele2drive_bridge: true } : {}),
              });
            }
          }}
        >
          <div className="min-w-0 flex-1">
            <label htmlFor="drive-port" className="text-[13px] font-medium text-[var(--text-primary)]">
              {tr('Порт прокси', 'Proxy port')}
            </label>
            <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5">
              {tr('Общий для Telegram и TeleDrive ·', 'Shared by Telegram and TeleDrive ·')} {host}
            </p>
            {!valid ? (
              <p role="alert" className="text-[12px] text-[var(--status-warn)] mt-1">
                {tr('Введите порт от 1024 до 65535.', 'Enter a port between 1024 and 65535.')}
              </p>
            ) : null}
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <input
              id="drive-port"
              inputMode="numeric"
              autoComplete="off"
              value={port}
              onChange={(e) => setPort(e.target.value)}
              aria-invalid={!valid}
              disabled={busy}
              className="input-field !w-[96px] font-mono tabular-nums"
            />
            {action || changed ? (
              <Button type="submit" variant="primary" size="sm" disabled={busy || !valid}>
                {busy ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.7} />
                ) : action ? (
                  <Power className="w-3.5 h-3.5" strokeWidth={1.7} />
                ) : (
                  <Save className="w-3.5 h-3.5" strokeWidth={1.7} />
                )}
                <span>
                  {action
                    ? !bridge && !tg.running
                      ? tr('Включить прокси и мост', 'Enable proxy and bridge')
                      : tr('Включить прокси', 'Enable proxy')
                    : tr('Применить', 'Apply')}
                </span>
              </Button>
            ) : null}
          </div>
        </form>

        <div className="px-4 py-3.5 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1 text-[12px] text-[var(--text-secondary)] leading-relaxed">
            <div className="text-[13px] font-medium text-[var(--text-primary)]">
              {tr('Подключение в TeleDrive', 'Connect in TeleDrive')}
            </div>
            <p>
              {tr(
                'Импортируйте ссылку в настройках прокси TeleDrive и выберите MTProto. После смены порта или секрета повторите.',
                'Import the link in TeleDrive proxy settings and select MTProto. Repeat after changing port or secret.',
              )}
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            disabled={!tg.running || !tg.tme_link || changed || !valid || busy}
            onClick={onCopy}
          >
            {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? tr('Скопировано', 'Copied') : tr('Скопировать ссылку', 'Copy link')}</span>
          </Button>
        </div>

        {info?.config_path ? (
          <div className="px-4 py-3">
            <Disclosure variant="inline" title={tr('Путь к конфигу', 'Config path')}>
              <code className="block text-[12px] font-mono text-[var(--text-secondary)] break-all px-2.5 py-2 rounded-[var(--control-radius)] bg-[var(--bg-input)] border border-[var(--border-subtle)]">
                {info.config_path}
              </code>
            </Disclosure>
          </div>
        ) : null}
      </div>
    </Disclosure>
  );
}
