import { create } from 'zustand';
import { useEffect, useState } from 'react';
import {
  Check,
  ChevronDown,
  Copy,
  Download,
  ExternalLink,
  HardDrive,
  Loader2,
  Play,
  Power,
  Save,
} from 'lucide-react';
import { api, openExternalUrl } from '../api';
import { t } from '../i18n';
import { useZhubStore } from '../store';
import type { TgProxySettingsPatch, TgProxyStatus } from '../types';
import './Tele2DrivePanel.css';

const release = 'https://github.com/Mahmud0808/TeleDrive/releases/latest';
const preference = 'zhub.tele2drive.expanded';

// The client download can outlive a visit to the Telegram page.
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
  const [installed, setInstalled] = useState(false);

  const [port, setPort] = useState(String(tg.settings.port));
  useEffect(() => setPort(String(tg.settings.port)), [tg.settings.port]);
  useEffect(() => {
    let active = true;
    void api
      .tele2driveInstalled()
      .then((ok) => {
        if (active) setInstalled(ok);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [finished]);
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
    integrity: tr(
      'Файл не прошёл проверку SHA-256. Установка остановлена.',
      'SHA-256 verification failed. Installation stopped.',
    ),
    unknown_version: tr(
      'TeleDrive найден, но определить версию не удалось. Проверьте обновления в самом TeleDrive.',
      'Unable to determine the installed version. Check for updates in TeleDrive.',
    ),
    running: tr('TeleDrive уже запущен. Откройте его окно через значок в трее.', 'TeleDrive is already running. Open it from the system tray.'),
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
    ? (errors[errorCode] ?? tr('Не удалось установить клиент.', 'Installation failed.'))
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
    if (!window.confirm(t(lang, 'tg.tele2driveReplaceConfirm'))) return;
    setBusy(true);
    try {
      await replace();
    } finally {
      setBusy(false);
    }
  }
  const action = !tg.running;
  return (
    <section className="surface-card drive-panel" data-snow-surface="true">
      <button
        type="button"
        className="drive-heading"
        aria-expanded={expanded}
        aria-controls="drive-settings"
        onClick={() => {
          setExpanded(!expanded);
          try {
            localStorage.setItem(preference, expanded ? '0' : '1');
          } catch {
            /* Private browsing. */
          }
        }}
      >
        <HardDrive size={19} className="text-[var(--accent)]" />
        <strong>TeleDrive</strong>
        <span className="drive-status" data-state={ready ? 'ok' : conflict || failed ? 'warn' : 'idle'}>
          {progress !== null ? (progress < 100 ? progress + '%' : tr('Установка…', 'Installing…')) : label}
        </span>
        <ChevronDown size={16} className={expanded ? 'rotate-180' : ''} />
      </button>
      {expanded && (
        <div id="drive-settings">
          <div className="drive-line">
            <div>
              <strong>{tr('Клиент TeleDrive', 'TeleDrive client')}</strong>
              <p>
                {installed
                  ? tr('Клиент найден.', 'Client detected.')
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
              <button type="button" className="drive-source" onClick={() => void openExternalUrl(release)}>
                GitHub · Mahmud0808/TeleDrive <ExternalLink size={12} />
              </button>
            </div>
            {installed && linux && (
              <button
                className="btn-secondary"
                type="button"
                disabled={progress !== null}
                onClick={() => {
                  useDriveInstall.setState({ errorCode: '' });
                  void api.openTele2drive().catch((e) => useDriveInstall.setState({ errorCode: String(e) }));
                }}
              >
                <Play size={14} />
                {tr('Открыть', 'Open')}
              </button>
            )}
            <button
              type="button"
              disabled={progress !== null}
              className="btn-secondary"
              onClick={() => void install()}
            >
              {progress !== null ? <Loader2 size={15} className="animate-spin" /> : <Download size={15} />}
              {progress !== null
                ? progress === 100
                  ? tr('Установка…', 'Installing…')
                  : progress === 0 ? tr('Проверка…', 'Checking…') : progress + '%'
                : installed
                  ? tr('Обновить', 'Update')
                  : tr('Установить', 'Install')}
            </button>
          </div>
          {progress !== null && (
            <progress
              className="drive-progress"
              max="100"
              value={progress}
              aria-label={tr('Загрузка клиента', 'Downloading client')}
            />
          )}
          {error && (
            <p className="drive-message text-[var(--status-err)]" role="alert">
              {error}
            </p>
          )}
          {finished && !error && (
            <p className="drive-message" role="status">
              {current
                ? tr('Установлена актуальная версия TeleDrive.', 'TeleDrive is up to date.')
                : linux
                ? tr('AppImage готов. Нажмите «Открыть».', 'AppImage ready. Select Open.')
                : tr(
                    'Мастер закрыт. После установки запустите TeleDrive из меню «Пуск».',
                    'Setup closed. After installation, run TeleDrive from Start.',
                  )}
            </p>
          )}
          <div className="drive-line">
            <div>
              <strong>{tr('Мост с TG WS Proxy', 'TG WS Proxy bridge')}</strong>
              <p>
                {tr(
                  'Сохраняет локальный конфиг. Для TeleDrive скопируйте ссылку ниже.',
                  'Publishes local settings. Copy the link below into TeleDrive.',
                )}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-label={t(lang, 'tg.tele2driveTitle')}
              aria-checked={bridge}
              disabled={busy}
              className="drive-switch"
              onClick={() => void save({ tele2drive_bridge: !bridge })}
            >
              <span />
            </button>
          </div>
          {conflict && (
            <div className="drive-line drive-warning">
              <p>
                {tr(
                  'Найден чужой конфиг. Перед заменой ZHub сохранит резервную копию.',
                  'Existing config detected. ZHub will back it up before replacing it.',
                )}
              </p>
              <button
                type="button"
                className="btn-secondary"
                disabled={busy}
                onClick={() => void replaceConfig()}
              >
                {t(lang, 'tg.tele2driveReplace')}
              </button>
            </div>
          )}
          {failed && (
            <p className="drive-message text-[var(--status-err)]" role="alert">
              {tr(
                'Не удалось создать конфиг. Проверьте права на папку.',
                'Unable to create the config. Check folder permissions.',
              )}
            </p>
          )}
          <form
            className="drive-line drive-port"
            onSubmit={(e) => {
              e.preventDefault();
              if (!busy && valid && (action || changed))
                void save({
                  port: Number(port),
                  ...(action ? { enabled: true, tele2drive_bridge: true } : {}),
                });
            }}
          >
            <div>
              <label htmlFor="drive-port">{tr('Порт прокси', 'Proxy port')}</label>
              <p>
                {tr('Общий для Telegram и TeleDrive ·', 'Shared by Telegram and TeleDrive ·')} {host}
              </p>
              {!valid && (
                <p role="alert" style={{ color: 'var(--status-warn)' }}>
                  {tr('Введите порт от 1024 до 65535.', 'Enter a port between 1024 and 65535.')}
                </p>
              )}
            </div>
            <input
              id="drive-port"
              inputMode="numeric"
              autoComplete="off"
              value={port}
              onChange={(e) => setPort(e.target.value)}
              aria-invalid={!valid}
              disabled={busy}
            />
            {(action || changed) && (
              <button type="submit" className="btn-primary" disabled={busy || !valid}>
                {busy ? (
                  <Loader2 className="animate-spin" size={15} />
                ) : action ? (
                  <Power size={15} />
                ) : (
                  <Save size={15} />
                )}
                {action
                  ? !bridge && !tg.running
                    ? tr('Включить прокси и мост', 'Enable proxy and bridge')
                    : tr('Включить прокси', 'Enable proxy')
                  : tr('Применить', 'Apply')}
              </button>
            )}
          </form>
          <div className="drive-line drive-help">
            <div>
              <strong>{tr('Подключение в TeleDrive', 'Connect in TeleDrive')}</strong>
              <p>
                {tr(
                  'В настройках прокси TeleDrive импортируйте ссылку, выберите добавленный MTProto и включите прокси. После смены порта или секрета повторите эти шаги.',
                  'In TeleDrive proxy settings, import the link, select the new MTProto entry and enable the proxy. Repeat after changing the port or secret.',
                )}
              </p>
              <p>
                {tr(
                  'До входа проверка может занять 8 секунд и показывает только доступность порта. После входа повторите проверку связи с Telegram.',
                  'Before sign-in, the check can take 8 seconds and only tests port reachability. Test again after sign-in to confirm Telegram connectivity.',
                )}
              </p>
              <p>
                {tr(
                  'Ссылка содержит секрет. Не отправляйте её другим.',
                  'The link contains a secret. Do not share it.',
                )}
              </p>
            </div>
            <button
              type="button"
              className="btn-secondary"
              disabled={!tg.running || !tg.tme_link || changed || !valid || busy}
              onClick={onCopy}
            >
              {copied ? <Check size={15} /> : <Copy size={15} />}
              {copied ? tr('Скопировано', 'Copied') : tr('Скопировать ссылку', 'Copy link')}
            </button>
          </div>
          {info?.config_path && (
            <details className="drive-path">
              <summary>{tr('Путь к конфигу', 'Config path')}</summary>
              <code>{info.config_path}</code>
            </details>
          )}
        </div>
      )}
    </section>
  );
}
