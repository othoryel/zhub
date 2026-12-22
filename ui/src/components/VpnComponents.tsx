import { useEffect, useRef, useState } from 'react';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { ArrowUpRight, Download, Loader2, RefreshCw, Shield } from 'lucide-react';
import { openExternalUrl } from '../api';
import { useZhubStore } from '../store';
import type { AppState } from '../types';
import { Hint } from './Hint';
import { Button, Tooltip } from './ui';

type Version = { found: boolean; current?: string; latest?: string; update: boolean };
type Versions = Record<string, Version>;

export function VpnComponents() {
  const state = useZhubStore((s) => s.state);
  const ru = useZhubStore((s) => s.lang) === 'ru';
  const toast = useZhubStore((s) => s.showToast);
  const installingSingbox = useZhubStore((s) => s.installingSingbox);
  const installSingbox = useZhubStore((s) => s.installSingbox);
  const [versions, setVersions] = useState<Versions>({});
  const progress = useZhubStore((s) => s.downloadProgress);
  const [busy, setBusy] = useState('');
  const [checked, setChecked] = useState(false);
  const generation = useRef(0);
  const linux = state?.platform === 'linux';
  const items = [
    {
      id: 'singbox',
      name: 'sing-box',
      repo: 'SagerNet/sing-box',
      present: state?.capabilities.singbox_found,
      note: ru
        ? 'Для подписок, WireGuard и маршрутизации приложений. Загрузка с GitHub с проверкой SHA-256.'
        : 'Subscriptions, WireGuard and app routing. Verified GitHub download.',
    },
    {
      id: 'amneziawg',
      name: 'AmneziaWG',
      repo: linux ? 'amnezia-vpn/amneziawg-tools' : 'amnezia-vpn/amneziawg-windows-client',
      present: state?.capabilities.amneziawg_found,
      note: linux
        ? ru
          ? 'Для профилей AmneziaWG. Фоновая установка из репозитория. Сборку AUR нужно подтвердить в терминале.'
          : 'AmneziaWG profiles. Background repository install. Review AUR builds in a terminal.'
        : ru
          ? 'Для профилей AmneziaWG. Установка в фоне после проверки SHA-256.'
          : 'AmneziaWG profiles. Installs in the background after SHA-256 verification.',
    },
    {
      id: 'openvpn',
      name: 'OpenVPN',
      repo: 'OpenVPN/openvpn',
      present: state?.capabilities.openvpn_found,
      note: linux
        ? ru
          ? 'Для файлов .ovpn. Фоновая установка через системный менеджер пакетов.'
          : '.ovpn files. Background installation using the system package manager.'
        : ru
          ? 'Для файлов .ovpn. Фоновая установка через WinGet. Версия пакета может отличаться от релиза GitHub.'
          : '.ovpn files. Background install via WinGet. Package version may differ from GitHub.',
    },
  ];
  async function check(online: boolean) {
    const current = ++generation.current;
    try {
      const result = isTauri() ? await invoke<Versions>('vpn_component_versions', { online }) : {};
      if (current === generation.current) {
        setVersions(result);
        setChecked(online);
      }
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  useEffect(() => {
    void check(false);
    return () => {
      generation.current++;
    };
  }, []);
  async function act(id: string) {
    if (busy) return;
    setBusy(id);
    try {
      if (id === 'check') {
        if (isTauri()) useZhubStore.getState().applyState(await invoke<AppState>('refresh_vpn_components'));
        await check(true);
        return;
      }
      if (id === 'singbox') await installSingbox();
      else if (isTauri()) {
        const next = await invoke<AppState | null>('install_vpn_component', { id });
        if (next) useZhubStore.getState().applyState(next);
        if (linux && !next)
          toast(
            ru
              ? 'Завершите установку в терминале и проверьте версии.'
              : 'Finish in the terminal, then check versions.',
            'info',
          );
      }
      await check(true);
    } catch (e) {
      toast(String(e), 'error');
    } finally {
      setBusy('');
    }
  }
  return (
    <section data-snow-surface="true" className="surface-card divide-y divide-[var(--border-subtle)]">
      <div className="flex items-center justify-between gap-3 px-5 py-3">
        <h2 className="flex items-center gap-2 text-[14px] font-medium">
          <Shield size={16} />
          {ru ? 'Компоненты VPN' : 'VPN components'}
        </h2>
        <button
          className="btn-secondary !text-[12.5px]"
          disabled={!!busy}
          onClick={() => void act('check')}
        >
          <RefreshCw size={14} className={busy === 'check' ? 'animate-spin' : ''} />
          {ru ? 'Проверить версии' : 'Check versions'}
        </button>
      </div>
      {busy === 'singbox' && progress && (
        <progress className="w-full h-1" max={100} value={progress.percent} />
      )}
      {items.map(({ id, name, repo, note, present }) => {
        const info = versions[id];
        const found = Boolean(info?.found || present);
        const active =
          (state?.tunnel_started_at && id === 'singbox') ||
          (state?.active_profile &&
            state?.profiles.some((p) => p.id === state.active_profile && p.kind === id));
        const label = active
          ? ru
            ? 'Используется'
            : 'In use'
          : info?.update
            ? ru
              ? 'Обновить'
              : 'Update'
            : found
              ? ru
                ? 'Переустановить'
                : 'Reinstall'
              : ru
                ? 'Установить'
                : 'Install';
        return (
          <div key={id} className="flex items-center justify-between gap-2 px-5 py-3">
            <div className="min-w-0 flex items-center gap-x-2 gap-y-1 flex-wrap">
              <span
                className={
                  'h-2 w-2 rounded-full ' + (found ? 'bg-[var(--status-ok)]' : 'bg-[var(--text-muted)]')
                }
              />
              <span className="text-[14px] font-medium leading-relaxed">{name}</span>
              <Hint text={note} />
              <Tooltip content={ru ? 'Установленная версия' : 'Installed version'}>
                <span className="tag-mono">
                  {info?.current ||
                    (found ? (ru ? 'Установлен' : 'Installed') : ru ? 'Не установлен' : 'Missing')}
                </span>
              </Tooltip>
              {checked && (
                <span
                  className={
                    'text-[12px] ' +
                    (info?.update ? 'text-[var(--accent)]' : 'text-[var(--text-secondary)]')
                  }
                >
                  {info?.latest
                    ? 'GitHub · ' + info.latest
                    : ru
                      ? 'Версия недоступна'
                      : 'Version unavailable'}
                </span>
              )}
            </div>
            <div className="flex items-center gap-1 shrink-0">
              {(!found || info?.update) && (
                <Button
                  variant="secondary"
                  size="sm"
                  tooltip={active ? (ru ? 'Сначала отключите соединение' : 'Disconnect first') : note}
                  disabled={!!busy || !!active || installingSingbox}
                  onClick={() => void act(id)}
                >
                  {busy === id ? (
                    <Loader2 size={14} className="animate-spin" aria-hidden="true" />
                  ) : (
                    <Download size={14} aria-hidden="true" />
                  )}
                  <span>{label}</span>
                </Button>
              )}
              <Button
                variant="ghost"
                size="sm"
                iconOnly
                aria-label={'GitHub · ' + name}
                tooltip={'GitHub · ' + repo}
                onClick={() => void openExternalUrl('https://github.com/' + repo + '/releases/latest')}
              >
                <ArrowUpRight size={14} aria-hidden="true" />
              </Button>
            </div>
          </div>
        );
      })}
    </section>
  );
}
