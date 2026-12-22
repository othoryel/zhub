import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  Loader2,
  Monitor,
  Power,
  RefreshCw,
  Send,
  Shield,
  Sliders,
  Smartphone,
} from 'lucide-react';
import { api, openExternalUrl } from '../api';
import { formatBytes } from '../utils/format';
import {
  Button,
  Disclosure,
  PageHeader,
  SectionCard,
  StatusBadge,
  Switch,
  Tabs,
  Tooltip,
} from '../components/ui';
import { formatRelativeTime, t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import { Tele2DrivePanel } from './Tele2DrivePanel';

function telegramCopy(lang: ResolvedLang) {
  return lang === 'ru'
    ? {
        accessTitle: 'Режим доступа',
        accessLocal: 'Только этот ПК',
        accessLan: 'ПК + телефон по Wi-Fi',
        localHint:
          'Принимает подключения только с этого компьютера (127.0.0.1). Подходит для публичных сетей.',
        lanHint: (ip: string | null, port: number) =>
          ip
            ? `Телефон и ПК должны быть в одной Wi-Fi сети. Адрес для телефона: ${ip}:${port}.`
            : 'Локальный адрес не найден. Подключите ПК к домашней сети Wi-Fi или LAN.',
        firewallTitle: 'Брандмауэр Windows',
        firewallDesc:
          'Если телефон не подключается по Wi-Fi, разрешите входящий порт только для локальной частной сети.',
        firewallAllow: 'Разрешить в частной сети',
        firewallRemove: 'Удалить правило',
        setupSubtitle:
          'Откройте в Telegram одним кликом или скопируйте параметры MTProto.',
        pcTitle: 'На этом ПК',
        pcDesc: 'Откроет диалог добавления прокси в Telegram Desktop',
        phoneDesc: 'Отправьте в «Избранное» в Telegram на iPhone или Android',
        copyLink: 'Скопировать ссылку',
        copyPcLinkTooltip: 'Скопировать t.me ссылку',
        phoneLink: 'Ссылка для телефона',
        server: 'Сервер',
        port: 'Порт',
        secret: 'Секрет',
      }
    : {
        accessTitle: 'Access mode',
        accessLocal: 'This PC only',
        accessLan: 'PC + phone on Wi-Fi',
        localHint:
          'Accepts connections only from this PC (127.0.0.1). Recommended for public networks.',
        lanHint: (ip: string | null, port: number) =>
          ip
            ? `Keep phone and PC on the same Wi-Fi network. Phone address: ${ip}:${port}.`
            : 'No LAN address detected. Connect this PC to your home network.',
        firewallTitle: 'Windows Firewall',
        firewallDesc:
          'If your phone cannot connect over Wi-Fi, allow the local port for private networks only.',
        firewallAllow: 'Allow on private network',
        firewallRemove: 'Remove rule',
        setupSubtitle:
          'Open directly in Telegram or copy MTProto parameters.',
        pcTitle: 'This PC',
        pcDesc: 'Opens the proxy dialog in Telegram Desktop',
        phoneDesc: 'Send to Saved Messages in Telegram on iPhone or Android',
        copyLink: 'Copy link',
        copyPcLinkTooltip: 'Copy t.me link',
        phoneLink: 'Phone link',
        server: 'Server',
        port: 'Port',
        secret: 'Secret',
      };
}

async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch {
      return false;
    }
  }
}

export function TelegramPage() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const ru = lang === 'ru';
  const tgProxyTestReport = useZhubStore((s) => s.tgProxyTestReport);
  const testingTgProxy = useZhubStore((s) => s.testingTgProxy);
  const toggleTgProxy = useZhubStore((s) => s.toggleTgProxy);
  const updateTgProxySettings = useZhubStore((s) => s.updateTgProxySettings);
  const regenerateTgProxySecret = useZhubStore((s) => s.regenerateTgProxySecret);
  const testTgProxy = useZhubStore((s) => s.testTgProxy);
  const showToast = useZhubStore((s) => s.showToast);

  const tg = state?.tg_proxy;

  const [toggling, setToggling] = useState(false);
  const [switchingBind, setSwitchingBind] = useState(false);
  const [saving, setSaving] = useState(false);
  const [regenerating, setRegenerating] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const copy = useMemo(() => telegramCopy(lang), [lang]);

  const [portDraft, setPortDraft] = useState<string>(String(tg?.settings.port ?? 1443));
  const [cfFallbackDraft, setCfFallbackDraft] = useState<boolean>(
    tg?.settings.fallback_cfproxy ?? true,
  );
  const [cfDomainsDraft, setCfDomainsDraft] = useState<string>(
    (tg?.settings.custom_cf_domains ?? []).join(', '),
  );

  useEffect(() => {
    if (!tg) return;
    setPortDraft(String(tg.settings.port));
    setCfFallbackDraft(tg.settings.fallback_cfproxy);
    setCfDomainsDraft(tg.settings.custom_cf_domains.join(', '));
  }, [
    tg?.settings.port,
    tg?.settings.fallback_cfproxy,
    tg?.settings.custom_cf_domains.join(','),
  ]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  if (!state || !tg) return null;

  const configureFirewall = async (allow: boolean) => {
    try {
      await api.phoneProxyRule(allow);
      showToast(
        allow
          ? ru
            ? 'Разрешено только в частной сети Windows'
            : 'Allowed on private Windows networks only'
          : ru
            ? 'Правило удалено'
            : 'Rule removed',
        'ok',
      );
    } catch (e) {
      showToast(String(e), 'error');
    }
  };

  const running = tg.running;
  const isLanMode = tg.host === '0.0.0.0' || tg.host === '::';
  const connectHost = isLanMode ? '127.0.0.1' : tg.host;
  const lanIp = tg.lan_ip ?? null;
  const lanProxyLink = tg.lan_tme_link || tg.lan_tg_link || null;
  const proxyLink = tg.tme_link || tg.tg_link;
  const ddSecret =
    tg.secret.length === 34 && tg.secret.startsWith('dd') ? tg.secret : `dd${tg.secret}`;
  const parsedPort = Number(portDraft.trim());
  const portValid = Number.isInteger(parsedPort) && parsedPort >= 1024 && parsedPort <= 65535;
  const normalizedDomains = cfDomainsDraft
    .split(/[\s,;]+/)
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);

  const isDirty =
    parsedPort !== tg.settings.port ||
    cfFallbackDraft !== tg.settings.fallback_cfproxy ||
    normalizedDomains.join(',') !== tg.settings.custom_cf_domains.join(',');

  const handleSwitchBindHost = async (nextHost: '0.0.0.0' | '127.0.0.1') => {
    if (switchingBind || tg.settings.host === nextHost) return;
    setSwitchingBind(true);
    try {
      await updateTgProxySettings({ host: nextHost });
    } finally {
      setSwitchingBind(false);
    }
  };

  const handleCopy = async (key: string, value: string) => {
    const ok = await copyToClipboard(value);
    if (!ok) {
      showToast(ru ? 'Не удалось скопировать' : 'Could not copy to clipboard', 'error');
      return;
    }
    setCopiedKey(key);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedKey(null), 1800);
    showToast(t(lang, 'tg.copied'), 'ok');
  };

  const handleToggle = async () => {
    if (toggling) return;
    setToggling(true);
    try {
      await toggleTgProxy(!running);
    } finally {
      setToggling(false);
    }
  };

  const handleRegenerate = async () => {
    if (regenerating) return;
    setRegenerating(true);
    try {
      await regenerateTgProxySecret();
    } finally {
      setRegenerating(false);
    }
  };

  const handleSaveAdvanced = async () => {
    if (saving || !portValid || !isDirty) return;
    setSaving(true);
    try {
      await updateTgProxySettings({
        port: parsedPort,
        fallback_cfproxy: cfFallbackDraft,
        custom_cf_domains: normalizedDomains,
      });
    } finally {
      setSaving(false);
    }
  };

  const report = tgProxyTestReport;

  return (
    <div className="space-y-4">
      <PageHeader
        title={t(lang, 'tg.title')}
        subtitle={t(lang, 'tg.subtitle')}
        badge={
          <StatusBadge
            tone={running ? 'ok' : 'muted'}
            dot
            label={running ? `${tg.host}:${tg.port}` : ru ? 'Выключен' : 'Stopped'}
          />
        }
      />

      {/* Card 1: Proxy Status, Controls, Access Mode & Firewall */}
      <SectionCard
        icon={
          <Send
            className={`w-4 h-4 ${running ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'}`}
            strokeWidth={1.6}
            aria-hidden="true"
          />
        }
        title="Telegram WS Proxy"
        subtitle={running ? t(lang, 'tg.statusRunning') : t(lang, 'tg.statusStopped')}
        badge={<span className="tag-mono">MTProto WS · {tg.host}:{tg.port}</span>}
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={testingTgProxy}
              onClick={() => void testTgProxy()}
            >
              {testingTgProxy ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--accent)]" strokeWidth={1.6} />
              ) : (
                <Activity className="w-3.5 h-3.5" strokeWidth={1.6} />
              )}
              <span>{testingTgProxy ? t(lang, 'tg.testing') : t(lang, 'tg.testConnection')}</span>
            </Button>
            <Button
              variant={running ? 'secondary' : 'primary'}
              size="sm"
              disabled={toggling}
              onClick={() => void handleToggle()}
            >
              {toggling ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.6} />
              ) : (
                <Power className={`w-3.5 h-3.5 ${running ? 'text-[var(--status-err)]' : ''}`} strokeWidth={1.6} />
              )}
              <span>{running ? t(lang, 'tg.disable') : t(lang, 'tg.enable')}</span>
            </Button>
          </>
        }
      >
        {tg.last_error ? (
          <div className="bg-[var(--status-err-soft)] px-4 py-2.5 flex items-start gap-2 text-[12.5px] text-[var(--status-err)] border-b border-[var(--border-subtle)]">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.6} aria-hidden="true" />
            <span className="font-mono break-words">{tg.last_error}</span>
          </div>
        ) : null}

        <div className="divide-y divide-[var(--border-subtle)]">
          {/* Access Mode Row */}
          <div className="px-4 py-3.5 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 min-w-0">
                {isLanMode ? (
                  <Smartphone className="w-4 h-4 text-[var(--accent)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
                ) : (
                  <Monitor className="w-4 h-4 text-[var(--text-tertiary)] shrink-0" strokeWidth={1.6} aria-hidden="true" />
                )}
                <span className="text-[13.5px] font-medium text-[var(--text-primary)]">
                  {copy.accessTitle}
                </span>
                {switchingBind ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--accent)] shrink-0" />
                ) : null}
              </div>

              <Tabs
                variant="segmented"
                size="sm"
                ariaLabel={copy.accessTitle}
                value={isLanMode ? '0.0.0.0' : '127.0.0.1'}
                onChange={(v) => void handleSwitchBindHost(v as '0.0.0.0' | '127.0.0.1')}
                items={[
                  { id: '127.0.0.1', label: copy.accessLocal },
                  { id: '0.0.0.0', label: copy.accessLan },
                ]}
              />
            </div>

            <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
              {isLanMode ? copy.lanHint(lanIp, tg.port) : copy.localHint}
            </p>
          </div>

          {/* Windows Firewall Row (clean aligned row, no awkward dropdown arrow) */}
          {state.platform === 'windows' && isLanMode ? (
            <div className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 min-w-0 flex-1">
                <Shield className="w-4 h-4 text-[var(--text-tertiary)] shrink-0 mt-0.5" strokeWidth={1.6} aria-hidden="true" />
                <div className="min-w-0">
                  <div className="text-[13px] font-medium text-[var(--text-primary)]">
                    {copy.firewallTitle}
                  </div>
                  <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                    {copy.firewallDesc}
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!running || !lanIp}
                  onClick={() => void configureFirewall(true)}
                >
                  {copy.firewallAllow}
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => void configureFirewall(false)}
                >
                  {copy.firewallRemove}
                </Button>
              </div>
            </div>
          ) : null}

          {/* 4-Metric Telemetry Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-[var(--border-subtle)]">
            <div className="px-4 py-3">
              <div className="text-[11.5px] text-[var(--text-tertiary)]">{t(lang, 'tg.statsActive')}</div>
              <div className="mt-0.5 font-mono text-[14.5px] font-medium tabular-nums text-[var(--text-primary)]">
                {tg.active_connections}
              </div>
            </div>
            <div className="px-4 py-3">
              <div className="text-[11.5px] text-[var(--text-tertiary)]">{t(lang, 'tg.statsTotal')}</div>
              <div className="mt-0.5 font-mono text-[14.5px] font-medium tabular-nums text-[var(--text-primary)]">
                {tg.total_connections}
              </div>
            </div>
            <div className="px-4 py-3">
              <div className="text-[11.5px] text-[var(--text-tertiary)]">{t(lang, 'tg.statsTraffic')}</div>
              <div className="mt-0.5 font-mono text-[13.5px] font-medium tabular-nums text-[var(--text-primary)]">
                ↑ {formatBytes(tg.bytes_up)} · ↓ {formatBytes(tg.bytes_down)}
              </div>
            </div>
            <div className="px-4 py-3">
              <div className="text-[11.5px] text-[var(--text-tertiary)]">{t(lang, 'tg.statsRoutes')}</div>
              <div className="mt-0.5 font-mono text-[13px] font-medium tabular-nums text-[var(--text-primary)] truncate">
                WS {tg.ws_connections} / CF {tg.cf_connections} / TCP {tg.tcp_connections}
              </div>
            </div>
          </div>

          {/* Live Test Report */}
          {report ? (
            <div className="px-4 py-3 space-y-2">
              <div className="flex items-center justify-between gap-2 text-[12px]">
                <span className="font-medium text-[var(--text-secondary)]">{t(lang, 'tg.testTitle')}</span>
                {report.tested_at > 0 ? (
                  <span className="font-mono tabular-nums text-[var(--text-tertiary)]">
                    {formatRelativeTime(lang, report.tested_at)}
                  </span>
                ) : null}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Tooltip content={report.dc2_detail || ''}>
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[12px] font-mono tabular-nums">
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{ backgroundColor: report.dc2_ws_ok ? 'var(--status-ok)' : 'var(--status-err)' }}
                    />
                    <span className="text-[var(--text-secondary)]">{t(lang, 'tg.testDc2')}</span>
                    <span className="text-[var(--text-primary)]">
                      {report.dc2_ws_ok
                        ? report.dc2_ms !== null
                          ? `${report.dc2_ms} ${t(lang, 'common.ms')}`
                          : t(lang, 'tg.testOk')
                        : t(lang, 'tg.testFail')}
                    </span>
                  </span>
                </Tooltip>
                <Tooltip content={report.dc4_detail || ''}>
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[12px] font-mono tabular-nums">
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{ backgroundColor: report.dc4_ws_ok ? 'var(--status-ok)' : 'var(--status-err)' }}
                    />
                    <span className="text-[var(--text-secondary)]">{t(lang, 'tg.testDc4')}</span>
                    <span className="text-[var(--text-primary)]">
                      {report.dc4_ws_ok
                        ? report.dc4_ms !== null
                          ? `${report.dc4_ms} ${t(lang, 'common.ms')}`
                          : t(lang, 'tg.testOk')
                        : t(lang, 'tg.testFail')}
                    </span>
                  </span>
                </Tooltip>
                <Tooltip content={report.cf_domain ?? ''}>
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[12px] font-mono tabular-nums">
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{ backgroundColor: report.cf_ok ? 'var(--status-ok)' : 'var(--status-warn)' }}
                    />
                    <span className="text-[var(--text-secondary)]">{t(lang, 'tg.testCf')}</span>
                    <span className="text-[var(--text-primary)]">
                      {report.cf_ok
                        ? report.cf_ms !== null
                          ? `${report.cf_ms} ${t(lang, 'common.ms')}`
                          : t(lang, 'tg.testOk')
                        : t(lang, 'tg.testFail')}
                    </span>
                  </span>
                </Tooltip>
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] text-[12px] font-mono tabular-nums">
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{ backgroundColor: report.local_listening ? 'var(--status-ok)' : 'var(--status-err)' }}
                  />
                  <span className="text-[var(--text-secondary)]">{t(lang, 'tg.testLocal')}</span>
                  <span className="text-[var(--text-primary)]">
                    {report.local_listening ? t(lang, 'tg.testOk') : t(lang, 'tg.testFail')}
                  </span>
                </span>
              </div>
            </div>
          ) : null}
        </div>
      </SectionCard>

      {/* Card 2: Clean Connection Setup & Unblurred Parameters */}
      <SectionCard
        title={t(lang, 'tg.guideTitle')}
        subtitle={copy.setupSubtitle}
      >
        <div className="divide-y divide-[var(--border-subtle)]">
          {/* Row 1: This PC */}
          <div className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0 flex-1">
              <Monitor
                className="w-4 h-4 text-[var(--text-tertiary)] shrink-0 mt-0.5"
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span className="text-[13px] font-medium text-[var(--text-primary)]">
                    {copy.pcTitle}
                  </span>
                  <span className="font-mono text-[12px] tabular-nums text-[var(--text-tertiary)]">
                    {connectHost}:{tg.port}
                  </span>
                </div>
                <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                  {copy.pcDesc}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              <Button
                variant={running ? 'primary' : 'secondary'}
                size="sm"
                onClick={() => void openExternalUrl(tg.tg_link)}
              >
                <span>{t(lang, 'tg.openInTelegram')}</span>
                <ArrowUpRight className="w-3.5 h-3.5" strokeWidth={1.6} />
              </Button>
              <Button
                variant="ghost"
                size="sm"
                iconOnly
                tooltip={copy.copyPcLinkTooltip}
                aria-label={copy.copyPcLinkTooltip}
                onClick={() => void handleCopy('link', proxyLink)}
              >
                {copiedKey === 'link' ? (
                  <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" strokeWidth={1.7} />
                ) : (
                  <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                )}
              </Button>
            </div>
          </div>

          {/* Row 2: Phone link (LAN mode only) */}
          {isLanMode && lanIp && lanProxyLink ? (
            <div className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 min-w-0 flex-1">
                <Smartphone
                  className="w-4 h-4 text-[var(--accent)] shrink-0 mt-0.5"
                  strokeWidth={1.6}
                  aria-hidden="true"
                />
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span className="text-[13px] font-medium text-[var(--text-primary)]">
                      {copy.phoneLink}
                    </span>
                    <span className="font-mono text-[12px] tabular-nums text-[var(--text-secondary)]">
                      {lanIp}:{tg.port}
                    </span>
                  </div>
                  <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                    {copy.phoneDesc}
                  </p>
                </div>
              </div>
              <div className="shrink-0">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleCopy('lan-link', lanProxyLink)}
                >
                  {copiedKey === 'lan-link' ? (
                    <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" strokeWidth={1.7} />
                  ) : (
                    <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                  )}
                  <span>{copiedKey === 'lan-link' ? t(lang, 'tg.copied') : copy.copyLink}</span>
                </Button>
              </div>
            </div>
          ) : null}

          {/* Row 3: Manual MTProto Parameters Strip (hairline-divided, zero nested boxes) */}
          <div className="grid grid-cols-1 md:grid-cols-12 divide-y md:divide-y-0 md:divide-x divide-[var(--border-subtle)]">
            <button
              type="button"
              onClick={() => void handleCopy('server', connectHost)}
              className="group md:col-span-3 text-left px-4 py-3 hover:bg-[var(--bg-hover)] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[var(--accent)]"
            >
              <div className="flex items-center justify-between gap-2 text-[11.5px] text-[var(--text-tertiary)]">
                <span>{copy.server}</span>
                {copiedKey === 'server' ? (
                  <Check className="w-3.5 h-3.5 text-[var(--status-ok)] shrink-0" strokeWidth={1.7} />
                ) : (
                  <Copy
                    className="w-3.5 h-3.5 text-[var(--text-muted)] opacity-50 group-hover:opacity-100 group-focus-visible:opacity-100 transition-opacity shrink-0"
                    strokeWidth={1.6}
                  />
                )}
              </div>
              <div className="mt-0.5 font-mono text-[13px] tabular-nums text-[var(--text-primary)]">
                {connectHost}
              </div>
            </button>

            <button
              type="button"
              onClick={() => void handleCopy('port', String(tg.port))}
              className="group md:col-span-2 text-left px-4 py-3 hover:bg-[var(--bg-hover)] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[var(--accent)]"
            >
              <div className="flex items-center justify-between gap-2 text-[11.5px] text-[var(--text-tertiary)]">
                <span>{copy.port}</span>
                {copiedKey === 'port' ? (
                  <Check className="w-3.5 h-3.5 text-[var(--status-ok)] shrink-0" strokeWidth={1.7} />
                ) : (
                  <Copy
                    className="w-3.5 h-3.5 text-[var(--text-muted)] opacity-50 group-hover:opacity-100 group-focus-visible:opacity-100 transition-opacity shrink-0"
                    strokeWidth={1.6}
                  />
                )}
              </div>
              <div className="mt-0.5 font-mono text-[13px] tabular-nums text-[var(--text-primary)]">
                {tg.port}
              </div>
            </button>

            <button
              type="button"
              onClick={() => void handleCopy('secret', ddSecret)}
              className="group md:col-span-7 min-w-0 text-left px-4 py-3 hover:bg-[var(--bg-hover)] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[var(--accent)]"
            >
              <div className="flex items-center justify-between gap-2 text-[11.5px] text-[var(--text-tertiary)]">
                <span>{copy.secret}</span>
                {copiedKey === 'secret' ? (
                  <Check className="w-3.5 h-3.5 text-[var(--status-ok)] shrink-0" strokeWidth={1.7} />
                ) : (
                  <Copy
                    className="w-3.5 h-3.5 text-[var(--text-muted)] opacity-50 group-hover:opacity-100 group-focus-visible:opacity-100 transition-opacity shrink-0"
                    strokeWidth={1.6}
                  />
                )}
              </div>
              <div className="mt-0.5 font-mono text-[12.5px] text-[var(--text-primary)] truncate select-all">
                {ddSecret}
              </div>
            </button>
          </div>
        </div>
      </SectionCard>

      {/* Card 3: TeleDrive */}
      <Tele2DrivePanel
        tg={tg}
        linux={state.platform === 'linux'}
        copied={copiedKey === 'drive-link'}
        onCopy={() => void handleCopy('drive-link', tg.tme_link)}
      />

      {/* Card 4: Advanced Settings */}
      <Disclosure
        variant="card"
        icon={<Sliders className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />}
        title={t(lang, 'tg.advancedTitle')}
        subtitle={t(lang, 'tg.advancedDesc')}
      >
        <div className="divide-y divide-[var(--border-subtle)]">
          <div className="px-4 py-3.5 max-w-[260px] space-y-1.5">
            <label htmlFor="tg-proxy-port" className="block text-[13px] font-medium text-[var(--text-primary)]">
              {t(lang, 'tg.port')}
            </label>
            <input
              id="tg-proxy-port"
              type="number"
              min={1024}
              max={65535}
              spellCheck={false}
              value={portDraft}
              onChange={(e) => setPortDraft(e.target.value)}
              className={`input-field font-mono tabular-nums ${!portValid ? '!border-[var(--status-err)]' : ''}`}
            />
          </div>

          <div className="px-4 py-3.5 flex flex-wrap items-end justify-between gap-3">
            <div className="flex-1 min-w-[220px] space-y-1.5">
              <label htmlFor="tg-proxy-secret" className="block text-[13px] font-medium text-[var(--text-primary)]">
                {t(lang, 'tg.secret')}
              </label>
              <input
                id="tg-proxy-secret"
                type="text"
                readOnly
                spellCheck={false}
                value={ddSecret}
                onFocus={(e) => e.currentTarget.select()}
                className="input-field font-mono text-[12.5px] text-[var(--text-secondary)]"
              />
            </div>

            <Button variant="secondary" size="sm" disabled={regenerating} onClick={() => void handleRegenerate()}>
              <RefreshCw
                className={`w-3.5 h-3.5 ${regenerating ? 'animate-spin text-[var(--accent)]' : ''}`}
                strokeWidth={1.6}
              />
              <span>{t(lang, 'tg.regenerateSecret')}</span>
            </Button>
          </div>

          <div className="px-4 py-3.5">
            <Switch
              checked={cfFallbackDraft}
              onChange={setCfFallbackDraft}
              ariaLabel={t(lang, 'tg.cfFallback')}
              label={t(lang, 'tg.cfFallback')}
              description={t(lang, 'tg.cfFallbackDesc')}
            />
          </div>

          <div className="px-4 py-3.5 space-y-1.5">
            <label htmlFor="tg-cf-domains" className="block text-[13px] font-medium text-[var(--text-primary)]">
              {t(lang, 'tg.customCfDomains')}
            </label>
            <input
              id="tg-cf-domains"
              type="text"
              spellCheck={false}
              value={cfDomainsDraft}
              onChange={(e) => setCfDomainsDraft(e.target.value)}
              placeholder={t(lang, 'tg.customCfDomainsPlaceholder')}
              className="input-field font-mono text-[13px]"
            />
          </div>

          <div className="px-4 py-3 flex items-center justify-end gap-2">
            <Button
              variant="primary"
              size="sm"
              disabled={!isDirty || !portValid || saving}
              loading={saving}
              onClick={() => void handleSaveAdvanced()}
            >
              <span>{t(lang, 'tg.saveSettings')}</span>
            </Button>
          </div>
        </div>
      </Disclosure>
    </div>
  );
}
