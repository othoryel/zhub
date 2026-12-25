import { useEffect, useRef, useState } from 'react';
import {
  ArrowUpRight,
  ChevronDown,
  ChevronRight,
  Globe,
  Info,
  Loader2,
  Server,
  Settings2,
  Shield,
  Sparkles,
  X,
} from 'lucide-react';
import { openExternalUrl } from '../api';
import type { ResolvedLang } from '../i18n';
import type { WarpGeneratorOptions } from '../types';

interface Props {
  open: boolean;
  lang: ResolvedLang;
  onClose: () => void;
  onGenerate: (options: WarpGeneratorOptions) => Promise<boolean>;
  onGenerateMasque?: () => Promise<boolean>;
  singboxFound?: boolean;
  warpMissingText?: string;
}

type WarpTab = 'awg' | 'masque';

type ServerId = NonNullable<WarpGeneratorOptions['server']>;
type DnsId = NonNullable<WarpGeneratorOptions['dns']>;
type VariantId = NonNullable<WarpGeneratorOptions['variant']>;

const SERVERS: { id: ServerId; labelRu: string; labelEn: string; subRu: string; subEn: string }[] = [
  { id: 'default', labelRu: 'По умолчанию', labelEn: 'Default', subRu: '162.159.192.1:2408', subEn: '162.159.192.1:2408' },
  { id: 'default2', labelRu: 'Альтернативный', labelEn: 'Alternative', subRu: 'engage.cloudflareclient.com:2408', subEn: 'engage.cloudflareclient.com:2408' },
  { id: 'fra1', labelRu: 'FRA #1', labelEn: 'FRA #1', subRu: '188.114.97.66:4500', subEn: '188.114.97.66:4500' },
  { id: 'fra2', labelRu: 'FRA #2', labelEn: 'FRA #2', subRu: '188.114.96.125:4500', subEn: '188.114.96.125:4500' },
  { id: 'random', labelRu: 'Случайный', labelEn: 'Random', subRu: 'Случайный Cloudflare IP', subEn: 'Random Cloudflare IP' },
  { id: 'custom', labelRu: 'Свой адрес', labelEn: 'Custom address', subRu: 'ip:port или из бота', subEn: 'ip:port or from bot' },
];

const DNS_PRESETS: { id: DnsId; label: string; ips: string }[] = [
  { id: 'cf', label: 'Cloudflare', ips: '1.1.1.1, 1.0.0.1' },
  { id: 'google', label: 'Google', ips: '8.8.8.8, 8.8.4.4' },
  { id: 'malw', label: 'MALW', ips: '179.254.166.171' },
  { id: 'bezmezhau', label: 'Bezmezhau', ips: '143.20.64.55' },
  { id: 'geohide', label: 'GeoHide', ips: '5.175.161.3' },
  { id: 'geodema', label: 'GeoDema', ips: '179.236.130.10' },
];

const VARIANTS: {
  id: VariantId;
  titleRu: string;
  titleEn: string;
  descRu: string;
  descEn: string;
  techRu: string;
  techEn: string;
}[] = [
  {
    id: 'awg1',
    titleRu: 'AmneziaWG 2.0 — Вариант 1',
    titleEn: 'AmneziaWG 2.0 — Variant 1',
    descRu: 'Лучше попробовать первым — подходит большинству провайдеров.',
    descEn: 'Best starting choice — works for most ISPs.',
    techRu: 'Стандартная QUIC-маска I1 + 6 junk-пакетов.',
    techEn: 'Standard QUIC I1 mask + 6 junk packets.',
  },
  {
    id: 'awg2',
    titleRu: 'AmneziaWG 2.0 — Вариант 2',
    titleEn: 'AmneziaWG 2.0 — Variant 2',
    descRu: 'Запасной вариант с усиленной маскировкой, если первый не подключается.',
    descEn: 'Fallback with stronger masking if Variant 1 fails to connect.',
    techRu: 'Динамический QUIC Initial со случайным SNI из белого списка (38 доменов).',
    techEn: 'Dynamic QUIC Initial with a random SNI from 38 whitelisted domains.',
  },
  {
    id: 'awg3',
    titleRu: 'AmneziaWG 2.0 — Вариант 3',
    titleEn: 'AmneziaWG 2.0 — Variant 3',
    descRu: 'Альтернативный способ маскировки — пробуйте, если не сработали варианты 1 и 2.',
    descEn: 'Alternative masking style — try if Variants 1 and 2 do not work.',
    techRu: 'Маскировка под SIP-телефонию (I1 INVITE + I2 100 Trying).',
    techEn: 'SIP VoIP masquerade (I1 INVITE + I2 100 Trying).',
  },
  {
    id: 'wireguard',
    titleRu: 'Стандартный WireGuard',
    titleEn: 'Standard WireGuard',
    descRu: 'Обычное подключение без маскировки. В РФ часто блокируется провайдерами.',
    descEn: 'Plain connection without masking. Often blocked by ISPs in Russia.',
    techRu: 'Чистый Cloudflare WARP без обфускации AmneziaWG.',
    techEn: 'Plain Cloudflare WARP without AmneziaWG obfuscation.',
  },
];

export function WarpGeneratorModal({
  open,
  lang,
  onClose,
  onGenerate,
  onGenerateMasque,
  singboxFound = true,
  warpMissingText,
}: Props) {
  const ru = lang === 'ru';
  const [tab, setTab] = useState<WarpTab>('awg');
  const [server, setServer] = useState<ServerId>('default');
  const [customEndpoint, setCustomEndpoint] = useState('');
  const [dns, setDns] = useState<DnsId>('cf');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [showTechDetails, setShowTechDetails] = useState(false);
  const [mtu, setMtu] = useState('1280');
  const [ipv6, setIpv6] = useState(true);
  const [keepaliveEnabled, setKeepaliveEnabled] = useState(true);
  const [keepaliveSec, setKeepaliveSec] = useState('25');
  const [customSni, setCustomSni] = useState('');
  const [customI1, setCustomI1] = useState('');
  const [busyVariant, setBusyVariant] = useState<VariantId | 'masque' | null>(null);

  const closeOnEscape = useRef(onClose);
  closeOnEscape.current = onClose;
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busyVariant) closeOnEscape.current();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, busyVariant]);

  if (!open) return null;

  const customMissing = server === 'custom' && !customEndpoint.trim();

  const handleGenerate = async (variant: VariantId) => {
    if (customMissing) return;
    setBusyVariant(variant);
    try {
      const parsedMtu = Number.parseInt(mtu.trim(), 10);
      const parsedKa = Number.parseInt(keepaliveSec.trim(), 10);
      const opts: WarpGeneratorOptions = {
        variant,
        server,
        custom_endpoint: server === 'custom' ? customEndpoint.trim() : undefined,
        dns,
        mtu: Number.isFinite(parsedMtu) ? parsedMtu : 1280,
        ipv6,
        keepalive: keepaliveEnabled
          ? Number.isFinite(parsedKa) && parsedKa > 0
            ? parsedKa
            : 25
          : 0,
        custom_sni: customSni.trim() || undefined,
        custom_i1: customI1.trim() || undefined,
      };
      const ok = await onGenerate(opts);
      if (ok) onClose();
    } finally {
      setBusyVariant(null);
    }
  };

  const handleGenerateMasque = async () => {
    if (!onGenerateMasque || busyVariant) return;
    setBusyVariant('masque');
    try {
      const ok = await onGenerateMasque();
      if (ok) onClose();
    } finally {
      setBusyVariant(null);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm animate-fade-in"
      role="dialog"
      aria-modal="true"
      aria-label={ru ? 'Генератор WARP (AmneziaWG / MASQUE)' : 'WARP Generator (AmneziaWG / MASQUE)'}
      onClick={(e) => {
        if (e.target === e.currentTarget && !busyVariant) onClose();
      }}
    >
      <div className="w-full max-w-[680px] max-h-[90vh] flex flex-col overflow-hidden rounded-[16px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] shadow-2xl">
        {/* Header (pinned above scroll area so content never overlaps) */}
        <div className="shrink-0 z-10 px-5 pt-4 pb-3 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 backdrop-blur space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-[9px] flex items-center justify-center bg-[var(--accent-soft)] text-[var(--accent)] shrink-0">
                <Shield className="w-4 h-4" strokeWidth={1.7} />
              </div>
              <div className="min-w-0">
                <h2 className="text-[15px] font-semibold text-[var(--text-primary)] truncate">
                  {ru ? 'Генератор конфигов WARP' : 'WARP Config Generator'}
                </h2>
                <p className="text-[12px] text-[var(--text-muted)] truncate">
                  {ru
                    ? 'AmneziaWG 2.0 (UDP) и Cloudflare MASQUE (HTTP/3 · TCP 443)'
                    : 'AmneziaWG 2.0 (UDP) and Cloudflare MASQUE (HTTP/3 · TCP 443)'}
                </p>
              </div>
            </div>
            <button
              type="button"
              disabled={!!busyVariant}
              onClick={onClose}
              aria-label={ru ? 'Закрыть' : 'Close'}
              className="w-8 h-8 rounded-[8px] flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors"
            >
              <X className="w-4 h-4" strokeWidth={1.7} />
            </button>
          </div>

          {onGenerateMasque && (
            <div className="grid grid-cols-2 gap-1.5 p-1 rounded-[10px] bg-[var(--bg-elevated)]/70 border border-[var(--border-subtle)]">
              <button
                type="button"
                disabled={!!busyVariant}
                onClick={() => setTab('awg')}
                className={`flex items-center justify-center gap-2 px-3 py-1.5 rounded-[8px] text-[12.5px] font-medium transition-colors ${
                  tab === 'awg'
                    ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm border border-[var(--border-subtle)]'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Shield className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.7} />
                <span>AmneziaWG (UDP)</span>
              </button>
              <button
                type="button"
                disabled={!!busyVariant}
                onClick={() => setTab('masque')}
                className={`flex items-center justify-center gap-2 px-3 py-1.5 rounded-[8px] text-[12.5px] font-medium transition-colors ${
                  tab === 'masque'
                    ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm border border-[var(--border-subtle)]'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Globe className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.7} />
                <span>MASQUE (HTTP/3 · TCP 443)</span>
              </button>
            </div>
          )}
        </div>

        <div className="flex-1 min-h-0 overflow-y-auto custom-scrollbar">
        {tab === 'masque' && onGenerateMasque ? (
          <div className="p-5 space-y-4">
            <div className="p-4 rounded-[12px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                  Cloudflare WARP · MASQUE
                </h3>
                <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-[var(--accent-soft)] text-[var(--accent)]">
                  {ru ? 'Тестовая версия' : 'Beta'}
                </span>
              </div>
              <p className="text-[12.5px] leading-relaxed text-[var(--text-secondary)]">
                {ru
                  ? 'ZHub зарегистрирует устройство в Cloudflare и создаст отдельный профиль. При подключении он проверит туннель по HTTP/3 (QUIC). Если UDP/QUIC заблокирован провайдером, попробует HTTP/2 (TCP 443). Для маршрутизации нужен sing-box.'
                  : 'ZHub registers a device with Cloudflare and creates a separate profile. On connection it verifies HTTP/3 (QUIC) first, then falls back to HTTP/2 (TCP 443) if UDP is blocked. Routing requires sing-box.'}
              </p>
              {!singboxFound && warpMissingText && (
                <p className="text-[12px] text-[var(--status-warn)] bg-[var(--status-warn-soft)] rounded-[8px] px-3 py-2">
                  {warpMissingText}
                </p>
              )}
              <div className="flex flex-wrap items-center gap-2.5 pt-1">
                <button
                  type="button"
                  disabled={!!busyVariant || !singboxFound}
                  onClick={() => void handleGenerateMasque()}
                  className="inline-flex items-center gap-2 px-3.5 py-2 rounded-[9px] text-[12.5px] font-medium bg-[var(--accent)] text-white hover:opacity-90 disabled:opacity-50 transition-opacity"
                >
                  {busyVariant === 'masque' ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.7} />
                  ) : (
                    <Shield className="w-3.5 h-3.5" strokeWidth={1.7} />
                  )}
                  <span>
                    {ru ? 'Принять условия и создать профиль' : 'Accept terms and create profile'}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => void openExternalUrl('https://www.cloudflare.com/application/terms/')}
                  className="inline-flex items-center gap-1 px-3 py-2 rounded-[9px] text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors"
                >
                  <span>{ru ? 'Условия Cloudflare' : 'Cloudflare terms'}</span>
                  <ArrowUpRight className="w-3.5 h-3.5" strokeWidth={1.6} />
                </button>
              </div>
            </div>
          </div>
        ) : (
        <div className="p-5 space-y-4">
          <div className="flex items-start gap-2.5 p-3 rounded-[10px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/30 text-[11.5px] text-[var(--text-muted)] leading-relaxed">
            <Info className="w-4 h-4 text-[var(--text-tertiary)] shrink-0 mt-0.5" strokeWidth={1.6} />
            <p>
              {ru
                ? 'ZHub не аффилирован с llimonix и @warp_generator_bot и не несёт ответственности за работу сторонних серверов и ботов.'
                : 'ZHub is not affiliated with llimonix or @warp_generator_bot and is not responsible for the availability or operation of third-party servers and bots.'}
            </p>
          </div>

          {/* Server selector */}
          <div className="space-y-2">
            <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-[var(--text-secondary)]">
              <Server className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.6} />
              <span>{ru ? 'Сервер' : 'Server'}</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
              {SERVERS.map((item) => {
                const active = server === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    disabled={!!busyVariant}
                    onClick={() => setServer(item.id)}
                    className={`px-2.5 py-1.5 rounded-[8px] text-left border transition-colors ${
                      active
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 text-[var(--text-secondary)] hover:border-[var(--text-muted)]/40'
                    }`}
                  >
                    <div className="text-[12px] font-medium">{ru ? item.labelRu : item.labelEn}</div>
                    <div className="text-[10.5px] text-[var(--text-muted)] truncate">
                      {ru ? item.subRu : item.subEn}
                    </div>
                  </button>
                );
              })}
            </div>
            {server === 'custom' && (
              <div className="space-y-2 p-3 rounded-[10px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40">
                <label className="space-y-1 block">
                  <span className="text-[11.5px] text-[var(--text-muted)]">
                    {ru
                      ? 'Адрес сервера (ip:port или домен:port)'
                      : 'Server endpoint (ip:port or domain:port)'}
                  </span>
                  <input
                    type="text"
                    placeholder="188.114.97.66:4500"
                    value={customEndpoint}
                    onChange={(e) => setCustomEndpoint(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-[8px] text-[12.5px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
                  />
                </label>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[var(--text-muted)]">
                  <p className="min-w-0 flex-1">
                    {ru
                      ? 'Публичные IP Cloudflare используют Anycast (геолокация зависит от маршрута). Если нужен отдельный сервер llimonix по странам — получите адрес в боте и вставьте сюда.'
                      : 'Public Cloudflare IPs use Anycast. For dedicated llimonix country relays, get an endpoint in the bot and paste it here.'}
                  </p>
                  <button
                    type="button"
                    onClick={() => void openExternalUrl('https://t.me/warp_generator_bot')}
                    className="inline-flex items-center gap-1 shrink-0 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-[11.5px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors"
                  >
                    <span>{ru ? 'Открыть бота' : 'Open bot'}</span>
                    <ArrowUpRight className="w-3.5 h-3.5" strokeWidth={1.7} aria-hidden="true" />
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* DNS selector */}
          <div className="space-y-2">
            <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-[var(--text-secondary)]">
              <Globe className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.6} />
              <span>DNS</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
              {DNS_PRESETS.map((item) => {
                const active = dns === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    disabled={!!busyVariant}
                    onClick={() => setDns(item.id)}
                    className={`px-2.5 py-1.5 rounded-[8px] text-left border transition-colors ${
                      active
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--text-primary)]'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 text-[var(--text-secondary)] hover:border-[var(--text-muted)]/40'
                    }`}
                  >
                    <div className="text-[12px] font-medium">{item.label}</div>
                    <div className="text-[10.5px] text-[var(--text-muted)] truncate">{item.ips}</div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Advanced collapsible */}
          <div className="border border-[var(--border-subtle)] rounded-[10px] overflow-hidden">
            <button
              type="button"
              onClick={() => setAdvancedOpen((v) => !v)}
              className="w-full flex items-center justify-between px-3.5 py-2.5 text-[12.5px] font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]/60 transition-colors"
            >
              <span className="flex items-center gap-1.5">
                <Settings2 className="w-3.5 h-3.5 text-[var(--text-muted)]" strokeWidth={1.6} />
                {ru ? 'Дополнительные настройки (MTU, IPv6, SNI / I1)' : 'Advanced (MTU, IPv6, SNI / I1)'}
              </span>
              {advancedOpen ? (
                <ChevronDown className="w-4 h-4 text-[var(--text-muted)]" />
              ) : (
                <ChevronRight className="w-4 h-4 text-[var(--text-muted)]" />
              )}
            </button>

            {advancedOpen && (
              <div className="px-3.5 pb-3.5 pt-2 border-t border-[var(--border-subtle)] space-y-3 bg-[var(--bg-elevated)]/30">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <label className="space-y-1 block">
                    <span className="text-[11.5px] text-[var(--text-muted)]">MTU</span>
                    <input
                      type="number"
                      min={1200}
                      max={1500}
                      value={mtu}
                      onChange={(e) => setMtu(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-[8px] text-[12.5px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
                    />
                  </label>

                  <label className="space-y-1 block">
                    <span className="text-[11.5px] text-[var(--text-muted)]">
                      Keepalive ({ru ? 'сек' : 'sec'})
                    </span>
                    <div className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={keepaliveEnabled}
                        onChange={(e) => setKeepaliveEnabled(e.target.checked)}
                        className="accent-[var(--accent)]"
                      />
                      <input
                        type="number"
                        min={5}
                        max={600}
                        disabled={!keepaliveEnabled}
                        value={keepaliveSec}
                        onChange={(e) => setKeepaliveSec(e.target.value)}
                        className="w-full px-2.5 py-1.5 rounded-[8px] text-[12.5px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] disabled:opacity-50"
                      />
                    </div>
                  </label>

                  <label className="flex items-center gap-2 pt-5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={ipv6}
                      onChange={(e) => setIpv6(e.target.checked)}
                      className="accent-[var(--accent)]"
                    />
                    <span className="text-[12.5px] text-[var(--text-secondary)]">
                      {ru ? 'Включить IPv6' : 'Enable IPv6'}
                    </span>
                  </label>
                </div>

                <label className="space-y-1 block">
                  <span className="text-[11.5px] text-[var(--text-muted)]">
                    {ru
                      ? 'Свой SNI для QUIC-маски I1 (опционально, например yandex.ru или ozon.ru)'
                      : 'Custom SNI for QUIC I1 mask (optional, e.g. cloudflare.com)'}
                  </span>
                  <input
                    type="text"
                    placeholder="yandex.ru"
                    value={customSni}
                    onChange={(e) => setCustomSni(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-[8px] text-[12.5px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
                  />
                </label>

                <label className="space-y-1 block">
                  <span className="text-[11.5px] text-[var(--text-muted)]">
                    {ru
                      ? 'Свой сырой пакет I1 (перекрывает SNI и вариант)'
                      : 'Custom raw I1 CPS packet (overrides SNI & variant)'}
                  </span>
                  <textarea
                    rows={2}
                    placeholder="<b 0xc500000001...>"
                    value={customI1}
                    onChange={(e) => setCustomI1(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-[8px] text-[12px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
                  />
                </label>
              </div>
            )}
          </div>

          {/* Generation buttons */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[12.5px] font-medium text-[var(--text-secondary)]">
                <Sparkles className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.6} />
                <span>{ru ? 'Создать профиль' : 'Generate profile'}</span>
              </div>
              <button
                type="button"
                onClick={() => setShowTechDetails((prev) => !prev)}
                className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors"
              >
                {showTechDetails ? (
                  <ChevronDown className="w-3 h-3" />
                ) : (
                  <ChevronRight className="w-3 h-3" />
                )}
                <span>{ru ? 'Технические детали' : 'Technical details'}</span>
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {VARIANTS.map((v) => {
                const isLoading = busyVariant === v.id;
                return (
                  <button
                    key={v.id}
                    type="button"
                    disabled={!!busyVariant || customMissing}
                    onClick={() => void handleGenerate(v.id)}
                    className="p-3 rounded-[10px] text-left border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/70 hover:border-[var(--accent)] hover:bg-[var(--accent-soft)]/50 transition-colors disabled:opacity-60"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                        {ru ? v.titleRu : v.titleEn}
                      </span>
                      {isLoading && (
                        <Loader2 className="w-3.5 h-3.5 animate-spin text-[var(--accent)] shrink-0" />
                      )}
                    </div>
                    <p className="mt-1 text-[11.5px] text-[var(--text-muted)] leading-snug">
                      {ru ? v.descRu : v.descEn}
                    </p>
                    {showTechDetails && (
                      <p className="mt-1.5 pt-1.5 border-t border-[var(--border-subtle)]/70 text-[10.5px] font-mono text-[var(--text-muted)]/85 leading-snug">
                        {ru ? v.techRu : v.techEn}
                      </p>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
        )}
        </div>
      </div>
    </div>
  );
}
