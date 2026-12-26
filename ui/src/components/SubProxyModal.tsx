import { useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import {
  AlertTriangle,
  BookOpen,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Edit3,
  Fingerprint,
  Info,
  Link2,
  Loader2,
  QrCode,
  RefreshCw,
  Smartphone,
  StopCircle,
  Trash2,
  Wifi,
  X,
} from 'lucide-react';
import { api } from '../api';
import type { ResolvedLang } from '../i18n';
import type { CaptureSessionStatus, DeviceIdentity, SubProxyStatus } from '../types';

interface Props {
  open: boolean;
  lang: ResolvedLang;
  onClose: () => void;
  onImportUrl?: (url: string, name?: string) => Promise<void> | void;
}

type ModalTab = 'phone' | 'proxy';

const DISCLAIMER_STORAGE_KEY = 'zhub_vpn_spoofer_disclaimer_v1';

function readDisclaimerAccepted(): boolean {
  try {
    return window.localStorage.getItem(DISCLAIMER_STORAGE_KEY) === 'accepted';
  } catch {
    return false;
  }
}

const CLIENT_PRESETS: Array<{
  name: string;
  user_agent: string;
  device_os: string;
  ver_os: string;
  device_model: string;
}> = [
  {
    name: 'Happ Android',
    user_agent: 'Happ/4.6.0/android',
    device_os: 'Android',
    ver_os: '15',
    device_model: 'Android',
  },
  {
    name: 'Happ iOS',
    user_agent: 'Happ/4.6.0/ios',
    device_os: 'iOS',
    ver_os: '18.2',
    device_model: 'iPhone',
  },
  {
    name: 'V2RayTun Android',
    user_agent: 'v2RayTun/3.12.0/android',
    device_os: 'Android',
    ver_os: '15',
    device_model: 'Android',
  },
  {
    name: 'Hiddify Android',
    user_agent: 'Hiddify/2.5.7 (android)',
    device_os: 'Android',
    ver_os: '15',
    device_model: 'Android',
  },
];

function makeUuidV4(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

export function SubProxyModal({ open, lang, onClose, onImportUrl }: Props) {
  const ru = lang === 'ru';
  const [disclaimerAccepted, setDisclaimerAccepted] = useState<boolean>(() => readDisclaimerAccepted());
  const [disclaimerChecked, setDisclaimerChecked] = useState(false);
  const [proxyGuideOpen, setProxyGuideOpen] = useState(false);
  const [tab, setTab] = useState<ModalTab>('phone');
  const [status, setStatus] = useState<SubProxyStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [creating, setCreating] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [togglingLan, setTogglingLan] = useState(false);
  const [togglingSpoof, setTogglingSpoof] = useState(false);
  const [urlInput, setUrlInput] = useState('');
  const [nameInput, setNameInput] = useState('');
  const [hwidInput, setHwidInput] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // QR capture state (phone -> PC)
  const [capture, setCapture] = useState<CaptureSessionStatus | null>(null);
  const [captureQrUrl, setCaptureQrUrl] = useState<string | null>(null);
  const [startingCapture, setStartingCapture] = useState(false);
  const pollTimerRef = useRef<number | null>(null);

  // Manual phone identity editor
  const [manualOpen, setManualOpen] = useState(false);
  const [savingManual, setSavingManual] = useState(false);
  const [mLabel, setMLabel] = useState('');
  const [mHwid, setMHwid] = useState('');
  const [mUa, setMUa] = useState('');
  const [mOs, setMOs] = useState('');
  const [mVerOs, setMVerOs] = useState('');
  const [mModel, setMModel] = useState('');

  // Wi-Fi / LAN subscription QR for phone clients (Happ / V2RayTun / Hiddify)
  const [lanQr, setLanQr] = useState<{
    id: string;
    url: string;
    dataUrl: string;
  } | null>(null);

  const stopPolling = () => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  };

  const loadStatus = async () => {
    setLoading(true);
    try {
      const s = await api.subProxyStatus();
      setStatus(s);
      setLanQr((prev) => {
        if (!prev) return null;
        const entry = s.entries.find((e) => e.id === prev.id);
        return entry?.lan_url && entry.lan_url === prev.url ? prev : null;
      });
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  const wasOpenRef = useRef(false);
  const openRef = useRef(open);
  const captureGenRef = useRef(0);
  const pollInFlightRef = useRef(false);

  useEffect(() => {
    openRef.current = open;
    if (!open) {
      captureGenRef.current += 1;
      stopPolling();
      setCapture(null);
      setCaptureQrUrl(null);
      setLanQr(null);
      setManualOpen(false);
      setSuccessMsg(null);
      if (wasOpenRef.current) {
        wasOpenRef.current = false;
        void api.subProxyStopCapture().catch(() => {});
      }
      return;
    }
    wasOpenRef.current = true;
    setError(null);
    setSuccessMsg(null);
    void loadStatus();
  }, [open]);

  useEffect(() => {
    return () => {
      openRef.current = false;
      captureGenRef.current += 1;
      if (wasOpenRef.current) {
        wasOpenRef.current = false;
        void api.subProxyStopCapture().catch(() => {});
      }
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  useEffect(() => {
    if (!open || !capture?.active) {
      stopPolling();
      return;
    }
    let cancelled = false;
    pollTimerRef.current = window.setInterval(() => {
      if (pollInFlightRef.current || cancelled) return;
      pollInFlightRef.current = true;
      void (async () => {
        try {
          const next = await api.subProxyCaptureStatus();
          if (cancelled) return;
          setCapture(next);
          if (next.captured) {
            stopPolling();
            setCaptureQrUrl(null);
            setSuccessMsg(
              ru
                ? `Отпечаток телефона захвачен (${next.captured.label}) и сразу включён!`
                : `Phone fingerprint captured (${next.captured.label}) and enabled!`,
            );
            const updated = await api.subProxyStatus();
            if (openRef.current) setStatus(updated);
          } else if (!next.active) {
            stopPolling();
            setCaptureQrUrl(null);
          }
        } catch {
          /* ignore transient poll error */
        } finally {
          pollInFlightRef.current = false;
        }
      })();
    }, 1100);
    return () => {
      cancelled = true;
      pollInFlightRef.current = false;
      stopPolling();
    };
  }, [open, capture?.active, ru]);

  if (!open) return null;

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1800);
    } catch {
      /* ignore clipboard error */
    }
  };

  const handleStartCapture = async () => {
    if (startingCapture) return;
    const gen = ++captureGenRef.current;
    setStartingCapture(true);
    setError(null);
    setSuccessMsg(null);
    setManualOpen(false);
    try {
      const sess = await api.subProxyStartCapture();
      if (!openRef.current || captureGenRef.current !== gen) {
        void api.subProxyStopCapture().catch(() => {});
        return;
      }
      setCapture(sess);
      if (sess.capture_url) {
        const dataUrl = await QRCode.toDataURL(sess.capture_url, {
          width: 240,
          margin: 2,
          color: { dark: '#111113', light: '#ffffff' },
        });
        if (!openRef.current || captureGenRef.current !== gen) return;
        setCaptureQrUrl(dataUrl);
      }
    } catch (err) {
      if (openRef.current && captureGenRef.current === gen) {
        setError(String(err));
      }
    } finally {
      setStartingCapture(false);
    }
  };

  const handleStopCapture = async () => {
    stopPolling();
    setCaptureQrUrl(null);
    try {
      const sess = await api.subProxyStopCapture();
      setCapture(sess);
    } catch {
      setCapture(null);
    }
  };

  const openManualEditor = (existing?: DeviceIdentity | null) => {
    void handleStopCapture();
    setMLabel(existing?.label ?? '');
    setMHwid(existing?.hwid ?? '');
    setMUa(existing?.user_agent ?? '');
    setMOs(existing?.device_os ?? '');
    setMVerOs(existing?.ver_os ?? '');
    setMModel(existing?.device_model ?? '');
    setManualOpen(true);
    setError(null);
  };

  const handleSaveManual = async (e: React.FormEvent) => {
    e.preventDefault();
    if (savingManual) return;
    setSavingManual(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const payload: DeviceIdentity = {
        label: mLabel.trim(),
        hwid: mHwid.trim(),
        user_agent: mUa.trim(),
        device_os: mOs.trim(),
        ver_os: mVerOs.trim(),
        device_model: mModel.trim(),
        extra_headers: status?.spoof_identity?.extra_headers ?? {},
        captured_at: Math.floor(Date.now() / 1000),
        source_ip: status?.spoof_identity?.source_ip ?? null,
      };
      const updated = await api.subProxySetSpoofIdentity(payload, true);
      setStatus(updated);
      setManualOpen(false);
      setSuccessMsg(
        ru
          ? 'Данные устройства сохранены — ZHub теперь притворяется этим телефоном.'
          : 'Device fingerprint saved — ZHub now masquerades as this phone.',
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setSavingManual(false);
    }
  };

  const handleToggleSpoof = async () => {
    if (!status || !status.spoof_identity || togglingSpoof) return;
    setTogglingSpoof(true);
    setError(null);
    try {
      const s = await api.subProxySetSpoofEnabled(!status.spoof_enabled);
      setStatus(s);
    } catch (err) {
      setError(String(err));
    } finally {
      setTogglingSpoof(false);
    }
  };

  const handleClearSpoof = async () => {
    if (togglingSpoof) return;
    setTogglingSpoof(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const s = await api.subProxyClearSpoofIdentity();
      setStatus(s);
      setManualOpen(false);
    } catch (err) {
      setError(String(err));
    } finally {
      setTogglingSpoof(false);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed || creating) return;
    setCreating(true);
    setError(null);
    try {
      const res = await api.subProxyCreate(
        trimmed,
        hwidInput.trim() || null,
        nameInput.trim() || null,
      );
      setStatus(res.status);
      setUrlInput('');
      setNameInput('');
      setHwidInput('');
    } catch (err) {
      setError(String(err));
    } finally {
      setCreating(false);
    }
  };

  const handleRegenHwid = async (id: string) => {
    if (busyId) return;
    setBusyId(id);
    setError(null);
    try {
      const s = await api.subProxyUpdateHwid(id, null);
      setStatus(s);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (id: string) => {
    if (busyId) return;
    setBusyId(id);
    setError(null);
    try {
      const s = await api.subProxyDelete(id);
      setStatus(s);
      if (lanQr?.id === id) setLanQr(null);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleLan = async () => {
    if (!status || togglingLan) return;
    setTogglingLan(true);
    setError(null);
    try {
      const s = await api.subProxySetAllowLan(!status.allow_lan);
      setStatus(s);
      if (!s.allow_lan) setLanQr(null);
    } catch (err) {
      setError(String(err));
    } finally {
      setTogglingLan(false);
    }
  };

  const handleImport = async (entryUrl: string, entryName: string) => {
    if (!onImportUrl || busyId) return;
    setBusyId(`import:${entryUrl}`);
    setError(null);
    try {
      await onImportUrl(entryUrl, entryName);
      onClose();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleShowPhoneQr = async (entryId: string) => {
    if (lanQr?.id === entryId) {
      setLanQr(null);
      return;
    }
    if (busyId || togglingLan) return;
    setBusyId(`lanqr:${entryId}`);
    setError(null);
    try {
      let currentStatus = status;
      if (!currentStatus?.allow_lan) {
        currentStatus = await api.subProxySetAllowLan(true);
        setStatus(currentStatus);
      }
      const target = currentStatus?.entries.find((e) => e.id === entryId);
      const lanUrl = target?.lan_url;
      if (!lanUrl) {
        setError(
          ru
            ? 'Не удалось определить локальный Wi-Fi IP этого ПК. Подключите ПК к домашней сети.'
            : 'Could not detect this PC local Wi-Fi IP. Connect your PC to your local network.',
        );
        return;
      }
      const dataUrl = await QRCode.toDataURL(lanUrl, {
        width: 240,
        margin: 2,
        color: { dark: '#111113', light: '#ffffff' },
      });
      setLanQr({ id: entryId, url: lanUrl, dataUrl });
    } catch (err) {
      setError(String(err));
    } finally {
      setBusyId(null);
    }
  };

  const spoofId = status?.spoof_identity ?? null;
  const spoofActive = Boolean(status?.spoof_enabled && spoofId);
  const extraEntries = spoofId ? Object.entries(spoofId.extra_headers || {}) : [];

  if (!disclaimerAccepted) {
    const handleAcceptDisclaimer = () => {
      try {
        window.localStorage.setItem(DISCLAIMER_STORAGE_KEY, 'accepted');
      } catch {
        // ignore storage errors
      }
      setDisclaimerAccepted(true);
    };

    return (
      <div
        className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/65 backdrop-blur-sm animate-fade-in"
        onClick={(e) => {
          if (e.target === e.currentTarget) onClose();
        }}
      >
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="sub-proxy-disclaimer-title"
          className="w-full max-w-[520px] rounded-[16px] border border-amber-500/40 bg-[var(--bg-surface)] shadow-2xl overflow-hidden"
        >
          <div className="px-5 py-4 border-b border-[var(--border-subtle)] bg-amber-500/10 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-[9px] flex items-center justify-center bg-amber-500/20 text-amber-400 shrink-0">
                <AlertTriangle className="w-4 h-4" strokeWidth={1.8} />
              </div>
              <h2 id="sub-proxy-disclaimer-title" className="text-[15px] font-semibold text-[var(--text-primary)]">
                {ru ? 'VPN Спуфер — Предупреждение' : 'VPN Spoofer — Disclaimer'}
              </h2>
            </div>
            <button
              type="button"
              onClick={onClose}
              className="w-8 h-8 rounded-[8px] flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors"
              aria-label={ru ? 'Закрыть' : 'Close'}
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="p-5 space-y-4">
            <div className="p-3.5 rounded-[10px] border border-amber-500/35 bg-amber-500/10 text-[13px] leading-relaxed text-[var(--text-primary)] space-y-2">
              <p className="font-medium text-amber-300">
                {ru
                  ? 'Ваш аккаунт или подписка VPN могут быть заблокированы провайдером.'
                  : 'Your VPN account or subscription may be suspended or banned by your provider.'}
              </p>
              <p className="text-[12.5px] text-[var(--text-secondary)]">
                {ru
                  ? 'Подмена HWID и заголовков устройства (VPN Спуфер) может нарушать правила использования вашего VPN-сервиса. Разработчики ZHub не несут ответственности за блокировку аккаунта, аннулирование подписки, потерю средств или любые ограничения со стороны провайдера. Вы используете эту функцию исключительно на свой страх и риск.'
                  : 'Spoofing device HWID and client headers may violate your VPN provider terms of service. ZHub developers bear no responsibility for account bans, revoked subscriptions, financial loss, or provider restrictions. You use this feature entirely at your own risk.'}
              </p>
            </div>

            <label className="flex items-start gap-2.5 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={disclaimerChecked}
                onChange={(e) => setDisclaimerChecked(e.target.checked)}
                className="mt-0.5 w-4 h-4 rounded border-[var(--border-subtle)] accent-[var(--accent)]"
              />
              <span className="text-[12.5px] text-[var(--text-secondary)] leading-snug">
                {ru
                  ? 'Я понимаю риски блокировки подписки и принимаю полную ответственность на себя'
                  : 'I understand the risks to my VPN subscription and accept full responsibility'}
              </span>
            </label>

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={onClose}
                className="px-3.5 py-2 rounded-[9px] text-[12.5px] font-medium border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors"
              >
                {ru ? 'Отмена' : 'Cancel'}
              </button>
              <button
                type="button"
                disabled={!disclaimerChecked}
                onClick={handleAcceptDisclaimer}
                className="px-4 py-2 rounded-[9px] text-[12.5px] font-medium bg-[var(--accent)] text-white hover:opacity-90 disabled:opacity-45 transition-opacity"
              >
                {ru ? 'Принимаю и продолжить' : 'Accept and continue'}
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm animate-fade-in"
      onClick={(e) => {
        if (e.target === e.currentTarget && !creating && !savingManual) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-[680px] max-h-[90vh] flex flex-col overflow-hidden rounded-[16px] border border-[var(--border-subtle)] bg-[var(--bg-surface)] shadow-2xl"
      >
        {/* Header */}
        <div className="shrink-0 px-5 pt-4 pb-3 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 backdrop-blur space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-[9px] flex items-center justify-center bg-[var(--accent-soft)] text-[var(--accent)] shrink-0">
                <Fingerprint className="w-4 h-4" strokeWidth={1.7} />
              </div>
              <div className="min-w-0">
                <h2 className="text-[15px] font-semibold text-[var(--text-primary)] truncate">
                  {ru ? 'VPN Спуфер (HWID)' : 'VPN Spoofer (HWID)'}
                </h2>
                <p className="text-[12px] text-[var(--text-muted)] truncate">
                  {ru
                    ? 'Скопируйте отпечаток телефона в ZHub или поднимите локальный прокси'
                    : 'Clone your phone fingerprint into ZHub or run a local HWID proxy'}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={onClose}
              disabled={creating || savingManual}
              className="w-8 h-8 rounded-[8px] flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] transition-colors"
              aria-label={ru ? 'Закрыть' : 'Close'}
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Mode tabs */}
          <div className="grid grid-cols-2 gap-1.5 p-1 rounded-[10px] bg-[var(--bg-elevated)]/70 border border-[var(--border-subtle)]">
            <button
              type="button"
              onClick={() => {
                setTab('phone');
                setError(null);
              }}
              className={`flex items-center justify-center gap-2 px-3 py-1.5 rounded-[8px] text-[12.5px] font-medium transition-colors ${
                tab === 'phone'
                  ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm border border-[var(--border-subtle)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Smartphone className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.7} />
              <span>{ru ? 'Притвориться телефоном' : 'Masquerade as phone'}</span>
              {spoofActive && (
                <span className="w-2 h-2 rounded-full bg-[var(--status-ok)] shrink-0" />
              )}
            </button>
            <button
              type="button"
              onClick={() => {
                setTab('proxy');
                setError(null);
                void handleStopCapture();
              }}
              className={`flex items-center justify-center gap-2 px-3 py-1.5 rounded-[8px] text-[12.5px] font-medium transition-colors ${
                tab === 'proxy'
                  ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm border border-[var(--border-subtle)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Link2 className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.7} />
              <span>
                {ru ? 'Локальный прокси' : 'Local proxy'}
                {status && status.entries.length > 0 ? ` (${status.entries.length})` : ''}
              </span>
            </button>
          </div>
          {/* Mode summary so users immediately understand the difference */}
          <div className="px-3 py-2 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 text-[11.5px] text-[var(--text-secondary)] leading-snug">
            {tab === 'phone' ? (
              ru ? (
                <>
                  <span className="font-medium text-[var(--text-primary)]">1 телефон + сколько угодно ПК с ZHub:</span>{' '}
                  вы один раз копируете HWID телефона — после этого этот ПК (и любые другие ПК с ZHub, куда вы введёте тот же HWID) обновляют подписку напрямую из любой сети.
                </>
              ) : (
                <>
                  <span className="font-medium text-[var(--text-primary)]">1 phone + unlimited PCs with ZHub:</span>{' '}
                  capture your phone HWID once — this PC (and any other ZHub PC using the same HWID) refreshes the subscription directly from any network.
                </>
              )
            ) : ru ? (
              <>
                <span className="font-medium text-[var(--text-primary)]">Сколько угодно любых устройств (телефоны, планшеты, ПК):</span>{' '}
                домашний Wi-Fi и включённый ПК нужны только для добавления и обновления подписки — сам VPN после этого работает везде, включая мобильный интернет.
              </>
            ) : (
              <>
                <span className="font-medium text-[var(--text-primary)]">Unlimited devices (phones, tablets, PCs):</span>{' '}
                home Wi-Fi and this PC are only needed to add or refresh the subscription — VPN itself works everywhere afterward, including mobile data.
              </>
            )}
          </div>
        </div>

        <div className="flex-1 min-h-0 overflow-y-auto custom-scrollbar px-5 py-4 space-y-3.5">
          {error && (
            <div className="p-3 rounded-[10px] border border-[var(--status-err)]/40 bg-[var(--status-err-soft)] text-[12.5px] text-[var(--status-err)]">
              {error}
            </div>
          )}

          {successMsg && (
            <div className="flex items-center gap-2 p-3 rounded-[10px] border border-[var(--status-ok)]/40 bg-[var(--status-ok)]/10 text-[12.5px] text-[var(--status-ok)]">
              <Check className="w-4 h-4 shrink-0" />
              <span>{successMsg}</span>
            </div>
          )}

          {tab === 'phone' ? (
            <div className="space-y-4">
              {/* Yellow Local Network callout (Android first, then iPhone) */}
              <div className="p-3 rounded-[10px] border border-amber-500/45 bg-amber-500/12 flex items-start gap-2.5 text-[12px] text-amber-200 leading-relaxed">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" strokeWidth={1.8} />
                <div className="space-y-1.5">
                  <div>
                    <span className="font-semibold text-amber-300">Android: </span>
                    {ru
                      ? 'в настройках самого Happ включите «Локальная сеть» / «Разрешить LAN». В Hiddify при необходимости включите «Отправлять HWID» (Send HWID).'
                      : 'in Happ settings, enable Local Network / Allow LAN. In Hiddify, enable "Send HWID" in app settings if your provider requires HWID.'}
                  </div>
                  <div>
                    <span className="font-semibold text-amber-300">iPhone (iOS): </span>
                    {ru
                      ? 'откройте «Настройки → Приложения → Happ / V2RayTun / Hiddify» и включите «Локальная сеть» (Local Network). В самом Happ также проверьте пункт «Локальная сеть» / «Разрешить LAN».'
                      : 'open Settings → Apps → Happ / V2RayTun / Hiddify and enable Local Network. Inside Happ, also check Local Network / Allow LAN.'}
                  </div>
                  <div className="text-[11.5px] text-amber-200/85 pt-0.5 border-t border-amber-500/20">
                    <span className="font-medium text-amber-300">
                      {ru ? 'Перед захватом QR: ' : 'Before scanning QR: '}
                    </span>
                    {ru
                      ? 'временно выключите VPN на телефоне и убедитесь, что телефон и ПК подключены к одной Wi-Fi сети.'
                      : 'temporarily pause VPN on your phone and make sure your phone and PC are on the same Wi-Fi network.'}
                  </div>
                </div>
              </div>

              {/* Saved phone identity card */}
              {spoofId ? (
                <div
                  className={`p-4 rounded-[12px] border space-y-3 ${
                    spoofActive
                      ? 'border-[var(--status-ok)]/40 bg-[var(--status-ok)]/5'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div
                        className={`w-9 h-9 rounded-[10px] flex items-center justify-center shrink-0 ${
                          spoofActive
                            ? 'bg-[var(--status-ok)]/15 text-[var(--status-ok)]'
                            : 'bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                        }`}
                      >
                        <Smartphone className="w-4.5 h-4.5" strokeWidth={1.7} />
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[13.5px] font-semibold text-[var(--text-primary)] truncate">
                            {spoofId.label || (ru ? 'Телефон' : 'Phone')}
                          </span>
                          <span
                            className={`text-[10.5px] font-medium px-2 py-0.5 rounded-full ${
                              spoofActive
                                ? 'bg-[var(--status-ok)]/15 text-[var(--status-ok)]'
                                : 'bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                            }`}
                          >
                            {spoofActive
                              ? ru ? 'Активно' : 'Active'
                              : ru ? 'Отключено' : 'Paused'}
                          </span>
                        </div>
                        <div className="text-[11.5px] text-[var(--text-muted)]">
                          {spoofActive
                            ? ru
                              ? 'ZHub отправляет заголовки этого телефона при добавлении и обновлении подписок'
                              : 'ZHub sends this phone’s headers when importing or refreshing subscriptions'
                            : ru
                              ? 'Включите переключатель, чтобы ZHub обновлял подписки от имени этого телефона'
                              : 'Turn on the switch to refresh subscriptions using this phone’s identity'}
                        </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      role="switch"
                      aria-checked={spoofActive}
                      disabled={togglingSpoof}
                      onClick={() => void handleToggleSpoof()}
                      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
                        spoofActive ? 'bg-[var(--status-ok)]' : 'bg-[var(--border-strong)]'
                      } disabled:opacity-50`}
                    >
                      <span
                        className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                          spoofActive ? 'translate-x-4.5' : 'translate-x-1'
                        }`}
                      />
                    </button>
                  </div>

                  {/* Captured headers breakdown */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-2 border-t border-[var(--border-subtle)]/70 text-[11.5px]">
                    <div className="sm:col-span-2 flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
                      <div className="min-w-0 flex items-center gap-2">
                        <span className="text-[var(--text-muted)] shrink-0">x-hwid:</span>
                        <code className="font-mono text-[var(--text-primary)] truncate">
                          {spoofId.hwid || '—'}
                        </code>
                      </div>
                      {spoofId.hwid && (
                        <button
                          type="button"
                          onClick={() => void copyText('spoof:hwid', spoofId.hwid)}
                          className="text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] inline-flex items-center gap-1 shrink-0"
                        >
                          {copiedKey === 'spoof:hwid' ? (
                            <Check className="w-3 h-3 text-[var(--status-ok)]" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                        </button>
                      )}
                    </div>
                    <div className="sm:col-span-2 px-2.5 py-1.5 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] truncate">
                      <span className="text-[var(--text-muted)] mr-1.5">User-Agent:</span>
                      <code className="font-mono text-[var(--text-secondary)]">
                        {spoofId.user_agent || '—'}
                      </code>
                    </div>
                    <div className="px-2.5 py-1.5 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] truncate">
                      <span className="text-[var(--text-muted)] mr-1.5">OS:</span>
                      <code className="font-mono text-[var(--text-secondary)]">
                        {[spoofId.device_os, spoofId.ver_os].filter(Boolean).join(' ') || '—'}
                      </code>
                    </div>
                    <div className="px-2.5 py-1.5 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] truncate">
                      <span className="text-[var(--text-muted)] mr-1.5">Model:</span>
                      <code className="font-mono text-[var(--text-secondary)]">
                        {spoofId.device_model || '—'}
                      </code>
                    </div>
                    {extraEntries.length > 0 && (
                      <div className="sm:col-span-2 px-2.5 py-1.5 rounded-[8px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-0.5">
                        <div className="text-[10.5px] text-[var(--text-muted)]">
                          {ru ? 'Дополнительные заголовки:' : 'Extra headers:'}
                        </div>
                        {extraEntries.map(([k, v]) => (
                          <div key={k} className="truncate font-mono text-[11px] text-[var(--text-secondary)]">
                            {k}: {v}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => void handleStartCapture()}
                      disabled={startingCapture}
                      className="btn-secondary !min-h-[30px] !px-3 !text-[12px] inline-flex items-center gap-1.5"
                    >
                      <QrCode className="w-3.5 h-3.5 text-[var(--accent)]" />
                      <span>{ru ? 'Перезахватить по QR' : 'Recapture via QR'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => openManualEditor(spoofId)}
                      className="btn-secondary !min-h-[30px] !px-3 !text-[12px] inline-flex items-center gap-1.5"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                      <span>{ru ? 'Изменить вручную' : 'Edit manually'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleClearSpoof()}
                      disabled={togglingSpoof}
                      className="ml-auto text-[12px] text-[var(--text-muted)] hover:text-[var(--status-err)] inline-flex items-center gap-1 px-2 py-1 rounded hover:bg-[var(--status-err-soft)] transition-colors"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>{ru ? 'Сбросить' : 'Reset'}</span>
                    </button>
                  </div>
                </div>
              ) : (
                !capture?.active &&
                !manualOpen && (
                  <div className="p-4 rounded-[12px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 space-y-3">
                    <div className="space-y-1">
                      <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                        {ru
                          ? 'Захват отпечатка телефона за 10 секунд'
                          : 'Capture your phone fingerprint in 10 seconds'}
                      </div>
                      <p className="text-[12px] text-[var(--text-muted)] leading-relaxed">
                        {ru
                          ? 'На телефоне остаётся ваш обычный VPN-клиент (Happ, V2RayTun, Hiddify) с оригинальной подпиской. ZHub скопирует его HWID, User-Agent, ОС и модель — для провайдера ПК и телефон станут одним устройством, и оба будут автообновляться независимо.'
                          : 'Keep your regular VPN app (Happ, V2RayTun, Hiddify) on your phone with your original subscription. ZHub clones its HWID, User-Agent, OS, and model so your PC and phone appear as one device and both auto-refresh independently.'}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2.5">
                      <button
                        type="button"
                        onClick={() => void handleStartCapture()}
                        disabled={startingCapture}
                        className="btn-primary !min-h-[36px] !px-4 !text-[13px] inline-flex items-center gap-2"
                      >
                        {startingCapture ? (
                          <Loader2 className="w-4 h-4 animate-spin" />
                        ) : (
                          <QrCode className="w-4 h-4" />
                        )}
                        <span>{ru ? 'Захватить с телефона по QR' : 'Capture from phone via QR'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => openManualEditor(null)}
                        className="btn-secondary !min-h-[36px] !px-3.5 !text-[12.5px] inline-flex items-center gap-1.5"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                        <span>{ru ? 'Ввести HWID вручную' : 'Enter HWID manually'}</span>
                      </button>
                    </div>
                  </div>
                )
              )}

              {/* Active QR capture box */}
              {capture?.active && capture.capture_url && (
                <div className="p-4 rounded-[12px] border border-[var(--accent)]/50 bg-[var(--bg-elevated)]/40 space-y-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--text-primary)]">
                      <span className="w-2.5 h-2.5 rounded-full bg-[var(--accent)] animate-pulse shrink-0" />
                      <span>
                        {ru
                          ? 'Ждём запрос от VPN-клиента на телефоне…'
                          : 'Waiting for your phone’s VPN app…'}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleStopCapture()}
                      className="text-[12px] text-[var(--text-muted)] hover:text-[var(--text-primary)] inline-flex items-center gap-1 px-2 py-1 rounded hover:bg-[var(--bg-surface)]"
                    >
                      <StopCircle className="w-3.5 h-3.5" />
                      <span>{ru ? 'Остановить' : 'Stop'}</span>
                    </button>
                  </div>

                  <div className="flex flex-col sm:flex-row items-center gap-4">
                    {captureQrUrl && (
                      <img
                        src={captureQrUrl}
                        alt="Phone capture QR"
                        className="w-[180px] h-[180px] rounded-[10px] bg-white p-1.5 shrink-0 shadow-sm"
                      />
                    )}
                    <div className="space-y-2.5 text-[12px] text-[var(--text-secondary)] min-w-0 flex-1">
                      <ol className="list-decimal list-inside space-y-1.5 leading-snug">
                        <li>
                          {ru
                            ? 'Подключите телефон к тому же Wi-Fi, что и этот ПК.'
                            : 'Connect your phone to the same Wi-Fi network as this PC.'}
                        </li>
                        <li>
                          {ru
                            ? 'Откройте Happ / V2RayTun / Hiddify → «+» → «Сканировать QR» и наведите на код.'
                            : 'Open Happ / V2RayTun / Hiddify → "+" → "Scan QR" and scan this code.'}
                        </li>
                        <li>
                          {ru
                            ? 'ZHub сам поймает HWID и все заголовки — временную запись на телефоне можно сразу удалить.'
                            : 'ZHub automatically captures the HWID and headers — delete the temporary entry on your phone afterward.'}
                        </li>
                      </ol>

                      <div className="flex items-center gap-1.5 pt-1">
                        <input
                          type="text"
                          readOnly
                          value={capture.capture_url}
                          className="flex-1 min-w-0 px-2.5 py-1.5 rounded-[8px] text-[11.5px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
                        />
                        <button
                          type="button"
                          onClick={() => void copyText('capture:url', capture.capture_url!)}
                          className="btn-secondary !min-h-[30px] !px-2.5 !text-[11.5px] inline-flex items-center gap-1 shrink-0"
                        >
                          {copiedKey === 'capture:url' ? (
                            <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                          <span>
                            {copiedKey === 'capture:url'
                              ? ru ? 'Скопировано' : 'Copied'
                              : ru ? 'Копировать' : 'Copy'}
                          </span>
                        </button>
                      </div>

                      <p className="text-[11px] text-[var(--text-muted)]">
                        {ru
                          ? 'Если Windows покажет запрос брандмауэра — разрешите доступ для частной сети.'
                          : 'If Windows Firewall prompts, allow access on private networks.'}
                      </p>
                    </div>
                  </div>

                  {capture.last_browser_hit && (
                    <div className="flex items-start gap-2 p-2.5 rounded-[9px] border border-amber-500/40 bg-amber-500/10 text-[12px] text-amber-300">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>
                        {ru
                          ? 'Ссылка была открыта в браузере (камерой телефона) — браузер не отправляет HWID. Отсканируйте QR именно внутри Happ / V2RayTun / Hiddify.'
                          : 'The link was opened in a browser (camera app) — browsers do not send HWID. Scan this QR inside Happ / V2RayTun / Hiddify instead.'}
                      </span>
                    </div>
                  )}
                </div>
              )}

              {/* Manual identity editor */}
              {manualOpen && (
                <form
                  onSubmit={(e) => void handleSaveManual(e)}
                  className="p-4 rounded-[12px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 space-y-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                      {ru ? 'Ручная настройка отпечатка устройства' : 'Manual device fingerprint'}
                    </div>
                    <button
                      type="button"
                      onClick={() => setManualOpen(false)}
                      className="text-[11.5px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                    >
                      {ru ? 'Отмена' : 'Cancel'}
                    </button>
                  </div>

                  {/* Quick client presets */}
                  <div className="space-y-1">
                    <div className="text-[11px] text-[var(--text-muted)]">
                      {ru ? 'Быстро заполнить заголовки клиента:' : 'Quick client presets:'}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {CLIENT_PRESETS.map((p) => (
                        <button
                          key={p.name}
                          type="button"
                          onClick={() => {
                            setMUa(p.user_agent);
                            setMOs(p.device_os);
                            setMVerOs(p.ver_os);
                            setMModel(p.device_model);
                            if (!mLabel.trim()) setMLabel(p.name);
                          }}
                          className="px-2.5 py-1 rounded-[7px] text-[11.5px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--accent)] hover:text-[var(--text-primary)] transition-colors"
                        >
                          {p.name}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <div className="sm:col-span-2 space-y-1">
                      <label className="text-[11.5px] text-[var(--text-muted)]">
                        x-hwid ({ru ? 'уникальный ID телефона' : 'phone unique HWID'})
                      </label>
                      <input
                        type="text"
                        value={mHwid}
                        onChange={(e) => setMHwid(e.target.value)}
                        placeholder={ru ? 'Вставьте x-hwid из клиента или бота' : 'Paste x-hwid from your app or bot'}
                        spellCheck={false}
                        className="w-full px-3 py-1.5 rounded-[8px] text-[12.5px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                      />
                    </div>
                    <div className="sm:col-span-2 space-y-1">
                      <label className="text-[11.5px] text-[var(--text-muted)]">User-Agent</label>
                      <input
                        type="text"
                        value={mUa}
                        onChange={(e) => setMUa(e.target.value)}
                        placeholder="Happ/4.6.0/android"
                        spellCheck={false}
                        className="w-full px-3 py-1.5 rounded-[8px] text-[12.5px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-[11.5px] text-[var(--text-muted)]">x-device-os</label>
                      <input
                        type="text"
                        value={mOs}
                        onChange={(e) => setMOs(e.target.value)}
                        placeholder="Android / iOS"
                        className="w-full px-3 py-1.5 rounded-[8px] text-[12.5px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-[11.5px] text-[var(--text-muted)]">x-ver-os</label>
                      <input
                        type="text"
                        value={mVerOs}
                        onChange={(e) => setMVerOs(e.target.value)}
                        placeholder="15 / 18.2"
                        className="w-full px-3 py-1.5 rounded-[8px] text-[12.5px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-[11.5px] text-[var(--text-muted)]">x-device-model</label>
                      <input
                        type="text"
                        value={mModel}
                        onChange={(e) => setMModel(e.target.value)}
                        placeholder="iPhone16,2 / SM-S928B"
                        className="w-full px-3 py-1.5 rounded-[8px] text-[12.5px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-[11.5px] text-[var(--text-muted)]">
                        {ru ? 'Название (опционально)' : 'Label (optional)'}
                      </label>
                      <input
                        type="text"
                        value={mLabel}
                        onChange={(e) => setMLabel(e.target.value)}
                        placeholder={ru ? 'Мой телефон' : 'My Phone'}
                        className="w-full px-3 py-1.5 rounded-[8px] text-[12.5px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                      />
                    </div>
                  </div>

                  <div className="flex items-center justify-end pt-1">
                    <button
                      type="submit"
                      disabled={savingManual || (!mHwid.trim() && !mUa.trim())}
                      className="btn-primary !min-h-[34px] !px-4 !text-[12.5px] inline-flex items-center gap-2"
                    >
                      {savingManual && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                      <span>{ru ? 'Сохранить и включить' : 'Save & enable'}</span>
                    </button>
                  </div>
                </form>
              )}

              {/* Honest info note */}
              <div className="flex items-start gap-2.5 p-3 rounded-[10px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/30 text-[11.5px] text-[var(--text-muted)] leading-relaxed">
                <Info className="w-4 h-4 text-[var(--text-tertiary)] shrink-0 mt-0.5" strokeWidth={1.6} />
                <div className="space-y-1">
                  <p>
                    {ru
                      ? 'После захвата вставляйте в ZHub вашу обычную HTTPS-ссылку подписки — ПК и телефон будут обновляться напрямую и независимо, без сторонних серверов и без включённого ПК для телефона.'
                      : 'Once captured, paste your regular HTTPS subscription link into ZHub — both PC and phone refresh directly and independently without third-party servers.'}
                  </p>
                  <p>
                    {ru
                      ? 'Это закрывает лимит устройств по HWID (Remnawave и аналоги). Если провайдер дополнительно режет одновременные сессии с двух разных IP на самом VPN-сервере, одновременная работа с мобильной сети и домашнего Wi-Fi может зависеть от правил провайдера.'
                      : 'This satisfies HWID device limits. If your provider enforces simultaneous IP limits on the VPN server itself, concurrent mobile + Wi-Fi usage still depends on provider rules.'}
                  </p>
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              {/* Yellow Local Network callout (Android first, then iPhone) */}
              <div className="p-3 rounded-[10px] border border-amber-500/45 bg-amber-500/12 flex items-start gap-2.5 text-[12px] text-amber-200 leading-relaxed">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" strokeWidth={1.8} />
                <div className="space-y-1.5">
                  <div>
                    <span className="font-semibold text-amber-300">Android: </span>
                    {ru
                      ? 'чтобы телефон обновлял подписку по Wi-Fi через локальный прокси, в настройках Happ включите «Локальная сеть» / «Разрешить LAN».'
                      : 'for your phone to refresh subscriptions over Wi-Fi via local proxy, enable Local Network / Allow LAN inside Happ settings.'}
                  </div>
                  <div>
                    <span className="font-semibold text-amber-300">iPhone (iOS): </span>
                    {ru
                      ? 'откройте «Настройки → Приложения → Happ / V2RayTun / Hiddify» и включите «Локальная сеть» (Local Network), а в самом Happ проверьте «Разрешить LAN».'
                      : 'open Settings → Apps → Happ / V2RayTun / Hiddify and enable Local Network, and check Allow LAN inside Happ.'}
                  </div>
                </div>
              </div>

              {/* Collapsible Step-by-Step Guide for Local Proxy */}
              <div className="rounded-[11px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 overflow-hidden">
                <button
                  type="button"
                  onClick={() => setProxyGuideOpen((v) => !v)}
                  className="w-full px-3.5 py-2.5 flex items-center justify-between gap-2 text-left hover:bg-[var(--bg-elevated)]/70 transition-colors"
                >
                  <span className="inline-flex items-center gap-2 text-[12.5px] font-medium text-[var(--text-primary)]">
                    <BookOpen className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.7} />
                    <span>
                      {ru ? 'Пошаговый гайд: как пользоваться локальным прокси' : 'Step-by-step guide: how to use Local Proxy'}
                    </span>
                  </span>
                  {proxyGuideOpen ? (
                    <ChevronDown className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                  ) : (
                    <ChevronRight className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                  )}
                </button>
                {proxyGuideOpen && (
                  <div className="px-4 pb-3.5 pt-1 border-t border-[var(--border-subtle)] text-[12px] text-[var(--text-secondary)] space-y-2.5 leading-relaxed">
                    <p>
                      {ru
                        ? 'Локальный прокси поднимает мини-сервер прямо на этом ПК: все запросы подписки проходят через него и уходят к вашему VPN-провайдеру с одним и тем же фиксированным HWID.'
                        : 'Local Proxy runs a tiny server on this PC: all subscription refreshes go through it and reach your VPN provider with one fixed HWID.'}
                    </p>
                    <ol className="list-decimal list-inside space-y-1.5">
                      <li>
                        {ru
                          ? 'Вставьте оригинальную ссылку на VPN-подписку в поле ниже и нажмите «Создать прокси-ссылку».'
                          : 'Paste your original VPN subscription link below and click Create proxy link.'}
                      </li>
                      <li>
                        {ru
                          ? 'Для этого ПК: нажмите «Импортировать в ZHub» (используется 127.0.0.1) — ZHub будет обновлять подписку с этим HWID автоматически.'
                          : 'For this PC: click Import into ZHub (uses 127.0.0.1) so ZHub refreshes with this HWID automatically.'}
                      </li>
                      <li>
                        {ru
                          ? 'Для телефона по Wi-Fi: нажмите «QR для телефона» на карточке ссылки (доступ по LAN включится сам) и отсканируйте QR в Happ / V2RayTun / Hiddify — либо обычной камерой телефона.'
                          : 'For a phone on Wi-Fi: click Phone QR on the entry (LAN access turns on automatically) and scan it in Happ / V2RayTun / Hiddify — or with your regular phone camera.'}
                      </li>
                      <li>
                        {ru
                          ? 'Вне дома (LTE / другой Wi-Fi) VPN продолжает работать автономно из кэша. Когда вернётесь домой при включённом ПК, список серверов обновится по Wi-Fi под тем же HWID.'
                          : 'Away from home (LTE / another Wi-Fi), VPN keeps working from cached servers. Once you are back on home Wi-Fi with this PC on, servers refresh under the same HWID.'}
                      </li>
                    </ol>
                    <p className="text-[11.5px] text-[var(--text-muted)]">
                      {ru
                        ? 'Важно: обновление по LAN-ссылке работает только пока ПК включён и оба устройства в одной Wi-Fi сети. Сам VPN-трафик при этом идёт напрямую к серверу провайдера.'
                        : 'Note: refreshing via the LAN link only works while this PC is on and on the same Wi-Fi network. Actual VPN traffic still goes directly to your VPN server.'}
                    </p>
                  </div>
                )}
              </div>

              {/* Create form */}
              <form
                onSubmit={(e) => void handleCreate(e)}
                className="space-y-3 p-4 rounded-[12px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40"
              >
                <div className="space-y-1.5">
                  <label className="text-[12px] font-medium text-[var(--text-secondary)]">
                    {ru ? 'Ссылка на VPN-подписку' : 'VPN subscription URL'}
                  </label>
                  <input
                    type="text"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="https://example.com/sub/... · happ://add/... · v2raytun://..."
                    spellCheck={false}
                    autoComplete="off"
                    className="w-full px-3 py-2 rounded-[9px] text-[13px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)]/70 focus:outline-none focus:border-[var(--accent)]"
                    required
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 items-end">
                  <div className="space-y-1">
                    <label className="block text-[11.5px] text-[var(--text-muted)]">
                      {ru ? 'Название (необязательно)' : 'Label (optional)'}
                    </label>
                    <input
                      type="text"
                      value={nameInput}
                      onChange={(e) => setNameInput(e.target.value)}
                      placeholder={ru ? 'Например, Мой VPN' : 'e.g. My VPN'}
                      className="w-full h-[34px] px-3 rounded-[8px] text-[12.5px] bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)]/70 focus:outline-none focus:border-[var(--accent)]"
                    />
                  </div>

                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <label className="text-[11.5px] text-[var(--text-muted)] whitespace-nowrap shrink-0">
                        HWID
                      </label>
                      <div className="flex items-center gap-2.5 shrink-0">
                        {spoofId?.hwid && (
                          <button
                            type="button"
                            onClick={() => setHwidInput(spoofId.hwid)}
                            className="inline-flex items-center gap-1 text-[11px] text-[var(--status-ok)] hover:underline whitespace-nowrap shrink-0"
                          >
                            <Smartphone className="w-3 h-3 shrink-0" />
                            <span>{ru ? 'С телефона' : 'From phone'}</span>
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setHwidInput(makeUuidV4())}
                          className="inline-flex items-center gap-1 text-[11px] text-[var(--accent)] hover:underline whitespace-nowrap shrink-0"
                        >
                          <RefreshCw className="w-3 h-3 shrink-0" />
                          <span>{ru ? 'Сгенерировать' : 'Generate'}</span>
                        </button>
                      </div>
                    </div>
                    <input
                      type="text"
                      value={hwidInput}
                      onChange={(e) => setHwidInput(e.target.value)}
                      placeholder={ru ? 'Случайный UUID или свой HWID' : 'Random UUID or custom HWID'}
                      spellCheck={false}
                      className="w-full h-[34px] px-3 rounded-[8px] text-[12px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)] placeholder:text-[var(--text-muted)]/70 focus:outline-none focus:border-[var(--accent)]"
                    />
                  </div>
                </div>

                <div className="flex items-center justify-end pt-1">
                  <button
                    type="submit"
                    disabled={!urlInput.trim() || creating}
                    className="btn-primary !min-h-[34px] !px-4 !text-[13px] inline-flex items-center gap-2"
                  >
                    {creating ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Link2 className="w-3.5 h-3.5" />
                    )}
                    <span>{ru ? 'Создать прокси-ссылку' : 'Create proxy link'}</span>
                  </button>
                </div>
              </form>

              {/* LAN toggle & server status */}
              <div className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 rounded-[10px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/30">
                <div className="flex items-center gap-2.5 min-w-0">
                  <Wifi className="w-4 h-4 text-[var(--accent)] shrink-0" strokeWidth={1.6} />
                  <div className="min-w-0">
                    <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                      {ru ? 'Доступ из локальной сети (Wi-Fi / LAN)' : 'Allow LAN / Wi-Fi devices'}
                    </div>
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      {status?.running
                        ? ru
                          ? `Локальный сервер работает на порту ${status.port}${status.allow_lan && status.lan_ip ? ` · LAN IP: ${status.lan_ip}` : ' · только этот ПК'}`
                          : `Local server running on port ${status.port}${status.allow_lan && status.lan_ip ? ` · LAN IP: ${status.lan_ip}` : ' · localhost only'}`
                        : ru
                          ? 'Запустится автоматически после создания первой ссылки'
                          : 'Starts automatically once you create a link'}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={Boolean(status?.allow_lan)}
                  disabled={!status || togglingLan}
                  onClick={() => void handleToggleLan()}
                  className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
                    status?.allow_lan ? 'bg-[var(--accent)]' : 'bg-[var(--border-strong)]'
                  } disabled:opacity-50`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                      status?.allow_lan ? 'translate-x-4.5' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>

              {/* Saved proxies */}
              <div className="space-y-2.5">
                <div className="text-[12px] font-medium text-[var(--text-secondary)]">
                  {ru
                    ? `Созданные прокси-ссылки (${status?.entries.length ?? 0})`
                    : `Created proxy links (${status?.entries.length ?? 0})`}
                </div>

                {loading && !status ? (
                  <div className="flex items-center justify-center py-6 text-[var(--text-muted)]">
                    <Loader2 className="w-4 h-4 animate-spin" />
                  </div>
                ) : !status || status.entries.length === 0 ? (
                  <div className="p-4 rounded-[10px] border border-dashed border-[var(--border-subtle)] text-center text-[12.5px] text-[var(--text-muted)]">
                    {ru
                      ? 'Пока нет прокси-ссылок. Вставьте подписку выше — ZHub выдаст локальную ссылку с единым HWID.'
                      : 'No proxy links yet. Paste a subscription above to create a local single-HWID link.'}
                  </div>
                ) : (
                  status.entries.map((entry) => {
                    const isBusy =
                      busyId === entry.id ||
                      busyId === `import:${entry.local_url}` ||
                      busyId === `lanqr:${entry.id}`;
                    const qrOpen = lanQr?.id === entry.id;
                    return (
                      <div
                        key={entry.id}
                        className="p-3.5 rounded-[11px] border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 space-y-2.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="text-[13px] font-semibold text-[var(--text-primary)] truncate">
                              {entry.name}
                            </div>
                            <div className="text-[11.5px] text-[var(--text-muted)] truncate">
                              {entry.source_host}
                              {entry.request_count > 0 &&
                                (ru
                                  ? ` · запросов: ${entry.request_count}`
                                  : ` · requests: ${entry.request_count}`)}
                            </div>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleShowPhoneQr(entry.id)}
                              className={`btn-secondary !min-h-[28px] !px-2.5 !text-[11.5px] inline-flex items-center gap-1.5 ${
                                qrOpen ? '!border-[var(--accent)] !text-[var(--accent)]' : ''
                              }`}
                            >
                              {busyId === `lanqr:${entry.id}` ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                <QrCode className="w-3 h-3" />
                              )}
                              <span>{ru ? 'QR для телефона' : 'Phone QR'}</span>
                            </button>
                            {onImportUrl && (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleImport(entry.local_url, entry.name)}
                                className="btn-secondary !min-h-[28px] !px-2.5 !text-[11.5px] inline-flex items-center gap-1.5"
                              >
                                {busyId === `import:${entry.local_url}` ? (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                ) : (
                                  <Download className="w-3 h-3" />
                                )}
                                <span>{ru ? 'В ZHub' : 'Import'}</span>
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleDelete(entry.id)}
                              className="w-7 h-7 rounded-[7px] flex items-center justify-center text-[var(--text-muted)] hover:text-[var(--status-err)] hover:bg-[var(--status-err-soft)] transition-colors"
                              aria-label={ru ? 'Удалить' : 'Delete'}
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>

                        {/* Local URL */}
                        <div className="space-y-1">
                          <div className="text-[11px] text-[var(--text-muted)]">
                            {ru ? 'Локальная ссылка (этот ПК)' : 'Local link (this PC)'}
                          </div>
                          <div className="flex items-center gap-1.5">
                            <input
                              type="text"
                              readOnly
                              value={entry.local_url}
                              className="flex-1 min-w-0 px-2.5 py-1.5 rounded-[8px] text-[12px] font-mono bg-[var(--bg-surface)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
                            />
                            <button
                              type="button"
                              onClick={() => void copyText(`local:${entry.id}`, entry.local_url)}
                              className="btn-secondary !min-h-[30px] !px-2.5 !text-[11.5px] inline-flex items-center gap-1 shrink-0"
                            >
                              {copiedKey === `local:${entry.id}` ? (
                                <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                              <span>
                                {copiedKey === `local:${entry.id}`
                                  ? ru ? 'Скопировано' : 'Copied'
                                  : ru ? 'Копировать' : 'Copy'}
                              </span>
                            </button>
                          </div>
                        </div>

                        {/* LAN URL */}
                        {entry.lan_url && (
                          <div className="space-y-1">
                            <div className="text-[11px] text-[var(--text-muted)]">
                              {ru
                                ? 'Ссылка для телефона и других устройств в Wi-Fi'
                                : 'LAN / Wi-Fi link for other devices'}
                            </div>
                            <div className="flex items-center gap-1.5">
                              <input
                                type="text"
                                readOnly
                                value={entry.lan_url}
                                className="flex-1 min-w-0 px-2.5 py-1.5 rounded-[8px] text-[12px] font-mono bg-[var(--bg-surface)] border border-[var(--accent)]/40 text-[var(--text-primary)]"
                              />
                              <button
                                type="button"
                                onClick={() => void copyText(`lan:${entry.id}`, entry.lan_url!)}
                                className="btn-secondary !min-h-[30px] !px-2.5 !text-[11.5px] inline-flex items-center gap-1 shrink-0"
                              >
                                {copiedKey === `lan:${entry.id}` ? (
                                  <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5" />
                                )}
                                <span>
                                  {copiedKey === `lan:${entry.id}`
                                    ? ru ? 'Скопировано' : 'Copied'
                                    : ru ? 'Копировать' : 'Copy'}
                                </span>
                              </button>
                            </div>
                          </div>
                        )}

                        {/* Fixed HWID */}
                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-[var(--border-subtle)]/70">
                          <div className="flex items-center gap-1.5 min-w-0 text-[11.5px]">
                            <span className="text-[var(--text-muted)] shrink-0">HWID:</span>
                            <code className="font-mono text-[var(--text-secondary)] truncate">
                              {entry.hwid}
                            </code>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => void copyText(`hwid:${entry.id}`, entry.hwid)}
                              className="text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] inline-flex items-center gap-1 px-1.5 py-0.5 rounded hover:bg-[var(--bg-surface)]"
                            >
                              {copiedKey === `hwid:${entry.id}` ? (
                                <Check className="w-3 h-3 text-[var(--status-ok)]" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                              <span>{ru ? 'Копировать' : 'Copy'}</span>
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleRegenHwid(entry.id)}
                              className="text-[11px] text-[var(--accent)] hover:underline inline-flex items-center gap-1 px-1.5 py-0.5 rounded"
                            >
                              <RefreshCw
                                className={`w-3 h-3 ${busyId === entry.id ? 'animate-spin' : ''}`}
                              />
                              <span>{ru ? 'Новый HWID' : 'New HWID'}</span>
                            </button>
                          </div>
                        </div>

                        {qrOpen && lanQr && (
                          <div className="mt-2 p-3.5 rounded-[10px] border border-[var(--accent)]/40 bg-[var(--bg-surface)] flex flex-col sm:flex-row items-center sm:items-start gap-3.5">
                            <img
                              src={lanQr.dataUrl}
                              alt={ru ? 'QR-код подписки для телефона' : 'Phone subscription QR code'}
                              className="w-[164px] h-[164px] rounded-[8px] bg-white p-1.5 shrink-0"
                            />
                            <div className="space-y-2 text-[12px] text-[var(--text-secondary)] min-w-0">
                              <div className="font-semibold text-[var(--text-primary)]">
                                {ru
                                  ? 'QR-подписка с автообновлением по Wi-Fi'
                                  : 'Wi-Fi auto-updating subscription QR'}
                              </div>
                              <ul className="space-y-1 text-[11.5px] text-[var(--text-muted)] leading-snug list-disc pl-4">
                                <li>
                                  {ru
                                    ? 'Сканируйте в Happ / V2RayTun / Hiddify или обычной камерой телефона — откроется страница с кнопками для этих приложений.'
                                    : 'Scan inside Happ / V2RayTun / Hiddify or with your regular phone camera to open a quick-import page.'}
                                </li>
                                <li>
                                  {ru
                                    ? 'Вне дома (LTE / другой Wi-Fi) VPN работает автономно из кэша; дома при включённом ПК серверы обновляются автоматически под тем же HWID.'
                                    : 'Away from home (LTE / other Wi-Fi), VPN keeps working from cache; back on home Wi-Fi with this PC on, servers refresh automatically with the same HWID.'}
                                </li>
                                <li>
                                  {ru
                                    ? 'На время обновления по Wi-Fi выключите VPN на телефоне (или включите обход локальной сети). Если роутер сменит локальный IP ПК — просто пересканируйте QR.'
                                    : 'Turn off VPN on your phone while refreshing over Wi-Fi (or enable LAN bypass). If your router assigns a new local IP to this PC, scan the QR again.'}
                                </li>
                              </ul>
                              <div className="flex flex-wrap items-center gap-2 pt-0.5">
                                <button
                                  type="button"
                                  onClick={() => void copyText(`lanqr:${entry.id}`, lanQr.url)}
                                  className="btn-secondary !min-h-[28px] !px-2.5 !text-[11.5px] inline-flex items-center gap-1.5"
                                >
                                  {copiedKey === `lanqr:${entry.id}` ? (
                                    <Check className="w-3 h-3 text-[var(--status-ok)]" />
                                  ) : (
                                    <Copy className="w-3 h-3" />
                                  )}
                                  <span>
                                    {copiedKey === `lanqr:${entry.id}`
                                      ? ru ? 'Скопировано' : 'Copied'
                                      : ru ? 'Скопировать LAN-ссылку' : 'Copy LAN link'}
                                  </span>
                                </button>
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
