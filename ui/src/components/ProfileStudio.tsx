import { useEffect, useRef, useState, type CSSProperties } from 'react';
import { isTauri } from '@tauri-apps/api/core';
import { api } from '../api';
import { useZhubStore } from '../store';
import type { LocalProfilePreview } from '../types';
import { blankLocalWireGuardFields, buildLocalWireGuardConfig, type LocalWireGuardFields } from '../utils/profileStudio';
import { readVpnImportFile } from '../utils/vpnImportFile';
import { Button } from './ui';

type Source = 'build' | 'conf';
type Phase = 'idle' | 'validating' | 'reading' | 'saving';
type Validated = { text: string; name: string; metadata: LocalProfilePreview };

export function ProfileStudio({ onClose }: { onClose: () => void }) {
  const lang = useZhubStore(s => s.lang);
  const capabilities = useZhubStore(s => s.state?.capabilities);
  const platform = useZhubStore(s => s.state?.platform);
  const ru = lang === 'ru';
  const l = (en: string, ruText: string) => ru ? ruText : en;
  const [source, setSource] = useState<Source>('build');
  const [fields, setFields] = useState<LocalWireGuardFields>({ ...blankLocalWireGuardFields });
  const [conf, setConf] = useState('');
  const [phase, setPhase] = useState<Phase>('idle');
  const [validated, setValidated] = useState<Validated | null>(null);
  const [error, setError] = useState('');
  const epoch = useRef(0);
  const saveLock = useRef(false);
  useEffect(() => () => { epoch.current++; }, []);

  const resetPreview = () => {
    epoch.current++;
    setValidated(null);
    setError('');
    if (!saveLock.current) setPhase('idle');
  };
  const changeField = (field: keyof LocalWireGuardFields, value: string) => {
    if (saveLock.current) return;
    resetPreview();
    setFields(prev => ({ ...prev, [field]: value }));
  };
  const changeSource = (value: Source) => {
    if (saveLock.current || source === value) return;
    resetPreview();
    setSource(value);
    // Don't retain credentials silently in another tab.
    setFields({ ...blankLocalWireGuardFields });
    setConf('');
  };

  const genericInvalid = () => l('Invalid or unsupported configuration. Check your fields; nothing was saved.', '\u041d\u0435\u043a\u043e\u0440\u0440\u0435\u043a\u0442\u043d\u0430\u044f \u0438\u043b\u0438 \u043d\u0435\u043f\u043e\u0434\u0434\u0435\u0440\u0436\u0438\u0432\u0430\u0435\u043c\u0430\u044f \u043a\u043e\u043d\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u044f. \u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u043f\u043e\u043b\u044f; \u043d\u0438\u0447\u0435\u0433\u043e \u043d\u0435 \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e.');
  const genericSave = () => l('Save was not confirmed. Check the profile list before retrying.', '\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u0438\u0435 \u043d\u0435 \u043f\u043e\u0434\u0442\u0432\u0435\u0440\u0436\u0434\u0435\u043d\u043e. \u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0441\u043f\u0438\u0441\u043e\u043a \u043f\u0440\u043e\u0444\u0438\u043b\u0435\u0439 \u043f\u0435\u0440\u0435\u0434 \u043f\u043e\u0432\u0442\u043e\u0440\u043d\u043e\u0439 \u043f\u043e\u043f\u044b\u0442\u043a\u043e\u0439.');
  const safePreviewError = (reason: unknown) => {
    // The Rust preview returns only fixed diagnostics. Unknown transport
    // errors are never copied to the screen (they could contain input data).
    const raw = reason instanceof Error ? reason.message : String(reason);
    switch (raw) {
      case 'Desktop profile validation required': return l('Validation requires the ZHub desktop app.', '\u0414\u043b\u044f \u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0438 \u043e\u0442\u043a\u0440\u043e\u0439\u0442\u0435 \u043d\u0430\u0441\u0442\u043e\u043b\u044c\u043d\u043e\u0435 \u043f\u0440\u0438\u043b\u043e\u0436\u0435\u043d\u0438\u0435 ZHub.');
      case 'validation error (profile_studio): explicit profile DNS cannot be preserved by this managed runtime':
        return l('This managed WireGuard engine cannot preserve explicit profile DNS. Nothing was saved.', '\u042d\u0442\u043e\u0442 \u0434\u0432\u0438\u0436\u043e\u043a WireGuard \u043d\u0435 \u043f\u043e\u0434\u0434\u0435\u0440\u0436\u0438\u0432\u0430\u0435\u0442 \u0437\u0430\u0434\u0430\u043d\u043d\u044b\u0439 \u0432 \u043f\u0440\u043e\u0444\u0438\u043b\u0435 DNS. \u041d\u0438\u0447\u0435\u0433\u043e \u043d\u0435 \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e.');
      case 'validation error (profile_studio): missing or invalid allowed IPs':
        return l('Allowed IPs must be valid and explicitly specified. Nothing was saved.', 'Allowed IPs \u0434\u043e\u043b\u0436\u043d\u044b \u0431\u044b\u0442\u044c \u044f\u0432\u043d\u043e \u0443\u043a\u0430\u0437\u0430\u043d\u044b \u0438 \u0438\u043c\u0435\u0442\u044c \u043a\u043e\u0440\u0440\u0435\u043a\u0442\u043d\u044b\u0439 \u0444\u043e\u0440\u043c\u0430\u0442. \u041d\u0438\u0447\u0435\u0433\u043e \u043d\u0435 \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e.');
      case 'validation error (profile_studio): invalid private key':
      case 'validation error (profile_studio): invalid public key':
      case 'validation error (profile_studio): invalid preshared key':
        return l('Check the keys issued for your VPN. Nothing was saved.', '\u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u043a\u043b\u044e\u0447\u0438, \u0432\u044b\u0434\u0430\u043d\u043d\u044b\u0435 \u0434\u043b\u044f \u0432\u0430\u0448\u0435\u0433\u043e VPN. \u041d\u0438\u0447\u0435\u0433\u043e \u043d\u0435 \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e.');
      case 'validation error (profile_studio): invalid interface address':
        return l('Check the interface addresses. Nothing was saved.', '\u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0430\u0434\u0440\u0435\u0441\u0430 \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0430. \u041d\u0438\u0447\u0435\u0433\u043e \u043d\u0435 \u0441\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e.');
      default: return genericInvalid();
    }
  };

  const validate = async () => {
    if (phase !== 'idle' || saveLock.current) return;
    const token = ++epoch.current;
    setError('');
    setValidated(null);
    let text: string;
    const name = fields.name.trim() || (source === 'build' ? 'Local WireGuard' : 'Imported .conf');
    try {
      if (/\p{Cc}/u.test(name) || name.length > 100) throw new Error('Invalid name');
      text = source === 'build' ? buildLocalWireGuardConfig(fields) : conf;
      if (!text.trim() || new TextEncoder().encode(text).length > 64 * 1024) throw new Error('Invalid size');
    } catch {
      setError(genericInvalid());
      return;
    }
    setPhase('validating');
    try {
      const metadata = await api.previewLocalVpnProfile(text);
      if (token !== epoch.current) return;
      setValidated({ text, name, metadata });
    } catch (reason) {
      if (token === epoch.current) setError(safePreviewError(reason));
    } finally {
      if (token === epoch.current) setPhase('idle');
    }
  };

  const loadFile = async (input: Promise<string | null>) => {
    if (saveLock.current) return;
    const token = ++epoch.current;
    setError('');
    setValidated(null);
    setPhase('reading');
    try {
      const text = await input;
      if (token !== epoch.current) return;
      if (text !== null && new TextEncoder().encode(text).length <= 64 * 1024) setConf(text);
      else if (text !== null) setError(l('Configuration is too large (64 KiB max).', '\u041a\u043e\u043d\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u044f \u0441\u043b\u0438\u0448\u043a\u043e\u043c \u0431\u043e\u043b\u044c\u0448\u0430\u044f (\u043c\u0430\u043a\u0441\u0438\u043c\u0443\u043c 64 \u041a\u0438\u0411).'));
    } catch {
      if (token === epoch.current) setError(l('Could not read the file.', '\u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u043f\u0440\u043e\u0447\u0438\u0442\u0430\u0442\u044c \u0444\u0430\u0439\u043b.'));
    } finally {
      if (token === epoch.current) setPhase('idle');
    }
  };

  const save = async () => {
    if (!validated || saveLock.current || phase !== 'idle') return;
    const snapshot = validated;
    const token = ++epoch.current;
    saveLock.current = true;
    setPhase('saving');
    setError('');
    // The same exact configuration previously checked by the native parser;
    // no subscription fetch, auto-connection, profile replacement or route edit.
    const before = new Set(useZhubStore.getState().state?.profiles.map(p => p.id) ?? []);
    try {
      const result = await api.importVpnProfiles(snapshot.text, snapshot.name);
      const store = useZhubStore.getState();
      store.applyState(result.state);
      const added = result.state.profiles.filter(p => !before.has(p.id));
      const current = useZhubStore.getState().state;
      const confirmed = result.added === 1 && result.rejected.length === 0 && added.length === 1
        && current?.profiles.some(p => p.id === added[0].id);
      if (token !== epoch.current) return;
      if (!confirmed) {
        setError(genericSave());
        setValidated(null);
        return;
      }
      useZhubStore.getState().showToast(l('Profile saved. Connect when ready.', '\u041f\u0440\u043e\u0444\u0438\u043b\u044c \u0441\u043e\u0445\u0440\u0430\u043d\u0451\u043d. \u041f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u0435\u0441\u044c, \u043a\u043e\u0433\u0434\u0430 \u0431\u0443\u0434\u0435\u0442\u0435 \u0433\u043e\u0442\u043e\u0432\u044b.'), 'ok');
      // Release all form-held credentials without returning the raw config.
      setFields({ ...blankLocalWireGuardFields });
      setConf('');
      setValidated(null);
      onClose();
    } catch {
      if (token === epoch.current) {
        setError(genericSave());
        setValidated(null);
      }
    } finally {
      saveLock.current = false;
      if (token === epoch.current) setPhase('idle');
    }
  };

  const close = () => {
    if (saveLock.current) return;
    epoch.current++;
    setConf('');
    setFields({ ...blankLocalWireGuardFields });
    setValidated(null);
    onClose();
  };

  const field = (key: keyof LocalWireGuardFields, label: string, optional = false, secret = false) => (
    <label key={key} className="space-y-1 block min-w-0">
      <span className="block text-[12px] text-[var(--text-secondary)]">{label}</span>
      <input type={secret ? 'password' : 'text'} aria-label={label} autoComplete="off" spellCheck={false}
        maxLength={key === 'name' ? 100 : 8192}
        className="input-field text-[13px]" value={fields[key]} disabled={phase === 'saving'}
        required={!optional} onChange={(e) => changeField(key, e.target.value)} />
    </label>
  );

  const preview = validated?.metadata;
  const missing = preview?.engine === 'AmneziaWG' ? !capabilities?.amneziawg_found : !capabilities?.singbox_found;
  return (
    <section aria-label={l('Profile Studio', '\u0421\u0442\u0443\u0434\u0438\u044f \u043f\u0440\u043e\u0444\u0438\u043b\u0435\u0439')} className="surface-card p-5 space-y-4">
      <header className="space-y-1">
        <h3 className="text-sm font-semibold">{l('Profile Studio', '\u0421\u0442\u0443\u0434\u0438\u044f \u043f\u0440\u043e\u0444\u0438\u043b\u0435\u0439')}</h3>
        <p className="text-[13px] text-[var(--text-secondary)] leading-relaxed">
          {l('Build a standard local VPN profile with credentials already issued for your own or authorized VPN server. This does not register a remote account or issue Cloudflare credentials.', '\u0421\u043e\u0437\u0434\u0430\u0439\u0442\u0435 \u0441\u0442\u0430\u043d\u0434\u0430\u0440\u0442\u043d\u044b\u0439 \u043b\u043e\u043a\u0430\u043b\u044c\u043d\u044b\u0439 VPN-\u043f\u0440\u043e\u0444\u0438\u043b\u044c \u0438\u0437 \u0443\u0436\u0435 \u0432\u044b\u0434\u0430\u043d\u043d\u044b\u0445 \u0434\u0430\u043d\u043d\u044b\u0445 \u0441\u0432\u043e\u0435\u0433\u043e \u0438\u043b\u0438 \u0440\u0430\u0437\u0440\u0435\u0448\u0451\u043d\u043d\u043e\u0433\u043e VPN-\u0441\u0435\u0440\u0432\u0435\u0440\u0430. \u0421\u0442\u0443\u0434\u0438\u044f \u043d\u0435 \u0440\u0435\u0433\u0438\u0441\u0442\u0440\u0438\u0440\u0443\u0435\u0442 \u0443\u0434\u0430\u043b\u0451\u043d\u043d\u044b\u0439 \u0430\u043a\u043a\u0430\u0443\u043d\u0442 \u0438 \u043d\u0435 \u0432\u044b\u0434\u0430\u0451\u0442 \u043a\u043b\u044e\u0447\u0438 Cloudflare.')}
        </p>
      </header>
      <div role="group" aria-label={l('Profile source', '\u0418\u0441\u0442\u043e\u0447\u043d\u0438\u043a \u043f\u0440\u043e\u0444\u0438\u043b\u044f')} className="flex flex-wrap gap-2">
        <Button variant={source === 'build' ? 'primary' : 'secondary'} disabled={phase === 'saving'} onClick={() => changeSource('build')}>
          {l('Build WireGuard', '\u0421\u043e\u0437\u0434\u0430\u0442\u044c WireGuard')}
        </Button>
        <Button variant={source === 'conf' ? 'primary' : 'secondary'} disabled={phase === 'saving'} onClick={() => changeSource('conf')}>
          {l('Check .conf', '\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c .conf')}
        </Button>
      </div>
      {field('name', l('Profile name', '\u041d\u0430\u0437\u0432\u0430\u043d\u0438\u0435 \u043f\u0440\u043e\u0444\u0438\u043b\u044f'), true)}
      {source === 'build' ? (
        <div className="grid gap-3 sm:grid-cols-2">
          {field('privateKey', l('Private key', '\u041f\u0440\u0438\u0432\u0430\u0442\u043d\u044b\u0439 \u043a\u043b\u044e\u0447'), false, true)}
          {field('publicKey', l('Peer public key', '\u041f\u0443\u0431\u043b\u0438\u0447\u043d\u044b\u0439 \u043a\u043b\u044e\u0447 \u0443\u0437\u043b\u0430'), false, true)}
          {field('endpoint', l('Endpoint', '\u0421\u0435\u0440\u0432\u0435\u0440 \u0438 \u043f\u043e\u0440\u0442'))}
          {field('address', l('Interface address(es)', '\u0410\u0434\u0440\u0435\u0441\u0430 \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0430'))}
          {field('allowedIps', l('Allowed IPs', '\u0420\u0430\u0437\u0440\u0435\u0448\u0451\u043d\u043d\u044b\u0435 IP (Allowed IPs)'))}
          {field('presharedKey', l('Preshared key (optional)', '\u041e\u0431\u0449\u0438\u0439 \u043a\u043b\u044e\u0447 PSK (\u043d\u0435\u043e\u0431\u044f\u0437\u0430\u0442\u0435\u043b\u044c\u043d\u043e)'), true, true)}
          {field('dns', l('DNS (optional)', 'DNS (\u043d\u0435\u043e\u0431\u044f\u0437\u0430\u0442\u0435\u043b\u044c\u043d\u043e)'), true)}
          {field('mtu', l('MTU (optional)', 'MTU (\u043d\u0435\u043e\u0431\u044f\u0437\u0430\u0442\u0435\u043b\u044c\u043d\u043e)'), true)}
          {field('keepalive', l('Persistent keepalive (optional)', 'Persistent keepalive (\u043d\u0435\u043e\u0431\u044f\u0437\u0430\u0442\u0435\u043b\u044c\u043d\u043e)'), true)}
          <p className="text-[12px] text-[var(--text-tertiary)] sm:col-span-2 leading-relaxed">
            {l('Addresses and Allowed IPs must be explicitly supplied. No routes are inserted automatically. Explicit profile DNS is checked but is not supported by the managed WireGuard engine.', '\u0410\u0434\u0440\u0435\u0441\u0430 \u0438 Allowed IPs \u043d\u0435\u043e\u0431\u0445\u043e\u0434\u0438\u043c\u043e \u0443\u043a\u0430\u0437\u0430\u0442\u044c \u044f\u0432\u043d\u043e. \u041c\u0430\u0440\u0448\u0440\u0443\u0442\u044b \u043d\u0435 \u0434\u043e\u0431\u0430\u0432\u043b\u044f\u044e\u0442\u0441\u044f \u0430\u0432\u0442\u043e\u043c\u0430\u0442\u0438\u0447\u0435\u0441\u043a\u0438. DNS \u0438\u0437 \u043f\u0440\u043e\u0444\u0438\u043b\u044f \u043f\u0440\u043e\u0432\u0435\u0440\u044f\u0435\u0442\u0441\u044f, \u043d\u043e \u043d\u0435 \u043f\u043e\u0434\u0434\u0435\u0440\u0436\u0438\u0432\u0430\u0435\u0442\u0441\u044f \u0432\u044b\u0431\u0440\u0430\u043d\u043d\u044b\u043c \u0434\u0432\u0438\u0436\u043a\u043e\u043c WireGuard.')}
          </p>
        </div>
      ) : (
        <div className="space-y-2">
          <label className="block space-y-1">
            <span className="block text-[12px] text-[var(--text-secondary)]">{l('Configuration text', '\u0422\u0435\u043a\u0441\u0442 \u043a\u043e\u043d\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u0438')}</span>
            <textarea aria-label={l('Configuration text', '\u0422\u0435\u043a\u0441\u0442 \u043a\u043e\u043d\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u0438')} rows={4} disabled={phase === 'saving'}
              className="input-field font-mono text-[13px] resize-y" style={{ WebkitTextSecurity: 'disc' } as CSSProperties}
              value={conf} spellCheck={false} autoComplete="off" maxLength={65536}
              onChange={(e) => { if (!saveLock.current) { resetPreview(); setConf(e.target.value); } }} />
          </label>
          <label className="btn-secondary relative">
            {l('Load .conf file', '\u041e\u0442\u043a\u0440\u044b\u0442\u044c \u0444\u0430\u0439\u043b .conf')}
            <input type="file" aria-label={l('Load .conf file', '\u041e\u0442\u043a\u0440\u044b\u0442\u044c \u0444\u0430\u0439\u043b .conf')} accept=".conf,text/plain"
              disabled={phase === 'saving' || phase === 'reading'}
              className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
              onClick={(event) => {
                if (isTauri() && platform === 'windows') {
                  event.preventDefault();
                  void loadFile(api.pickVpnImportFile().then(file => file?.text ?? null));
                }
              }}
              onChange={event => {
                const file = event.target.files?.[0];
                event.target.value = '';
                if (file) void loadFile(readVpnImportFile(file));
              }} />
          </label>
          <p className="text-[12px] text-[var(--text-tertiary)]">{l('One local WireGuard or AmneziaWG .conf (up to 64 KiB). Contents are masked; preview never displays key values.', '\u041e\u0434\u0438\u043d \u043b\u043e\u043a\u0430\u043b\u044c\u043d\u044b\u0439 .conf WireGuard \u0438\u043b\u0438 AmneziaWG (\u0434\u043e 64 \u041a\u0438\u0411). \u0422\u0435\u043a\u0441\u0442 \u0441\u043a\u0440\u044b\u0442; \u043f\u0440\u0435\u0434\u043f\u0440\u043e\u0441\u043c\u043e\u0442\u0440 \u043d\u0435 \u043f\u043e\u043a\u0430\u0437\u044b\u0432\u0430\u0435\u0442 \u0437\u043d\u0430\u0447\u0435\u043d\u0438\u044f \u043a\u043b\u044e\u0447\u0435\u0439.')}</p>
        </div>
      )}
      {preview && (
        <section aria-label={l('Validated profile preview', '\u041f\u0440\u0435\u0434\u043f\u0440\u043e\u0441\u043c\u043e\u0442\u0440 \u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u043d\u043e\u0433\u043e \u043f\u0440\u043e\u0444\u0438\u043b\u044f')} role="status" className="p-3 rounded-lg bg-[var(--bg-input)] space-y-2">
          <p className="font-medium text-sm">{l('Validated configuration', '\u041a\u043e\u043d\u0444\u0438\u0433\u0443\u0440\u0430\u0446\u0438\u044f \u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u0430')}</p>
          <dl className="grid grid-cols-2 gap-2 text-[13px]">
            <dt>{l('Format', '\u0424\u043e\u0440\u043c\u0430\u0442')}</dt><dd>{preview.format === 'wireguard' ? 'WireGuard' : 'AmneziaWG'}</dd>
            <dt>{l('Engine', '\u0414\u0432\u0438\u0436\u043e\u043a')}</dt><dd>{preview.engine}</dd>
            <dt>{l('Interface addresses / routes', '\u0410\u0434\u0440\u0435\u0441\u0430 \u0438\u043d\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0430 / \u043c\u0430\u0440\u0448\u0440\u0443\u0442\u044b')}</dt><dd>{preview.address_count} / {preview.route_count}</dd>
            <dt>{l('Explicit default routes', '\u042f\u0432\u043d\u044b\u0435 \u043c\u0430\u0440\u0448\u0440\u0443\u0442\u044b \u043f\u043e \u0443\u043c\u043e\u043b\u0447\u0430\u043d\u0438\u044e')}</dt>
            <dd>{[preview.default_ipv4 && 'IPv4', preview.default_ipv6 && 'IPv6'].filter(Boolean).join(' / ') || l('None', '\u041d\u0435\u0442')}</dd>
            <dt>DNS</dt><dd>{preview.dns_explicit ? l('Specified in native profile', '\u0423\u043a\u0430\u0437\u0430\u043d \u0432 \u043d\u0430\u0442\u0438\u0432\u043d\u043e\u043c \u043f\u0440\u043e\u0444\u0438\u043b\u0435') : l('Not specified in profile', '\u041d\u0435 \u0437\u0430\u0434\u0430\u043d \u0432 \u043f\u0440\u043e\u0444\u0438\u043b\u0435')}</dd>
            <dt>MTU</dt><dd>{preview.mtu ?? l('Engine default', '\u041f\u043e \u0443\u043c\u043e\u043b\u0447\u0430\u043d\u0438\u044e')}</dd>
            <dt>Zapret + VPN</dt><dd className={preview.combined_eligible ? 'text-[var(--status-ok)]' : 'text-[var(--status-warn)]'}>{preview.combined_eligible ? l('Eligible format', '\u0421\u043e\u0432\u043c\u0435\u0441\u0442\u0438\u043c\u044b\u0439 \u0444\u043e\u0440\u043c\u0430\u0442') : l('Native VPN only', '\u0422\u043e\u043b\u044c\u043a\u043e \u043d\u0430\u0442\u0438\u0432\u043d\u044b\u0439 VPN')}</dd>
          </dl>
          {missing && <p className="text-[12px] text-[var(--status-warn)]">{l('Required component is not installed:', '\u041d\u0435 \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043b\u0435\u043d \u043d\u0435\u043e\u0431\u0445\u043e\u0434\u0438\u043c\u044b\u0439 \u043a\u043e\u043c\u043f\u043e\u043d\u0435\u043d\u0442:')} {preview.engine}</p>}
          <p className="text-[12px] text-[var(--text-secondary)]">{l('Local format validation only. The existing connection path checks actual components and routing rules; connectivity has not been tested.', '\u041f\u0440\u043e\u0432\u0435\u0440\u0435\u043d \u0442\u043e\u043b\u044c\u043a\u043e \u043b\u043e\u043a\u0430\u043b\u044c\u043d\u044b\u0439 \u0444\u043e\u0440\u043c\u0430\u0442. \u041f\u0440\u0438 \u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u0438 \u0434\u0435\u0439\u0441\u0442\u0432\u0443\u044e\u0449\u0438\u0439 \u043c\u0435\u0445\u0430\u043d\u0438\u0437\u043c \u043f\u0440\u043e\u0432\u0435\u0440\u0438\u0442 \u043a\u043e\u043c\u043f\u043e\u043d\u0435\u043d\u0442\u044b \u0438 \u043c\u0430\u0440\u0448\u0440\u0443\u0442\u044b; \u0441\u043e\u0435\u0434\u0438\u043d\u0435\u043d\u0438\u0435 \u043d\u0435 \u0442\u0435\u0441\u0442\u0438\u0440\u043e\u0432\u0430\u043b\u043e\u0441\u044c.')}</p>
        </section>
      )}
      {!!error && <p role="alert" className="text-[13px] text-[var(--status-err)]">{error}</p>}
      <footer className="flex flex-wrap gap-2">
        <Button variant="secondary" disabled={phase !== 'idle'} loading={phase === 'validating'} onClick={() => void validate()}>{l('Validate profile', '\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c \u043f\u0440\u043e\u0444\u0438\u043b\u044c')}</Button>
        <Button variant="primary" disabled={!validated || phase !== 'idle'} loading={phase === 'saving'} onClick={() => void save()}>{l('Save profile', '\u0421\u043e\u0445\u0440\u0430\u043d\u0438\u0442\u044c \u043f\u0440\u043e\u0444\u0438\u043b\u044c')}</Button>
        <Button variant="ghost" disabled={phase === 'saving'} onClick={close}>{l('Cancel', '\u041e\u0442\u043c\u0435\u043d\u0430')}</Button>
      </footer>
    </section>
  );
}
