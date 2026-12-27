import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  Copy,
  Gamepad2,
  Info,
  Layers,
  Loader2,
  Plus,
  Save,
  Sliders,
  Sparkles,
  Terminal,
  Trash2,
} from 'lucide-react';
import { api } from '../api';
import { Select, type SelectOption } from '../components/Select';
import { Tooltip } from '../components/ui';
import { t } from '../i18n';
import { useZhubStore } from '../store';
import type { ZapretConfig, ZapretRule } from '../types';

export interface ZapretConfigPageProps {
  embedded?: boolean;
  initialStrategyId?: string | null;
  onConsumedInitialStrategy?: () => void;
}

import {
  PageTab,
  BuilderMethod,
  BuilderFooling,
  BuilderState,
  FWTYPE_OPTIONS,
  PROTOCOL_OPTIONS,
  DPI_DESYNC_CHIPS,
  FOOLING_CHIPS,
  transliterateToSlug,
  sanitizeCustomDomains,
  createBlankRule,
  parseLines,
  buildZapret2Preset,
  buildZapret1Config,
  buildZapret1Import,
  buildZapret2LinuxOptPreview,
  generateLocalPreviews,
} from '../components/zapret/zapretBuilders';
import { zapretUiCopy, describeRuleHuman } from '../components/zapret/zapretCopy';
import { StrategyBuilderTab } from '../components/zapret/StrategyBuilderTab';
export { buildZapret2Preset, buildZapret1Config, buildZapret1Import } from '../components/zapret/zapretBuilders';

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  ariaLabel: string;
}

function Switch({ checked, onChange, ariaLabel }: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-[20px] w-[34px] shrink-0 items-center rounded-full border transition-colors ${
        checked
          ? 'bg-[var(--accent)] border-transparent'
          : 'bg-[var(--bg-input)] border-[var(--border-strong)]'
      }`}
    >
      <span
        className={`inline-block h-[14px] w-[14px] rounded-full transition-transform ${
          checked
            ? 'translate-x-[16px] bg-[var(--accent-fg)]'
            : 'translate-x-[2px] bg-[var(--text-tertiary)]'
        }`}
      />
    </button>
  );
}

export function ZapretConfigPage({
  embedded = false,
  initialStrategyId = null,
  onConsumedInitialStrategy,
}: ZapretConfigPageProps = {}) {
  const fieldPrefix = useId();
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const applyState = useZhubStore((s) => s.applyState);
  const setPage = useZhubStore((s) => s.setPage);
  const showToast = useZhubStore((s) => s.showToast);

  const isLinux = state?.platform === 'linux';
  const ui = useMemo(() => zapretUiCopy(lang, isLinux), [lang, isLinux]);

  const [activeTab, setActiveTab] = useState<PageTab>(() => {
    try {
      if (sessionStorage.getItem('zhub:openStrategyBuilder') === '1') {
        sessionStorage.removeItem('zhub:openStrategyBuilder');
        return 'builder';
      }
    } catch {
      // ignore storage errors
    }
    return 'rules';
  });

  // --- Easy Builder State ---
  const [builder, setBuilder] = useState<BuilderState>(() => ({
    name: '',
    engine: state?.zapret_engine === 'zapret1' ? 'zapret1' : 'zapret2',
    method: 'multisplit_seqovl',
    targets: {
      youtube: true,
      discord: true,
      general: true,
      games: false,
      custom: false,
    },
    customDomainsRaw: '',
    fooling: 'none',
    fakePacket: 'tls_google',
  }));
  const [builderShowCode, setBuilderShowCode] = useState(false);
  const [builderSubmitting, setBuilderSubmitting] = useState<'apply' | 'save' | null>(null);
  const [copiedBuilderCode, setCopiedBuilderCode] = useState(false);

  // --- Detailed Rules State ---
  const [selectedPreset, setSelectedPreset] = useState<string>('__active__');
  const [config, setConfig] = useState<ZapretConfig | null>(null);
  const [customDomainsText, setCustomDomainsText] = useState('');
  const [excludeDomainsText, setExcludeDomainsText] = useState('');
  const [serverLinuxPreview, setServerLinuxPreview] = useState('');
  const [serverWinwsPreview, setServerWinwsPreview] = useState('');
  const [dirty, setDirty] = useState(false);
  const [rawWarning, setRawWarning] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const previewTab = state?.platform === 'linux' ? 'linux' : 'windows';
  const [showPreview, setShowPreview] = useState(true);
  const [copiedPreview, setCopiedPreview] = useState(false);
  const [expandedRules, setExpandedRules] = useState<Record<number, boolean>>({ 0: true });

  const [showSaveAs, setShowSaveAs] = useState(false);
  const [strategyName, setStrategyName] = useState('');
  const [savingStrategy, setSavingStrategy] = useState(false);

  const loadSeqRef = useRef(0);
  const requestedPreset = useRef<string | null>(null);
  const editSeqRef = useRef(0);
  const markEdited = () => {
    editSeqRef.current++;
    setDirty(true);
  };
  const initialHandledRef = useRef(false);
  const langRef = useRef(lang);
  langRef.current = lang;
  const showToastRef = useRef(showToast);
  showToastRef.current = showToast;

  const loadConfig = useCallback(async (strategyId: string | null) => {
    const seq = ++loadSeqRef.current;
    requestedPreset.current = strategyId;
    setLoading(true);
    try {
      const res = await api.getZapretConfig(strategyId);
      if (seq !== loadSeqRef.current) return;
      setSelectedPreset(strategyId ?? '__active__');
      setConfig(res.config);
      setCustomDomainsText(res.custom_domains.join('\n'));
      setExcludeDomainsText(res.exclude_domains.join('\n'));
      setServerLinuxPreview(res.linux_preview);
      setServerWinwsPreview(res.winws_preview);
      setRawWarning(res.raw_warning || '');
      setDirty(false);
      setExpandedRules({ 0: true });
    } catch (err) {
      if (seq !== loadSeqRef.current) return;
      const msg = err instanceof Error ? err.message : String(err);
      showToastRef.current(t(langRef.current, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      if (seq === loadSeqRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    try {
      if (sessionStorage.getItem('zhub:openStrategyBuilder') === '1') {
        sessionStorage.removeItem('zhub:openStrategyBuilder');
        setActiveTab('builder');
      }
    } catch {
      // ignore storage errors
    }

    let targetId = initialStrategyId;
    if (!targetId && !initialHandledRef.current) {
      try {
        const stored = sessionStorage.getItem('zhub:pendingConfigStrategyId');
        if (stored) {
          targetId = stored;
          sessionStorage.removeItem('zhub:pendingConfigStrategyId');
          setActiveTab('rules');
        }
      } catch {
        // ignore storage errors
      }
    }
    if (targetId) {
      initialHandledRef.current = true;
      void loadConfig(targetId);
      if (initialStrategyId) onConsumedInitialStrategy?.();
    } else if (!initialHandledRef.current) {
      initialHandledRef.current = true;
      void loadConfig(null);
    }
  }, [initialStrategyId, loadConfig, onConsumedInitialStrategy]);

  const modeFilterOptions: SelectOption[] = useMemo(
    () => [
      { value: 'none', label: ui.modeFilterLabels.none },
      { value: 'hostlist', label: ui.modeFilterLabels.hostlist },
      { value: 'autohostlist', label: ui.modeFilterLabels.autohostlist },
      { value: 'ipset', label: ui.modeFilterLabels.ipset },
    ],
    [ui],
  );

  const hostlistModeOptions: SelectOption[] = useMemo(
    () => [
      { value: 'none', label: ui.hostlistModeLabels.none },
      { value: 'user_hostlist', label: ui.hostlistModeLabels.user_hostlist },
      { value: 'auto_hostlist', label: ui.hostlistModeLabels.auto_hostlist },
      { value: 'custom_domains', label: ui.hostlistModeLabels.custom_domains },
      { value: 'ipset', label: ui.hostlistModeLabels.ipset },
      { value: 'hostlist_placeholder', label: ui.hostlistModeLabels.hostlist_placeholder },
      {
        value: 'hostlist_noauto_placeholder',
        label: ui.hostlistModeLabels.hostlist_noauto_placeholder,
      },
    ],
    [ui],
  );

  const fakePacketOptions: SelectOption[] = useMemo(
    () => [
      {
        value: 'tls_google',
        label: ui.fakeOptions.tls_google.label,
        description: ui.fakeOptions.tls_google.desc,
      },
      {
        value: 'quic_4pda',
        label: ui.fakeOptions.quic_4pda.label,
        description: ui.fakeOptions.quic_4pda.desc,
      },
      {
        value: 'quic_google',
        label: ui.fakeOptions.quic_google.label,
        description: ui.fakeOptions.quic_google.desc,
      },
      {
        value: 'stun',
        label: ui.fakeOptions.stun.label,
        description: ui.fakeOptions.stun.desc,
      },
    ],
    [ui],
  );

  const presetOptions: SelectOption[] = useMemo(() => {
    const items: SelectOption[] = [
      {
        value: '__active__',
        label: `${t(lang, 'strategies.active')}${state?.active_strategy ? ` (${state.active_strategy})` : ''}`,
      },
    ];
    if (state) {
      for (const s of state.strategies) {
        items.push({
          value: s.id,
          label: s.name,
          description: s.custom ? t(lang, 'strategies.custom') : s.source,
        });
      }
    }
    return items;
  }, [lang, state]);

  const activePresetMeta = useMemo(() => {
    if (!state) return null;
    const id = selectedPreset === '__active__' ? state.active_strategy : selectedPreset;
    return state.strategies.find((s) => s.id === id) ?? null;
  }, [selectedPreset, state]);

  const isZapret2ReadOnly = useMemo(() => {
    const lower = rawWarning.toLowerCase();
    return (
      lower.includes('zapret 2') ||
      lower.includes('read-only') ||
      (activePresetMeta?.engine === 'zapret2' && !activePresetMeta.custom)
    );
  }, [rawWarning, activePresetMeta]);

  const livePreviews = useMemo(() => {
    if (!config) return { linux: '', winws: '' };
    if (!dirty && (serverLinuxPreview || serverWinwsPreview)) {
      return { linux: serverLinuxPreview, winws: serverWinwsPreview };
    }
    return generateLocalPreviews(config, state?.zapret_install.install_dir);
  }, [config, dirty, serverLinuxPreview, serverWinwsPreview, state?.zapret_install.install_dir]);

  // --- Builder Derived Data ---
  const builderCustomDomains = useMemo(
    () => sanitizeCustomDomains(builder.customDomainsRaw),
    [builder.customDomainsRaw],
  );

  const builderHasAnyTarget = useMemo(() => {
    const tgs = builder.targets;
    return (
      tgs.youtube ||
      tgs.discord ||
      tgs.general ||
      tgs.games ||
      (tgs.custom && builderCustomDomains.valid.length > 0)
    );
  }, [builder.targets, builderCustomDomains.valid.length]);

  const builderSlug = useMemo(
    () => transliterateToSlug(builder.name || ui.namePlaceholder),
    [builder.name, ui.namePlaceholder],
  );

  const builderGeneratedPreview = useMemo(() => {
    if (!builderHasAnyTarget) return '';
    const installDir = state?.zapret_install.install_dir;
    if (builder.engine === 'zapret2') {
      const preset = buildZapret2Preset(builder);
      if (isLinux) {
        const linuxOpt = buildZapret2LinuxOptPreview(builder, installDir);
        return `# Linux nfqws2\n${linuxOpt}\n\n# Preset (.z2)\n${preset}`;
      }
      return preset;
    }
    const cfg = buildZapret1Config(builder);
    return generateLocalPreviews(cfg, installDir).linux;
  }, [builder, builderHasAnyTarget, isLinux, state?.zapret_install.install_dir]);

  const builderTargetSummary = useMemo(() => {
    const items: string[] = [];
    if (builder.targets.youtube) items.push(ui.targets.youtube);
    if (builder.targets.discord) items.push(ui.targets.discord);
    if (builder.targets.general) items.push(ui.targets.general);
    if (builder.targets.games) items.push(ui.targets.games);
    if (builder.targets.custom && builderCustomDomains.valid.length > 0) {
      items.push(`${ui.targets.custom} (${builderCustomDomains.valid.length})`);
    }
    return items.join(' · ');
  }, [builder.targets, builderCustomDomains.valid.length, ui.targets]);

  const handleOpenInBuilderFromPreset = () => {
    const preview = `${serverWinwsPreview} ${serverLinuxPreview}`.toLowerCase();
    let inferredMethod: BuilderMethod = 'multisplit_seqovl';
    if (preview.includes('hostfakesplit')) {
      inferredMethod = 'hostfakesplit';
    } else if (preview.includes('multidisorder')) {
      inferredMethod = 'multidisorder';
    } else if (preview.includes('fake') && preview.includes('split') && !preview.includes('seqovl')) {
      inferredMethod = 'fake_split';
    }

    let inferredFooling: BuilderFooling = 'none';
    if (preview.includes('tcp_seq') || preview.includes('badseq')) {
      inferredFooling = 'badseq';
    } else if (preview.includes('tcp_ts') || preview.includes('fooling=ts')) {
      inferredFooling = 'ts';
    } else if (preview.includes('autottl')) {
      inferredFooling = 'autottl';
    }

    const baseName = activePresetMeta?.name
      ? `${activePresetMeta.name.replace(/^Flowseal:\s*/i, '')} custom`
      : ui.namePlaceholder;

    setBuilder((prev) => ({
      ...prev,
      name: baseName,
      engine: activePresetMeta?.engine === 'zapret1' ? 'zapret1' : 'zapret2',
      method: inferredMethod,
      fooling: inferredFooling,
    }));
    setActiveTab('builder');
  };

  const handleBuilderSave = async (applyNow: boolean) => {
    if (!builderHasAnyTarget) return;
    const rawName = builder.name.trim() || ui.namePlaceholder;
    const slug = transliterateToSlug(rawName);
    if (state?.strategies.some(s => s.id === `custom-${slug}`) &&
        !window.confirm(lang === 'ru' ? `Заменить ${slug}?` : `Overwrite strategy "${slug}"?`)) return;
    setBuilderSubmitting(applyNow ? 'apply' : 'save');

    try {
      let nextState;
      if (builder.engine === 'zapret2') {
        const z2Text = buildZapret2Preset(builder);
        nextState = await api.importStrategy(slug, z2Text, applyNow);
      } else {
        const cfg = buildZapret1Config(builder);
        nextState = await api.importStrategy(slug, buildZapret1Import(cfg), applyNow);
      }
      applyState(nextState);
      showToast(applyNow ? ui.builderCreatedApplied : ui.builderSavedToList, 'ok');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setBuilderSubmitting(null);
    }
  };

  const handleCopyBuilderCode = async () => {
    if (!builderGeneratedPreview) return;
    try {
      await navigator.clipboard.writeText(builderGeneratedPreview);
      setCopiedBuilderCode(true);
      window.setTimeout(() => setCopiedBuilderCode(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  // --- Detailed Rules Mutations ---
  const updateField = <K extends keyof ZapretConfig>(key: K, value: ZapretConfig[K]) => {
    setConfig((prev) => (prev ? { ...prev, [key]: value } : prev));
    markEdited();
  };

  const updateRule = <K extends keyof ZapretRule>(
    idx: number,
    key: K,
    value: ZapretRule[K],
  ) => {
    setConfig((prev) => {
      if (!prev) return prev;
      const rules = prev.rules.map((r, i) => (i === idx ? { ...r, [key]: value } : r));
      return { ...prev, rules };
    });
    markEdited();
  };

  const toggleFoolingChip = (idx: number, currentVal: string, chip: string) => {
    const parts = currentVal
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean);
    const exists = parts.includes(chip);
    const next = exists ? parts.filter((x) => x !== chip) : [...parts, chip];
    updateRule(idx, 'fooling', next.join(','));
  };

  const addRule = () => {
    setConfig((prev) => {
      if (!prev) return prev;
      const nextIdx = prev.rules.length;
      setExpandedRules((e) => ({ ...e, [nextIdx]: true }));
      return { ...prev, rules: [...prev.rules, createBlankRule()] };
    });
    markEdited();
  };

  const duplicateRule = (idx: number) => {
    setConfig((prev) => {
      if (!prev) return prev;
      const target = prev.rules[idx];
      if (!target) return prev;
      const nextRules = [
        ...prev.rules.slice(0, idx + 1),
        { ...target },
        ...prev.rules.slice(idx + 1),
      ];
      setExpandedRules((prevExp) => {
        const next: Record<number, boolean> = {};
        Object.entries(prevExp).forEach(([k, v]) => {
          const n = Number(k);
          next[n > idx ? n + 1 : n] = v;
        });
        next[idx + 1] = true;
        return next;
      });
      return { ...prev, rules: nextRules };
    });
    markEdited();
  };

  const moveRule = (idx: number, delta: -1 | 1) => {
    setConfig((prev) => {
      if (!prev) return prev;
      const targetIdx = idx + delta;
      if (targetIdx < 0 || targetIdx >= prev.rules.length) return prev;
      const nextRules = [...prev.rules];
      const [item] = nextRules.splice(idx, 1);
      nextRules.splice(targetIdx, 0, item);
      setExpandedRules((prevExp) => {
        const a = Boolean(prevExp[idx]);
        const b = Boolean(prevExp[targetIdx]);
        return { ...prevExp, [idx]: b, [targetIdx]: a };
      });
      return { ...prev, rules: nextRules };
    });
    markEdited();
  };

  const removeRule = (idx: number) => {
    setConfig((prev) => {
      if (!prev) return prev;
      setExpandedRules((prevExp) => {
        const next: Record<number, boolean> = {};
        Object.entries(prevExp).forEach(([k, v]) => {
          const n = Number(k);
          if (n < idx) next[n] = v;
          else if (n > idx) next[n - 1] = v;
        });
        return next;
      });
      return { ...prev, rules: prev.rules.filter((_, i) => i !== idx) };
    });
    markEdited();
  };

  const handleSave = async (applyNow: boolean) => {
    if (!config || saving || loading) return;
    const loadSeq = loadSeqRef.current;
    const editSeq = editSeqRef.current;
    const stillCurrent = () => loadSeq === loadSeqRef.current && editSeq === editSeqRef.current;
    setSaving(true);
    try {
      const nextState = await api.saveZapretConfig({
        config,
        custom_domains: parseLines(customDomainsText),
        exclude_domains: parseLines(excludeDomainsText),
        apply_now: applyNow,
      });
      useZhubStore.getState().applyState(nextState);
      // A save updates the live config. A later selection or edit owns the editor.
      if (!stillCurrent()) return;
      const fresh = await api.getZapretConfig(null);
      if (!stillCurrent()) return;
      setConfig(fresh.config);
      setServerLinuxPreview(fresh.linux_preview);
      setServerWinwsPreview(fresh.winws_preview);
      setRawWarning(fresh.raw_warning || '');
      setDirty(false);
      showToast(t(lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleSaveAsStrategy = async () => {
    if (!config || !strategyName.trim()) return;
    setSavingStrategy(true);
    try {
      const slug = transliterateToSlug(strategyName.trim());
      const next = await api.saveCustomStrategy(slug, config);
      applyState(next);
      setStrategyName('');
      setShowSaveAs(false);
      showToast(t(lang, 'toast.saved'), 'ok');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t(lang, 'toast.errorPrefix', { msg }), 'error');
    } finally {
      setSavingStrategy(false);
    }
  };

  const handleCopyPreview = async () => {
    const text = previewTab === 'linux' ? livePreviews.linux : livePreviews.winws;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedPreview(true);
      window.setTimeout(() => setCopiedPreview(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  if (!state) return null;



  return (
    <div className="space-y-4">
      {/* Header + Top 2-Tab Mode Switch */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5 min-w-0">
            {embedded ? (
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-[13px] text-[var(--text-secondary)] leading-snug">
                  {isLinux ? t(lang, 'zapret.subtitleLinux') : t(lang, 'zapret.title')}
                </span>
                {activeTab === 'rules' && dirty ? (
                  <span className="inline-flex items-center px-1.5 py-0.5 rounded-[var(--tag-radius)] font-mono text-[11px] bg-[var(--status-warn-soft)] text-[var(--status-warn)] shrink-0">
                    *
                  </span>
                ) : null}
              </div>
            ) : (
              <>
                <div className="flex items-center gap-2 min-w-0">
                  <h1 className="text-[20px] font-medium tracking-[-0.02em] text-[var(--text-primary)] leading-tight truncate">
                    {t(lang, 'zapret.title')}
                  </h1>
                  {activeTab === 'rules' && dirty ? (
                    <span className="inline-flex items-center px-1.5 py-0.5 rounded-[var(--tag-radius)] font-mono text-[11px] bg-[var(--status-warn-soft)] text-[var(--status-warn)] shrink-0">
                      *
                    </span>
                  ) : null}
                </div>
                {isLinux ? (
                  <p className="text-[12.5px] text-[var(--text-tertiary)] leading-snug m-0">
                    {t(lang, 'zapret.subtitleLinux')}
                  </p>
                ) : null}
              </>
            )}
          </div>

          <div
            role="tablist"
            aria-label={t(lang, 'zapret.title')}
            className="inline-flex items-center p-0.5 rounded-[var(--control-radius)] bg-[var(--bg-input)] border border-[var(--border-subtle)] gap-0.5 shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'builder'}
              onClick={() => setActiveTab('builder')}
              className={`px-3.5 min-h-[32px] inline-flex items-center gap-1.5 rounded-[6px] text-[12.5px] font-medium leading-none whitespace-nowrap transition-colors ${
                activeTab === 'builder'
                  ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Sparkles
                className={`w-3.5 h-3.5 ${
                  activeTab === 'builder' ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'
                }`}
                strokeWidth={1.7}
              />
              <span>{ui.tabBuilder}</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'rules'}
              onClick={() => setActiveTab('rules')}
              className={`px-3.5 min-h-[32px] inline-flex items-center gap-1.5 rounded-[6px] text-[12.5px] font-medium leading-none whitespace-nowrap transition-colors ${
                activeTab === 'rules'
                  ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              <Sliders
                className={`w-3.5 h-3.5 ${
                  activeTab === 'rules' ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'
                }`}
                strokeWidth={1.7}
              />
              <span>{ui.tabRules}</span>
            </button>
          </div>
        </div>

        {/* Rules Workbench Action Toolbar (shown only on Detailed Rules tab) */}
        {activeTab === 'rules' && (
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="w-[240px] sm:w-[280px]">
              <Select
                value={selectedPreset}
                onChange={(val) => {
                  void loadConfig(val === '__active__' ? null : val);
                }}
                options={presetOptions}
                ariaLabel={t(lang, 'nav.strategies')}
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={loading || saving || !config || isZapret2ReadOnly || state?.zapret_engine === 'zapret2'}
                title={state?.zapret_engine === 'zapret2' ? (lang === 'ru' ? 'Для сохранения переключитесь на Zapret 1' : 'Switch to Zapret 1 to save') : undefined}
                onClick={() => handleSave(true)}
                className="btn-primary whitespace-nowrap"
              >
                {saving ? (
                  <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />
                ) : (
                  <Save className="w-4 h-4" strokeWidth={1.6} />
                )}
                <span>{t(lang, 'zapret.saveApply')}</span>
              </button>

              <button
                type="button"
                disabled={loading || saving || !config || isZapret2ReadOnly || state?.zapret_engine === 'zapret2'}
                title={state?.zapret_engine === 'zapret2' ? (lang === 'ru' ? 'Для сохранения переключитесь на Zapret 1' : 'Switch to Zapret 1 to save') : undefined}
                onClick={() => handleSave(false)}
                className="btn-secondary whitespace-nowrap"
              >
                <span>{t(lang, 'zapret.saveOnly')}</span>
              </button>

              <button
                type="button"
                disabled={loading || !config || isZapret2ReadOnly}
                onClick={() => setShowSaveAs((v) => !v)}
                aria-expanded={showSaveAs}
                className="btn-secondary whitespace-nowrap"
              >
                <Plus className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
                <span>{t(lang, 'zapret.saveAsStrategy')}</span>
              </button>
            </div>
          </div>
        )}
      </div>

      {/* ================================================================= */}
      {/* TAB 1: EASY STRATEGY BUILDER                                      */}
      {/* ================================================================= */}
      {activeTab === 'builder' && (
        <StrategyBuilderTab
          lang={lang}
          ui={ui}
          state={state}
          builder={builder}
          setBuilder={setBuilder}
          builderSlug={builderSlug}
          builderCustomDomains={builderCustomDomains}
          builderHasAnyTarget={builderHasAnyTarget}
          builderTargetSummary={builderTargetSummary}
          builderGeneratedPreview={builderGeneratedPreview}
          builderShowCode={builderShowCode}
          setBuilderShowCode={setBuilderShowCode}
          builderSubmitting={builderSubmitting}
          copiedBuilderCode={copiedBuilderCode}
          fakePacketOptions={fakePacketOptions}
          onBuilderSave={handleBuilderSave}
          onCopyBuilderCode={handleCopyBuilderCode}
        />
      )}

      {/* ================================================================= */}
      {/* TAB 2: DETAILED RULE WORKBENCH                                    */}
      {/* ================================================================= */}
      {activeTab === 'rules' && (
        <div className="space-y-4">
          {/* Moved Games Section Banner */}
          <div
            data-snow-surface="true"
            className="surface-card px-4 py-3 flex flex-wrap items-center justify-between gap-3"
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <Gamepad2
                className="w-4 h-4 shrink-0 text-[var(--accent)]"
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <span className="text-[13px] text-[var(--text-secondary)]">
                {t(lang, 'zapret.gamesMovedHint')}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setPage('games')}
              className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px] shrink-0"
            >
              <span>{t(lang, 'zapret.openGamesBtn')}</span>
            </button>
          </div>

          {/* Inline Save-as-Custom Expandable Form */}
          {showSaveAs && (
            <section
              data-snow-surface="true"
              className="surface-card px-4 py-3 flex flex-wrap items-center gap-2.5"
            >
              <input
                type="text"
                value={strategyName}
                onChange={(e) => setStrategyName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void handleSaveAsStrategy();
                  if (e.key === 'Escape') setShowSaveAs(false);
                }}
                placeholder={t(lang, 'zapret.strategyNamePlaceholder')}
                aria-label={t(lang, 'zapret.strategyNamePlaceholder')}
                spellCheck={false}
                autoComplete="off"
                className="input-field max-w-[320px]"
              />
              <button
                type="button"
                disabled={!strategyName.trim() || savingStrategy}
                onClick={handleSaveAsStrategy}
                className="btn-primary"
              >
                {savingStrategy && <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />}
                <span>{t(lang, 'common.save')}</span>
              </button>
              <button type="button" onClick={() => setShowSaveAs(false)} className="btn-ghost">
                {t(lang, 'common.cancel')}
              </button>
            </section>
          )}

          {/* Read-Only Zapret 2 Helpful Banner + One-Click Copy into Builder */}
          {isZapret2ReadOnly ? (
            <div className="rounded-[var(--card-radius)] border border-[var(--accent)]/35 bg-[var(--accent-soft)]/35 px-4 py-3.5 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 min-w-0 flex-1">
                <Info
                  className="w-4 h-4 shrink-0 text-[var(--accent)] mt-0.5"
                  strokeWidth={1.7}
                />
                <div className="min-w-0">
                  <div className="text-[13px] font-medium text-[var(--text-primary)]">
                    {ui.z2ReadonlyTitle}
                  </div>
                  <p className="text-[12px] text-[var(--text-secondary)] mt-0.5 leading-snug m-0">
                    {ui.z2ReadonlyDesc}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={handleOpenInBuilderFromPreset}
                className="btn-primary !min-h-[34px] !px-3.5 !text-[12.5px] whitespace-nowrap shrink-0"
              >
                <Sparkles className="w-3.5 h-3.5" strokeWidth={1.7} />
                <span>{ui.z2OpenBuilderBtn}</span>
              </button>
            </div>
          ) : (
            rawWarning && (
              <div className="rounded-[var(--control-radius)] border border-[var(--status-warn)]/30 bg-[var(--status-warn-soft)] px-3.5 py-2.5 flex items-center gap-2.5 text-[12.5px] text-[var(--status-warn)]">
                <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.6} />
                <span>{rawWarning}</span>
              </div>
            )
          )}

          {loading ? (
            <div className="surface-card p-10 flex items-center justify-center gap-2.5 text-[13px] text-[var(--text-secondary)]">
              <Loader2
                className="w-4 h-4 animate-spin text-[var(--text-secondary)]"
                strokeWidth={1.6}
              />
              <span>{t(lang, 'common.loading')}</span>
            </div>
          ) : !config ? (
            <button type="button" className="btn-ghost" onClick={() => void loadConfig(requestedPreset.current)}>
              {lang === 'ru' ? 'Повторить загрузку' : 'Retry loading'}
            </button>
          ) : (
            <>
              {/* Global Parameters Section */}
              <section data-snow-surface="true" className="surface-card p-5 space-y-4">
                <div>
                  <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                    {ui.globalSectionTitle}
                  </h2>
                  <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
                    {ui.globalSectionHint}
                  </p>
                </div>

                {/* Primary cross-platform fields: Ports TCP, Ports UDP, Mode Filter */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
                  <div>
                    <label htmlFor={`${fieldPrefix}-tcp`} className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                      {t(lang, 'zapret.portsTcp')}
                    </label>
                    <input id={`${fieldPrefix}-tcp`}
                      type="text"
                      value={config.nfqws_ports_tcp}
                      onChange={(e) => updateField('nfqws_ports_tcp', e.target.value)}
                      spellCheck={false}
                      autoComplete="off"
                      className="input-field font-mono"
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                      {ui.fieldDesc.ports_tcp}
                    </p>
                  </div>

                  <div>
                    <label htmlFor={`${fieldPrefix}-udp`} className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                      {t(lang, 'zapret.portsUdp')}
                    </label>
                    <input id={`${fieldPrefix}-udp`}
                      type="text"
                      value={config.nfqws_ports_udp}
                      onChange={(e) => updateField('nfqws_ports_udp', e.target.value)}
                      spellCheck={false}
                      autoComplete="off"
                      className="input-field font-mono"
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                      {ui.fieldDesc.ports_udp}
                    </p>
                  </div>

                  <div>
                    <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                      {t(lang, 'zapret.modeFilter')}
                    </label>
                    <Select
                      value={config.mode_filter}
                      onChange={(v) => updateField('mode_filter', v)}
                      options={modeFilterOptions}
                      ariaLabel={t(lang, 'zapret.modeFilter')}
                    />
                    <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                      {ui.fieldDesc.mode_filter}
                    </p>
                  </div>
                </div>

                {/* Packet Limits & Autohostlist Thresholds (each with 1-line explanation) */}
                <div className="pt-4 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                  {(
                    [
                      ['nfqws_tcp_pkt_out', 'zapret.tcpPktOut', ui.fieldDesc.tcp_pkt_out],
                      ['nfqws_tcp_pkt_in', 'zapret.tcpPktIn', ui.fieldDesc.tcp_pkt_in],
                      ['nfqws_udp_pkt_out', 'zapret.udpPktOut', ui.fieldDesc.udp_pkt_out],
                      ['nfqws_udp_pkt_in', 'zapret.udpPktIn', ui.fieldDesc.udp_pkt_in],
                      [
                        'autohostlist_retrans_threshold',
                        'zapret.retransThreshold',
                        ui.fieldDesc.retrans_threshold,
                      ],
                      [
                        'autohostlist_fail_threshold',
                        'zapret.failThreshold',
                        ui.fieldDesc.fail_threshold,
                      ],
                      ['autohostlist_fail_time', 'zapret.failTime', ui.fieldDesc.fail_time],
                    ] as const
                  ).map(([field, labelKey, desc]) => (
                    <div key={field}>
                      <label htmlFor={`${fieldPrefix}-${field}`} className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                        {t(lang, labelKey)}
                      </label>
                      <input id={`${fieldPrefix}-${field}`}
                        type="number"
                        min={0}
                        value={config[field]}
                        onChange={(e) =>
                          updateField(field, Math.max(0, parseInt(e.target.value, 10) || 0))
                        }
                        spellCheck={false}
                        className="input-field font-mono tabular-nums"
                      />
                      <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                        {desc}
                      </p>
                    </div>
                  ))}
                </div>

                {/* IPv6 Toggle */}
                <div className="pt-4 border-t border-[var(--border-subtle)] flex items-start gap-3">
                  <div className="pt-0.5">
                    <Switch
                      checked={config.disable_ipv6}
                      onChange={(v) => updateField('disable_ipv6', v)}
                      ariaLabel={t(lang, 'zapret.disableIpv6')}
                    />
                  </div>
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium text-[var(--text-primary)]">
                      {t(lang, 'zapret.disableIpv6')}
                    </div>
                    <p className="text-[11.5px] text-[var(--text-tertiary)] leading-snug mt-0.5 m-0">
                      {ui.fieldDesc.disable_ipv6}
                    </p>
                  </div>
                </div>

              </section>

              {/* First-class Firewall & nfqws Section on Linux (always open) */}
              {isLinux && (
                <section data-snow-surface="true" className="surface-card p-5 space-y-4">
                  <div className="flex items-center gap-2.5">
                    <Terminal
                      className="w-4 h-4 text-[var(--text-secondary)] shrink-0"
                      strokeWidth={1.6}
                    />
                    <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                      {ui.linuxStripTitle}
                    </h2>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-start">
                    <div>
                      <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                        {t(lang, 'zapret.fwtype')}
                      </label>
                      <Select
                        value={config.fwtype}
                        onChange={(v) => updateField('fwtype', v)}
                        options={FWTYPE_OPTIONS}
                        ariaLabel={t(lang, 'zapret.fwtype')}
                      />
                      <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                        {ui.fieldDesc.fwtype}
                      </p>
                    </div>

                    <div className="flex items-start gap-3 pt-1 sm:pt-6">
                      <div className="pt-0.5">
                        <Switch
                          checked={config.nfqws_enable}
                          onChange={(v) => updateField('nfqws_enable', v)}
                          ariaLabel={t(lang, 'zapret.nfqwsEnable')}
                        />
                      </div>
                      <div className="min-w-0">
                        <div className="text-[13px] font-medium text-[var(--text-primary)]">
                          {t(lang, 'zapret.nfqwsEnable')}
                        </div>
                        <p className="text-[11.5px] text-[var(--text-tertiary)] leading-snug mt-0.5 m-0">
                          {ui.fieldDesc.nfqws_enable}
                        </p>
                      </div>
                    </div>
                  </div>
                </section>
              )}

              {/* Filter Rules (NFQWS_OPT / winws) Section */}
              <section data-snow-surface="true" className="surface-card overflow-hidden">
                <div className="px-5 py-3.5 flex items-center justify-between gap-3 border-b border-[var(--border-subtle)]">
                  <div className="flex items-center gap-2.5">
                    <Layers className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
                    <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                      {t(lang, 'zapret.rules')}
                    </h2>
                    <span className="tag-mono">{config.rules.length}</span>
                  </div>

                  <button
                    type="button"
                    onClick={addRule}
                    className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px]"
                  >
                    <Plus className="w-3.5 h-3.5" strokeWidth={1.6} />
                    <span>{t(lang, 'zapret.addRule')}</span>
                  </button>
                </div>

                {config.rules.length === 0 ? (
                  <div className="px-5 py-8 text-center text-[13px] text-[var(--text-tertiary)]">
                    {t(lang, 'common.none')}
                  </div>
                ) : (
                  <div className="divide-y divide-[var(--border-subtle)]">
                    {config.rules.map((rule, idx) => {
                      const expanded = Boolean(expandedRules[idx]);
                      const humanSummary = describeRuleHuman(lang, rule, isLinux);
                      const activeFoolings = new Set(
                        rule.fooling
                          .split(',')
                          .map((x) => x.trim().toLowerCase())
                          .filter(Boolean),
                      );

                      return (
                        <div
                          key={idx}
                          className={`transition-opacity ${rule.enabled ? '' : 'opacity-60'}`}
                        >
                          {/* Rule Summary Row with Plain-Language Explanation */}
                          <div className="px-5 py-3 flex items-start justify-between gap-3 transition-colors hover:bg-[var(--bg-hover)]">
                            <div className="flex items-start gap-3 min-w-0 flex-1">
                              <div className="pt-0.5">
                                <Switch
                                  checked={rule.enabled}
                                  onChange={(v) => updateRule(idx, 'enabled', v)}
                                  ariaLabel={t(lang, 'zapret.ruleEnabled')}
                                />
                              </div>

                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedRules((e) => ({ ...e, [idx]: !e[idx] }))
                                }
                                aria-expanded={expanded}
                                className="min-w-0 flex-1 text-left rounded-[var(--control-radius)] space-y-1"
                              >
                                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[12px]">
                                  <span className="tag-mono shrink-0">
                                    #{idx + 1} · {rule.protocol}
                                  </span>
                                  <span className="text-[var(--text-primary)]">
                                    {rule.ports || '*'}
                                  </span>
                                  {rule.filter_l7 && (
                                    <span className="text-[var(--text-secondary)]">
                                      {rule.filter_l7}
                                    </span>
                                  )}
                                  {rule.dpi_desync && (
                                    <span className="text-[var(--accent)]">
                                      {rule.dpi_desync}
                                    </span>
                                  )}
                                  {rule.fooling && (
                                    <span className="text-[var(--text-tertiary)]">
                                      {rule.fooling}
                                    </span>
                                  )}
                                </div>
                                <p className="text-[12.5px] font-sans text-[var(--text-secondary)] leading-snug m-0">
                                  {humanSummary}
                                </p>
                              </button>
                            </div>

                            <div className="flex items-center gap-1 shrink-0 pt-0.5">
                              <Tooltip content="Move rule up">
                              <button
                                type="button"
                                disabled={idx === 0}
                                onClick={() => moveRule(idx, -1)}
                                aria-label="Move rule up"
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
                              >
                                <ArrowUp className="w-3.5 h-3.5" strokeWidth={1.6} />
                              </button>
                              </Tooltip>
                              <Tooltip content="Move rule down">
                              <button
                                type="button"
                                disabled={idx === config.rules.length - 1}
                                onClick={() => moveRule(idx, 1)}
                                aria-label="Move rule down"
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
                              >
                                <ArrowDown className="w-3.5 h-3.5" strokeWidth={1.6} />
                              </button>
                              </Tooltip>
                              <Tooltip content="Duplicate rule">
                              <button
                                type="button"
                                onClick={() => duplicateRule(idx)}
                                aria-label="Duplicate rule"
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
                              >
                                <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                              </button>
                              </Tooltip>
                              <Tooltip content={t(lang, 'common.delete')}>
                              <button
                                type="button"
                                onClick={() => removeRule(idx)}
                                aria-label={t(lang, 'common.delete')}
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-tertiary)] hover:text-[var(--status-err)] hover:bg-[var(--status-err-soft)] transition-colors"
                              >
                                <Trash2 className="w-3.5 h-3.5" strokeWidth={1.6} />
                              </button>
                              </Tooltip>
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedRules((e) => ({ ...e, [idx]: !e[idx] }))
                                }
                                aria-label="Toggle rule details"
                                aria-expanded={expanded}
                                className="p-1.5 rounded-[var(--control-radius)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-active)] transition-colors"
                              >
                                <ChevronDown
                                  className={`w-4 h-4 transition-transform duration-[160ms] ${
                                    expanded ? 'rotate-180' : ''
                                  }`}
                                  strokeWidth={1.6}
                                />
                              </button>
                            </div>
                          </div>

                          {/* Expanded Rule Editor with 1-Line Descriptions & Quick Preset Chips */}
                          {expanded && (
                            <div className="px-5 py-4 border-t border-[var(--border-subtle)] bg-[var(--bg-canvas)]/45 space-y-5">
                              {/* Row 1: Protocol, Ports, L7 Filter, Hostlist Mode */}
                              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.protocol')}
                                  </label>
                                  <Select
                                    value={rule.protocol}
                                    onChange={(v) => updateRule(idx, 'protocol', v)}
                                    options={PROTOCOL_OPTIONS}
                                    ariaLabel={t(lang, 'zapret.protocol')}
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.protocol}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.ports')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.ports}
                                    onChange={(e) => updateRule(idx, 'ports', e.target.value)}
                                    placeholder="443"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.ports}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.filterL7')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.filter_l7}
                                    onChange={(e) => updateRule(idx, 'filter_l7', e.target.value)}
                                    placeholder="tls, quic, http, discord"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.filter_l7}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.hostlistMode')}
                                  </label>
                                  <Select
                                    value={rule.hostlist_mode}
                                    onChange={(v) => updateRule(idx, 'hostlist_mode', v)}
                                    options={hostlistModeOptions}
                                    ariaLabel={t(lang, 'zapret.hostlistMode')}
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.hostlist_mode}
                                  </p>
                                </div>
                              </div>

                              {/* Row 2: Desync method (+ chips), Split pos, SeqOvl, Fooling (+ chips) */}
                              <div className="pt-3.5 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.dpiDesync')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.dpi_desync}
                                    onChange={(e) => updateRule(idx, 'dpi_desync', e.target.value)}
                                    placeholder="fake,multisplit"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <div className="mt-1.5 flex flex-wrap gap-1">
                                    {DPI_DESYNC_CHIPS.map((chip) => {
                                      const isSelected = rule.dpi_desync.trim() === chip;
                                      return (
                                        <button
                                          key={chip}
                                          type="button"
                                          onClick={() => updateRule(idx, 'dpi_desync', chip)}
                                          className={`px-1.5 py-0.5 rounded-[5px] border font-mono text-[10.5px] transition-colors ${
                                            isSelected
                                              ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                                              : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)]'
                                          }`}
                                        >
                                          {chip}
                                        </button>
                                      );
                                    })}
                                  </div>
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.dpi_desync}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.splitPos')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.split_pos}
                                    onChange={(e) => updateRule(idx, 'split_pos', e.target.value)}
                                    placeholder="2, sniext+1"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.split_pos}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.splitSeqovl')}
                                  </label>
                                  <input
                                    type="number"
                                    value={rule.split_seqovl ?? ''}
                                    onChange={(e) =>
                                      updateRule(
                                        idx,
                                        'split_seqovl',
                                        e.target.value === ''
                                          ? null
                                          : parseInt(e.target.value, 10) || 0,
                                      )
                                    }
                                    placeholder="681"
                                    spellCheck={false}
                                    className="input-field font-mono tabular-nums"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.split_seqovl}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.fooling')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.fooling}
                                    onChange={(e) => updateRule(idx, 'fooling', e.target.value)}
                                    placeholder="ts, badseq, md5sig"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <div className="mt-1.5 flex flex-wrap gap-1">
                                    {FOOLING_CHIPS.map((chip) => {
                                      const isSelected = activeFoolings.has(chip);
                                      return (
                                        <button
                                          key={chip}
                                          type="button"
                                          onClick={() =>
                                            toggleFoolingChip(idx, rule.fooling, chip)
                                          }
                                          className={`px-1.5 py-0.5 rounded-[5px] border font-mono text-[10.5px] transition-colors ${
                                            isSelected
                                              ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--accent)]'
                                              : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--border-strong)]'
                                          }`}
                                        >
                                          {chip}
                                        </button>
                                      );
                                    })}
                                  </div>
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.fooling}
                                  </p>
                                </div>
                              </div>

                              {/* Row 3: Repeats, TTL, AutoTTL, IP ID, Cutoff */}
                              <div className="pt-3.5 border-t border-[var(--border-subtle)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.repeats')}
                                  </label>
                                  <input
                                    type="number"
                                    value={rule.repeats ?? ''}
                                    onChange={(e) =>
                                      updateRule(
                                        idx,
                                        'repeats',
                                        e.target.value === ''
                                          ? null
                                          : parseInt(e.target.value, 10) || 0,
                                      )
                                    }
                                    placeholder="6"
                                    spellCheck={false}
                                    className="input-field font-mono tabular-nums"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.repeats}
                                  </p>
                                </div>

                                <div>
                                  <label htmlFor={`${fieldPrefix}-rule-${idx}-ttl`} className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.ttl')}
                                  </label>
                                  <input id={`${fieldPrefix}-rule-${idx}-ttl`}
                                    type="number"
                                    value={rule.ttl ?? ''}
                                    onChange={(e) =>
                                      updateRule(
                                        idx,
                                        'ttl',
                                        e.target.value === ''
                                          ? null
                                          : parseInt(e.target.value, 10) || 0,
                                      )
                                    }
                                    spellCheck={false}
                                    className="input-field font-mono tabular-nums"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.ttl}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.autottl')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.autottl}
                                    onChange={(e) => updateRule(idx, 'autottl', e.target.value)}
                                    placeholder="2"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.autottl}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.ipId')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.ip_id}
                                    onChange={(e) => updateRule(idx, 'ip_id', e.target.value)}
                                    placeholder="zero"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.ip_id}
                                  </p>
                                </div>

                                <div>
                                  <label className="block text-[12px] font-medium text-[var(--text-primary)] mb-1.5">
                                    {t(lang, 'zapret.cutoff')}
                                  </label>
                                  <input
                                    type="text"
                                    value={rule.cutoff}
                                    onChange={(e) => updateRule(idx, 'cutoff', e.target.value)}
                                    placeholder="n2"
                                    spellCheck={false}
                                    className="input-field font-mono"
                                  />
                                  <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                    {ui.ruleDesc.cutoff}
                                  </p>
                                </div>
                              </div>

                              {/* Row 4: Lists & Fake Packet Files */}
                              <div className="pt-3.5 border-t border-[var(--border-subtle)] space-y-3">
                                <div>
                                  <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                                    {ui.ruleDesc.filesTitle}
                                  </div>
                                  <p className="text-[11.5px] text-[var(--text-tertiary)] mt-0.5 m-0">
                                    {ui.ruleDesc.filesHint}
                                  </p>
                                </div>

                                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5">
                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.hostlistFile')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.hostlist_file}
                                      onChange={(e) =>
                                        updateRule(idx, 'hostlist_file', e.target.value)
                                      }
                                      placeholder="list-general.txt"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.hostlist_file}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.hostlistDomains')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.hostlist_domains}
                                      onChange={(e) =>
                                        updateRule(idx, 'hostlist_domains', e.target.value)
                                      }
                                      placeholder="youtube.com,discord.media"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.hostlist_domains}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.hostlistExclude')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.hostlist_exclude}
                                      onChange={(e) =>
                                        updateRule(idx, 'hostlist_exclude', e.target.value)
                                      }
                                      placeholder="list-exclude.txt"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.hostlist_exclude}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.ipsetFile')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.ipset_file}
                                      onChange={(e) =>
                                        updateRule(idx, 'ipset_file', e.target.value)
                                      }
                                      placeholder="ipset-all.txt"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.ipset_file}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.splitSeqovlPattern')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.split_seqovl_pattern}
                                      onChange={(e) =>
                                        updateRule(idx, 'split_seqovl_pattern', e.target.value)
                                      }
                                      placeholder="tls_clienthello_www_google_com.bin"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.split_seqovl_pattern}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.fakeTls')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.fake_tls}
                                      onChange={(e) => updateRule(idx, 'fake_tls', e.target.value)}
                                      placeholder="tls_clienthello_www_google_com.bin"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.fake_tls}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.fakeQuic')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.fake_quic}
                                      onChange={(e) => updateRule(idx, 'fake_quic', e.target.value)}
                                      placeholder="quic_initial_www_google_com.bin"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.fake_quic}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.fakeUnknownUdp')}
                                    </label>
                                    <input
                                      type="text"
                                      value={rule.fake_unknown_udp}
                                      onChange={(e) =>
                                        updateRule(idx, 'fake_unknown_udp', e.target.value)
                                      }
                                      placeholder="stun.bin"
                                      spellCheck={false}
                                      className="input-field font-mono"
                                    />
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.fake_unknown_udp}
                                    </p>
                                  </div>

                                  <div>
                                    <label className="block text-[12px] font-medium text-[var(--text-secondary)] mb-1.5">
                                      {t(lang, 'zapret.fakeDiscord')} / {t(lang, 'zapret.fakeStun')}
                                    </label>
                                    <div className="grid grid-cols-2 gap-2">
                                      <input
                                        type="text"
                                        value={rule.fake_discord}
                                        onChange={(e) =>
                                          updateRule(idx, 'fake_discord', e.target.value)
                                        }
                                        placeholder="discord.bin"
                                        aria-label={t(lang, 'zapret.fakeDiscord')}
                                        spellCheck={false}
                                        className="input-field font-mono"
                                      />
                                      <input
                                        type="text"
                                        value={rule.fake_stun}
                                        onChange={(e) =>
                                          updateRule(idx, 'fake_stun', e.target.value)
                                        }
                                        placeholder="stun.bin"
                                        aria-label={t(lang, 'zapret.fakeStun')}
                                        spellCheck={false}
                                        className="input-field font-mono"
                                      />
                                    </div>
                                    <p className="mt-1 text-[11px] text-[var(--text-tertiary)] leading-snug m-0">
                                      {ui.ruleDesc.fake_discord_stun}
                                    </p>
                                  </div>
                                </div>
                              </div>

                              {/* Row 5: Any Protocol toggle */}
                              <div className="pt-3 border-t border-[var(--border-subtle)] flex items-start gap-3">
                                <div className="pt-0.5">
                                  <Switch
                                    checked={rule.any_protocol}
                                    onChange={(v) => updateRule(idx, 'any_protocol', v)}
                                    ariaLabel={t(lang, 'zapret.anyProtocol')}
                                  />
                                </div>
                                <div className="min-w-0">
                                  <div className="text-[13px] font-medium text-[var(--text-primary)]">
                                    {t(lang, 'zapret.anyProtocol')}
                                  </div>
                                  <p className="text-[11.5px] text-[var(--text-tertiary)] leading-snug mt-0.5 m-0">
                                    {ui.ruleDesc.any_protocol}
                                  </p>
                                </div>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              {/* Custom Domains & Exclusions Section */}
              <section
                data-snow-surface="true"
                className="surface-card p-5 grid grid-cols-1 md:grid-cols-2 gap-5"
              >
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-[13px] font-medium text-[var(--text-primary)]">
                      {t(lang, 'zapret.customDomains')}
                    </label>
                    <span className="tag-mono tabular-nums">
                      {parseLines(customDomainsText).length}
                    </span>
                  </div>
                  <p className="text-[11.5px] text-[var(--text-tertiary)] mb-2 m-0">
                    {ui.ruleDesc.customDomainsHint}
                  </p>
                  <textarea
                    rows={5}
                    value={customDomainsText}
                    onChange={(e) => {
                      setCustomDomainsText(e.target.value);
                      markEdited();
                    }}
                    placeholder="example.com"
                    spellCheck={false}
                    autoComplete="off"
                    className="input-field font-mono text-[12.5px] resize-y custom-scrollbar"
                  />
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-[13px] font-medium text-[var(--text-primary)]">
                      {t(lang, 'zapret.excludeDomains')}
                    </label>
                    <span className="tag-mono tabular-nums">
                      {parseLines(excludeDomainsText).length}
                    </span>
                  </div>
                  <p className="text-[11.5px] text-[var(--text-tertiary)] mb-2 m-0">
                    {ui.ruleDesc.excludeDomainsHint}
                  </p>
                  <textarea
                    rows={5}
                    value={excludeDomainsText}
                    onChange={(e) => {
                      setExcludeDomainsText(e.target.value);
                      markEdited();
                    }}
                    placeholder="localhost"
                    spellCheck={false}
                    autoComplete="off"
                    className="input-field font-mono text-[12.5px] resize-y custom-scrollbar"
                  />
                </div>
              </section>

              {/* Generated Command Preview */}
              <section data-snow-surface="true" className="surface-card overflow-hidden">
                <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)]">
                  <div className="flex items-center gap-2.5">
                    <Terminal
                      className="w-4 h-4 text-[var(--text-secondary)]"
                      strokeWidth={1.6}
                    />
                    <span className="tag-mono">{t(lang, isLinux ? 'zapret.previewLinux' : 'zapret.previewWindows')}</span>
                  </div>

                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={handleCopyPreview}
                      className="btn-ghost !min-h-[30px] !py-1 !px-2.5 !text-[12.5px]"
                    >
                      {copiedPreview ? (
                        <Check
                          className="w-3.5 h-3.5 text-[var(--status-ok)]"
                          strokeWidth={1.6}
                        />
                      ) : (
                        <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                      )}
                      <span>
                        {copiedPreview ? t(lang, 'common.copied') : t(lang, 'common.copy')}
                      </span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setShowPreview((v) => !v)}
                      aria-label="Toggle preview"
                      aria-expanded={showPreview}
                      className="btn-ghost !min-h-[30px] !py-1 !px-2"
                    >
                      <ChevronDown
                        className={`w-4 h-4 transition-transform duration-[160ms] ${
                          showPreview ? 'rotate-180' : ''
                        }`}
                        strokeWidth={1.6}
                      />
                    </button>
                  </div>
                </div>

                {showPreview && (
                  <pre className="p-4 text-[12px] font-mono leading-[1.6] text-[var(--text-secondary)] bg-[var(--bg-input)] overflow-x-auto custom-scrollbar whitespace-pre-wrap break-all m-0">
                    {previewTab === 'linux' ? livePreviews.linux : livePreviews.winws}
                  </pre>
                )}
              </section>
            </>
          )}
        </div>
      )}
    </div>
  );
}
