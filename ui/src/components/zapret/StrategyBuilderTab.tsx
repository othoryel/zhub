import type { Dispatch, SetStateAction } from 'react';
import {
  AlertTriangle,
  Check,
  Code2,
  Copy,
  Info,
  Loader2,
  Play,
  Save,
} from 'lucide-react';
import { Select, type SelectOption } from '../Select';
import { t, type ResolvedLang } from '../../i18n';
import type { AppState } from '../../types';
import type { BuilderFakePacket, BuilderState } from './zapretBuilders';
import type { zapretUiCopy } from './zapretCopy';

export interface StrategyBuilderTabProps {
  lang: ResolvedLang;
  ui: ReturnType<typeof zapretUiCopy>;
  state: AppState | null;
  builder: BuilderState;
  setBuilder: Dispatch<SetStateAction<BuilderState>>;
  builderSlug: string;
  builderCustomDomains: { valid: string[]; invalid: string[] };
  builderHasAnyTarget: boolean;
  builderTargetSummary: string;
  builderGeneratedPreview: string;
  builderShowCode: boolean;
  setBuilderShowCode: Dispatch<SetStateAction<boolean>>;
  builderSubmitting: 'apply' | 'save' | null;
  copiedBuilderCode: boolean;
  fakePacketOptions: SelectOption[];
  onBuilderSave: (applyNow: boolean) => Promise<void>;
  onCopyBuilderCode: () => Promise<void>;
}

export function StrategyBuilderTab({
  lang,
  ui,
  state,
  builder,
  setBuilder,
  builderSlug,
  builderCustomDomains,
  builderHasAnyTarget,
  builderTargetSummary,
  builderGeneratedPreview,
  builderShowCode,
  setBuilderShowCode,
  builderSubmitting,
  copiedBuilderCode,
  fakePacketOptions,
  onBuilderSave,
  onCopyBuilderCode,
}: StrategyBuilderTabProps) {
  return (
    <div className="space-y-4">
      {/* Intro + Beginner Cheat Sheet + Name + Engine */}
      <section data-snow-surface="true" className="surface-card p-5 space-y-4">
        <p className="text-[13px] text-[var(--text-secondary)] leading-relaxed m-0">
          {ui.builderIntro}
        </p>

        <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/45 px-4 py-3 space-y-1.5">
          <div className="flex items-center gap-2 text-[12.5px] font-medium text-[var(--text-primary)]">
            <Info className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" strokeWidth={1.7} />
            <span>{ui.quickGuideTitle}</span>
          </div>
          <ol className="list-decimal list-inside space-y-1 text-[12px] text-[var(--text-secondary)] leading-relaxed m-0 pl-0.5">
            {ui.quickGuideItems.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ol>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* Name input */}
          <div>
            <label
              htmlFor="builder-strategy-name"
              className="block text-[12.5px] font-medium text-[var(--text-primary)] mb-1.5"
            >
              {ui.nameLabel}
            </label>
            <input
              id="builder-strategy-name"
              type="text"
              value={builder.name}
              onChange={(e) => setBuilder((prev) => ({ ...prev, name: e.target.value }))}
              placeholder={ui.namePlaceholder}
              spellCheck={false}
              autoComplete="off"
              className="input-field"
            />
            <p className="mt-1.5 text-[11.5px] text-[var(--text-tertiary)] font-mono">
              {ui.slugPreview} custom-{builderSlug}
            </p>
          </div>

          {/* Engine switch */}
          <div>
            <span className="block text-[12.5px] font-medium text-[var(--text-primary)] mb-1.5">
              {ui.engineLabel}
            </span>
            <div
              role="radiogroup"
              aria-label={ui.engineLabel}
              className="grid grid-cols-1 sm:grid-cols-2 gap-2"
            >
              {(
                [
                  ['zapret2', ui.engineV2, ui.engineV2Hint],
                  ['zapret1', ui.engineV1, ui.engineV1Hint],
                ] as const
              ).map(([eng, title, hint]) => {
                const active = builder.engine === eng;
                return (
                  <button
                    key={eng}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    onClick={() => setBuilder((prev) => ({ ...prev, engine: eng }))}
                    className={`text-left p-3 rounded-[var(--control-radius)] border transition-colors ${
                      active
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50'
                        : 'border-[var(--border-subtle)] bg-[var(--bg-input)]/50 hover:border-[var(--border-strong)]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                        {title}
                      </span>
                      {active && (
                        <Check className="w-3.5 h-3.5 text-[var(--accent)] shrink-0" strokeWidth={2} />
                      )}
                    </div>
                    <p className="mt-1 text-[11.5px] text-[var(--text-tertiary)] leading-snug m-0">
                      {hint}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </section>

      {/* Step 1: Base Bypass Method (4 Visual Cards) */}
      <section data-snow-surface="true" className="surface-card p-5 space-y-3">
        <div>
          <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
            {ui.step1Title}
          </h2>
          <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
            {ui.step1Hint}
          </p>
        </div>

        <div
          role="radiogroup"
          aria-label={ui.step1Title}
          className="grid grid-cols-1 sm:grid-cols-2 gap-3"
        >
          {(
            ['multisplit_seqovl', 'fake_split', 'hostfakesplit', 'multidisorder'] as const
          ).map((methodKey) => {
            const active = builder.method === methodKey;
            const info = ui.methods[methodKey];
            return (
              <button
                key={methodKey}
                type="button"
                role="radio"
                aria-checked={active}
                onClick={() => setBuilder((prev) => ({ ...prev, method: methodKey }))}
                className={`text-left p-4 rounded-[var(--control-radius)] border transition-colors flex flex-col justify-between gap-2 ${
                  active
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-input)]/45 hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="text-[13.5px] font-medium text-[var(--text-primary)]">
                      {info.title}
                    </span>
                    {methodKey === 'multisplit_seqovl' && (
                      <span className="inline-flex items-center px-1.5 py-0.5 rounded-[var(--tag-radius)] text-[10.5px] font-medium bg-[var(--accent-soft)] text-[var(--accent)] shrink-0">
                        {ui.recommended}
                      </span>
                    )}
                  </div>
                  <span
                    className={`w-4 h-4 rounded-full border flex items-center justify-center shrink-0 ${
                      active
                        ? 'border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-fg)]'
                        : 'border-[var(--border-strong)]'
                    }`}
                  >
                    {active && <Check className="w-2.5 h-2.5" strokeWidth={2.5} />}
                  </span>
                </div>
                <p className="text-[12.5px] text-[var(--text-secondary)] leading-relaxed m-0">
                  {info.desc}
                </p>
              </button>
            );
          })}
        </div>
      </section>

      {/* Step 2: What to Bypass (Toggle Chips) */}
      <section data-snow-surface="true" className="surface-card p-5 space-y-3.5">
        <div>
          <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
            {ui.step2Title}
          </h2>
          <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
            {ui.step2Hint}
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          {(['youtube', 'discord', 'general', 'games', 'custom'] as const).map((key) => {
            const selected = builder.targets[key];
            return (
              <button
                key={key}
                type="button"
                aria-pressed={selected}
                onClick={() =>
                  setBuilder((prev) => ({
                    ...prev,
                    targets: { ...prev.targets, [key]: !prev.targets[key] },
                  }))
                }
                className={`text-left px-3.5 py-3 rounded-[var(--control-radius)] border transition-colors flex items-start gap-3 ${
                  key === 'custom' ? 'sm:col-span-2' : ''
                } ${
                  selected
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-input)]/45 hover:border-[var(--border-strong)] hover:bg-[var(--bg-hover)]'
                }`}
              >
                <span
                  className={`mt-0.5 w-4 h-4 rounded-[4px] border inline-flex items-center justify-center shrink-0 transition-colors ${
                    selected
                      ? 'border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-fg)]'
                      : 'border-[var(--border-strong)]'
                  }`}
                >
                  {selected && <Check className="w-3 h-3" strokeWidth={2.4} />}
                </span>
                <div className="min-w-0 space-y-0.5">
                  <div className="text-[13px] font-medium text-[var(--text-primary)] leading-snug">
                    {ui.targets[key]}
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)] leading-snug">
                    {ui.targetDescs[key]}
                  </div>
                </div>
              </button>
            );
          })}
        </div>

        {builder.targets.custom && (
          <div className="pt-2 space-y-1.5">
            <label
              htmlFor="builder-custom-domains"
              className="block text-[12px] font-medium text-[var(--text-secondary)]"
            >
              {ui.customDomainsLabel}
            </label>
            <textarea
              id="builder-custom-domains"
              rows={3}
              value={builder.customDomainsRaw}
              onChange={(e) =>
                setBuilder((prev) => ({ ...prev, customDomainsRaw: e.target.value }))
              }
              placeholder={ui.customDomainsPlaceholder}
              spellCheck={false}
              autoComplete="off"
              className="input-field font-mono text-[12.5px] resize-y"
            />
            {builderCustomDomains.invalid.length > 0 && (
              <p className="text-[11.5px] text-[var(--status-warn)] m-0">
                {ui.invalidDomainsHint} {builderCustomDomains.invalid.join(', ')}
              </p>
            )}
          </div>
        )}

        {builder.engine === 'zapret2' &&
          builder.targets.games &&
          (state?.game_settings?.game_filter_mode === 'disabled' ||
            state?.game_settings?.ipset_mode === 'none') && (
            <div role="status" className="text-[12.5px] text-[var(--status-warn)] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.6} />
              <span>{ui.gamesDisabled}</span>
            </div>
          )}
        {!builderHasAnyTarget && (
          <div className="text-[12.5px] text-[var(--status-warn)] flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.6} />
            <span>{ui.noTargetsWarning}</span>
          </div>
        )}
      </section>

      {/* Step 3 (Fooling) + Step 4 (Fake Packet) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <section
          data-snow-surface="true"
          className="surface-card p-5 space-y-3 lg:col-span-7"
        >
          <div>
            <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
              {ui.step3Title}
            </h2>
            <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
              {ui.step3Hint}
            </p>
          </div>

          <div role="radiogroup" aria-label={ui.step3Title} className="space-y-2">
            {(['none', 'badseq', 'ts', 'autottl'] as const).map((fkey) => {
              const active = builder.fooling === fkey;
              const info = ui.foolings[fkey];
              return (
                <button
                  key={fkey}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onClick={() => setBuilder((prev) => ({ ...prev, fooling: fkey }))}
                  className={`w-full text-left px-3.5 py-2.5 rounded-[var(--control-radius)] border transition-colors flex items-start gap-3 ${
                    active
                      ? 'border-[var(--accent)] bg-[var(--accent-soft)]/50'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-input)]/45 hover:border-[var(--border-strong)]'
                  }`}
                >
                  <span
                    className={`mt-0.5 w-4 h-4 rounded-full border flex items-center justify-center shrink-0 ${
                      active
                        ? 'border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-fg)]'
                        : 'border-[var(--border-strong)]'
                    }`}
                  >
                    {active && <Check className="w-2.5 h-2.5" strokeWidth={2.5} />}
                  </span>
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium text-[var(--text-primary)]">
                      {info.title}
                    </div>
                    <div className="text-[12px] text-[var(--text-secondary)] leading-snug mt-0.5">
                      {info.desc}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        <section
          data-snow-surface="true"
          className="surface-card p-5 space-y-3 lg:col-span-5 flex flex-col justify-between"
        >
          <div className="space-y-3">
            <div>
              <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
                {ui.step4Title}
              </h2>
              <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 m-0">
                {ui.step4Hint}
              </p>
            </div>

            <Select
              value={builder.fakePacket}
              onChange={(v) =>
                setBuilder((prev) => ({ ...prev, fakePacket: v as BuilderFakePacket }))
              }
              options={fakePacketOptions}
              ariaLabel={ui.step4Title}
            />

            <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/55 p-3 text-[12px] text-[var(--text-secondary)] leading-relaxed space-y-2">
              <p className="m-0">{ui.fakeOptions[builder.fakePacket].desc}</p>
              <p className="m-0 pt-2 border-t border-[var(--border-subtle)] text-[11.5px] text-[var(--text-tertiary)]">
                {ui.step4QuickPick}
              </p>
            </div>
          </div>
        </section>
      </div>

      {/* Live Human-Readable Summary + Action Buttons */}
      <section data-snow-surface="true" className="surface-card overflow-hidden">
        <div className="p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[14px] font-medium text-[var(--text-primary)] m-0">
              {ui.previewTitle}
            </h2>
            <button
              type="button"
              onClick={() => setBuilderShowCode((v) => !v)}
              aria-expanded={builderShowCode}
              className="btn-ghost !min-h-[30px] !px-2.5 !text-[12px]"
            >
              <Code2 className="w-3.5 h-3.5" strokeWidth={1.6} />
              <span>{builderShowCode ? ui.previewHideCode : ui.previewShowCode}</span>
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-[12.5px]">
            <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/45 px-3 py-2">
              <div className="text-[11px] text-[var(--text-tertiary)]">{ui.previewEngine}</div>
              <div className="font-medium text-[var(--text-primary)] mt-0.5">
                {builder.engine === 'zapret2' ? ui.engineV2 : ui.engineV1}
              </div>
            </div>
            <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/45 px-3 py-2">
              <div className="text-[11px] text-[var(--text-tertiary)]">{ui.previewMethod}</div>
              <div className="font-medium text-[var(--text-primary)] mt-0.5">
                {ui.methods[builder.method].title}
              </div>
            </div>
            <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/45 px-3 py-2">
              <div className="text-[11px] text-[var(--text-tertiary)]">
                {ui.previewFooling} / {ui.previewFake}
              </div>
              <div className="font-medium text-[var(--text-primary)] mt-0.5">
                {ui.foolings[builder.fooling].title} · {ui.fakeOptions[builder.fakePacket].label}
              </div>
            </div>
          </div>

          <div className="rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)]/35 px-3.5 py-2.5 text-[12.5px] text-[var(--text-secondary)] leading-relaxed">
            <span className="font-medium text-[var(--text-primary)]">{ui.previewTargets}</span>{' '}
            {builderTargetSummary || '—'}
            <div className="mt-1 text-[12px] text-[var(--text-tertiary)]">
              {ui.methods[builder.method].desc} {ui.foolings[builder.fooling].desc}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            <button
              type="button"
              disabled={!builderHasAnyTarget || builderSubmitting !== null}
              onClick={() => void onBuilderSave(true)}
              className="btn-primary whitespace-nowrap"
            >
              {builderSubmitting === 'apply' ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />
              ) : (
                <Play className="w-4 h-4" strokeWidth={1.6} />
              )}
              <span>{ui.createApplyBtn}</span>
            </button>

            <button
              type="button"
              disabled={!builderHasAnyTarget || builderSubmitting !== null}
              onClick={() => void onBuilderSave(false)}
              className="btn-secondary whitespace-nowrap"
            >
              {builderSubmitting === 'save' ? (
                <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.6} />
              ) : (
                <Save className="w-4 h-4 text-[var(--text-secondary)]" strokeWidth={1.6} />
              )}
              <span>{ui.saveListBtn}</span>
            </button>
          </div>
        </div>

        {builderShowCode && builderGeneratedPreview && (
          <div className="border-t border-[var(--border-subtle)]">
            <div className="px-4 py-2 bg-[var(--bg-input)]/70 flex items-center justify-between gap-2 border-b border-[var(--border-subtle)]">
              <span className="text-[11.5px] font-mono text-[var(--text-tertiary)]">
                custom-{builderSlug}.{builder.engine === 'zapret2' ? 'z2' : 'config'}
              </span>
              <button
                type="button"
                onClick={() => void onCopyBuilderCode()}
                className="btn-ghost !min-h-[28px] !px-2 !text-[12px]"
              >
                {copiedBuilderCode ? (
                  <Check className="w-3.5 h-3.5 text-[var(--status-ok)]" strokeWidth={1.6} />
                ) : (
                  <Copy className="w-3.5 h-3.5" strokeWidth={1.6} />
                )}
                <span>
                  {copiedBuilderCode ? t(lang, 'common.copied') : t(lang, 'common.copy')}
                </span>
              </button>
            </div>
            <pre className="p-4 text-[11.5px] font-mono leading-[1.6] text-[var(--text-secondary)] bg-[var(--bg-input)] overflow-x-auto custom-scrollbar whitespace-pre-wrap break-all m-0">
              {builderGeneratedPreview}
            </pre>
          </div>
        )}
      </section>
    </div>
  );
}
