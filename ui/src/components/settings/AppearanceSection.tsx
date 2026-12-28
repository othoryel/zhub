import { browseLocalFile } from '../../utils/localFile';
import { useEffect, useRef, useState } from 'react';
import { ImagePlus, RotateCcw, Sparkles, Trash2 } from 'lucide-react';
import type { ResolvedLang } from '../../i18n';
import {
  BACKGROUND_PRESETS,
  loadAppearance,
  processBackgroundImageFile,
  resetAppearance,
  saveAppearance,
  type AppearanceSettings,
  type CardStyle,
  type CornerStyle,
} from '../../utils/appearance';

export function AppearanceSection({ lang }: { lang: ResolvedLang }) {
  const ru = lang === 'ru';
  const bgFileInputRef = useRef<HTMLInputElement | null>(null);
  const [appearance, setAppearance] = useState<AppearanceSettings>(() => loadAppearance());
  const [bgError, setBgError] = useState('');

  const storageErrorMsg = ru
    ? 'Не удалось сохранить фон в хранилище (превышен лимит). Фон применён только до перезапуска.'
    : 'Could not persist background (storage quota exceeded). Applied for this session only.';

  const opIdRef = useRef(0);

  useEffect(() => {
    return () => {
      opIdRef.current += 1;
    };
  }, []);

  const patchAppearance = (patch: Partial<AppearanceSettings>) => {
    opIdRef.current += 1;
    setBgError('');
    setAppearance(
      saveAppearance(patch, {
        onStorageError: () => setBgError(storageErrorMsg),
      }),
    );
  };

  const handleSelectBgFile = async (file: File) => {
    const opId = ++opIdRef.current;
    setBgError('');
    try {
      const dataUrl = await processBackgroundImageFile(file, lang);
      if (opId !== opIdRef.current) return;
      const next = saveAppearance(
        {
          customBgDataUrl: dataUrl,
          cardGlass: appearance.cardGlass === 0 ? 18 : appearance.cardGlass,
        },
        {
          onStorageError: () => setBgError(storageErrorMsg),
        },
      );
      setAppearance(next);
    } catch (err) {
      if (opId !== opIdRef.current) return;
      setBgError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <section data-snow-surface="true" className="surface-card overflow-hidden">
      <div className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 text-[14px] font-medium text-[var(--text-primary)]">
          <span className="w-7 h-7 rounded-[8px] bg-[var(--accent-soft)] text-[var(--accent)] flex items-center justify-center shrink-0">
            <Sparkles className="w-4 h-4" strokeWidth={1.7} />
          </span>
          <div className="min-w-0">
            <div className="leading-tight">
              {ru ? 'Фон и кастомизация' : 'Background & customization'}
            </div>
            <div className="text-[11.5px] font-normal text-[var(--text-tertiary)] mt-0.5">
              {ru
                ? 'Свои обои, градиенты, стеклянные карточки, скругление углов и стиль рамок'
                : 'Custom wallpaper, gradients, frosted glass cards, corner radius and card style'}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => {
            opIdRef.current += 1;
            setBgError('');
            setAppearance(resetAppearance());
          }}
          className="btn-ghost !min-h-[30px] !px-2.5 !text-[12px]"
        >
          <RotateCcw className="w-3.5 h-3.5" strokeWidth={1.6} />
          <span>{ru ? 'Сбросить' : 'Reset'}</span>
        </button>
      </div>

      {/* Wallpaper & Presets */}
      <div className="px-5 py-4 border-t border-[var(--border-subtle)] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-[13px] font-medium text-[var(--text-primary)]">
              {ru ? 'Фон окна' : 'Window background'}
            </div>
            <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5">
              {ru
                ? 'Загрузите картинку или GIF, либо выберите готовый градиент'
                : 'Upload an image or GIF, or pick a built-in gradient'}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <input
              ref={bgFileInputRef}
              type="file"
              accept="image/png,image/jpeg,image/webp,image/gif,image/avif"
              className="hidden"
              onChange={e => { const f = e.target.files?.[0]; e.target.value = ""; if (f) void handleSelectBgFile(f); }}
            />
            <button
              type="button"
              onClick={() => void browseLocalFile('image', bgFileInputRef.current, lang === 'ru', handleSelectBgFile, setBgError)}
              className="btn-secondary !min-h-[32px] !px-3 !text-[12.5px]"
            >
              <ImagePlus className="w-3.5 h-3.5 text-[var(--accent)]" strokeWidth={1.7} />
              <span>{ru ? 'Своё изображение' : 'Upload image'}</span>
            </button>
            {appearance.customBgDataUrl && (
              <button
                type="button"
                onClick={() => patchAppearance({ customBgDataUrl: null })}
                className="btn-ghost !min-h-[32px] !px-2.5 !text-[12px] text-[var(--status-err)]"
              >
                <Trash2 className="w-3.5 h-3.5" strokeWidth={1.6} />
                <span>{ru ? 'Убрать' : 'Remove'}</span>
              </button>
            )}
          </div>
        </div>

        {bgError && (
          <div className="text-[12px] text-[var(--status-err)]">{bgError}</div>
        )}

        {appearance.customBgDataUrl && (
          <div className="flex items-center gap-3 p-2.5 rounded-[10px] border border-[var(--border-subtle)] bg-[var(--bg-input)]">
            <div
              className="w-16 h-10 rounded-[6px] bg-cover bg-center border border-[var(--border-subtle)] shrink-0"
              style={{ backgroundImage: `url("${appearance.customBgDataUrl}")` }}
            />
            <div className="text-[12px] text-[var(--text-secondary)]">
              {ru
                ? 'Загружен свой фон. Настройте затемнение и размытие ниже.'
                : 'Custom wallpaper active. Adjust dim and blur below.'}
            </div>
          </div>
        )}

        <div className="grid grid-cols-3 sm:grid-cols-6 gap-2">
          {BACKGROUND_PRESETS.map((preset) => {
            const active = !appearance.customBgDataUrl && appearance.bgPreset === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() =>
                  patchAppearance({
                    bgPreset: preset.id,
                    customBgDataUrl: null,
                    cardGlass:
                      preset.id !== 'none' && appearance.cardGlass === 0
                        ? 14
                        : preset.id === 'none'
                          ? 0
                          : appearance.cardGlass,
                  })
                }
                className={`group flex flex-col items-center gap-1.5 p-1.5 rounded-[10px] border transition-colors ${
                  active
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-input)] hover:border-[var(--border-strong)]'
                }`}
              >
                <span
                  className="w-full h-8 rounded-[6px] border border-white/10 block"
                  style={{ backgroundImage: preset.preview }}
                />
                <span className="text-[11.5px] font-medium text-[var(--text-secondary)] group-hover:text-[var(--text-primary)]">
                  {ru ? preset.labelRu : preset.labelEn}
                </span>
              </button>
            );
          })}
        </div>

        {/* Sliders for Dim, Blur, Glass */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
          <label className="block space-y-1.5">
            <div className="flex items-center justify-between text-[12px]">
              <span className="text-[var(--text-secondary)]">
                {ru ? 'Затемнение фона' : 'Background dim'}
              </span>
              <span className="font-mono text-[11.5px] text-[var(--text-muted)] tabular-nums">
                {appearance.bgDim}%
              </span>
            </div>
            <input
              type="range"
              min={15}
              max={92}
              value={appearance.bgDim}
              onChange={(e) => patchAppearance({ bgDim: Number(e.target.value) })}
              className="w-full accent-[var(--accent)] cursor-pointer"
            />
          </label>

          <label className="block space-y-1.5">
            <div className="flex items-center justify-between text-[12px]">
              <span className="text-[var(--text-secondary)]">
                {ru ? 'Размытие фона' : 'Background blur'}
              </span>
              <span className="font-mono text-[11.5px] text-[var(--text-muted)] tabular-nums">
                {appearance.bgBlur} px
              </span>
            </div>
            <input
              type="range"
              min={0}
              max={24}
              value={appearance.bgBlur}
              onChange={(e) => patchAppearance({ bgBlur: Number(e.target.value) })}
              className="w-full accent-[var(--accent)] cursor-pointer"
            />
          </label>

          <label className="block space-y-1.5">
            <div className="flex items-center justify-between text-[12px]">
              <span className="text-[var(--text-secondary)]">
                {ru ? 'Стеклянные карточки' : 'Frosted glass cards'}
              </span>
              <span className="font-mono text-[11.5px] text-[var(--text-muted)] tabular-nums">
                {appearance.cardGlass === 0 ? (ru ? 'Выкл' : 'Off') : `${appearance.cardGlass}%`}
              </span>
            </div>
            <input
              type="range"
              min={0}
              max={38}
              value={appearance.cardGlass}
              onChange={(e) => patchAppearance({ cardGlass: Number(e.target.value) })}
              className="w-full accent-[var(--accent)] cursor-pointer"
            />
          </label>
        </div>
      </div>

      {/* Corner Radius & Card Style */}
      <div className="px-5 py-4 border-t border-[var(--border-subtle)] grid grid-cols-1 md:grid-cols-2 gap-4">
        <div>
          <div className="text-[12.5px] font-medium text-[var(--text-secondary)] mb-1.5">
            {ru ? 'Скругление углов' : 'Corner radius'}
          </div>
          <div className="grid grid-cols-3 p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 min-h-[36px]">
            {(
              [
                { id: 'sharp', label: ru ? 'Острые' : 'Sharp' },
                { id: 'default', label: ru ? 'Стандарт' : 'Default' },
                { id: 'rounded', label: ru ? 'Мягкие' : 'Rounded' },
              ] as { id: CornerStyle; label: string }[]
            ).map((opt) => {
              const selected = appearance.cornerStyle === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => patchAppearance({ cornerStyle: opt.id })}
                  className={`px-2 rounded-[7px] text-[12px] font-medium transition-colors ${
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

        <div>
          <div className="text-[12.5px] font-medium text-[var(--text-secondary)] mb-1.5">
            {ru ? 'Стиль карточек' : 'Card style'}
          </div>
          <div className="grid grid-cols-3 p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5 min-h-[36px]">
            {(
              [
                { id: 'default', label: ru ? 'Обычные' : 'Standard' },
                { id: 'glow', label: ru ? 'Свечение' : 'Glow' },
                { id: 'minimal', label: ru ? 'Без рамок' : 'Borderless' },
              ] as { id: CardStyle; label: string }[]
            ).map((opt) => {
              const selected = appearance.cardStyle === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => patchAppearance({ cardStyle: opt.id })}
                  className={`px-2 rounded-[7px] text-[12px] font-medium transition-colors ${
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
      </div>
    </section>
  );
}
