export type BackgroundPresetId = 'none' | 'aurora' | 'sunset' | 'cyber' | 'ocean' | 'midnight';
export type CornerStyle = 'sharp' | 'default' | 'rounded';
export type CardStyle = 'default' | 'glow' | 'minimal';

export interface AppearanceSettings {
  bgPreset: BackgroundPresetId;
  customBgDataUrl: string | null;
  /** Darkening overlay opacity in percent (20..90) */
  bgDim: number;
  /** Wallpaper blur in px (0..24) */
  bgBlur: number;
  /** Glassmorphism transparency of cards in percent (0 = solid, 35 = frosted glass) */
  cardGlass: number;
  cornerStyle: CornerStyle;
  cardStyle: CardStyle;
}

export const DEFAULT_APPEARANCE: AppearanceSettings = {
  bgPreset: 'none',
  customBgDataUrl: null,
  bgDim: 62,
  bgBlur: 4,
  cardGlass: 0,
  cornerStyle: 'default',
  cardStyle: 'default',
};

export interface BackgroundPreset {
  id: BackgroundPresetId;
  labelRu: string;
  labelEn: string;
  preview: string;
  cssBackground: string;
}

export const BACKGROUND_PRESETS: BackgroundPreset[] = [
  {
    id: 'none',
    labelRu: 'Стандарт',
    labelEn: 'Default',
    preview: 'linear-gradient(135deg, #161619 0%, #111113 100%)',
    cssBackground: '',
  },
  {
    id: 'aurora',
    labelRu: 'Сияние',
    labelEn: 'Aurora',
    preview: 'radial-gradient(circle at 20% 20%, #2dd4bf55, transparent 55%), radial-gradient(circle at 80% 30%, #818cf855, transparent 55%), linear-gradient(160deg, #0b1120 0%, #0f172a 100%)',
    cssBackground: 'radial-gradient(ellipse 65% 50% at 15% 15%, rgba(45, 212, 191, 0.32), transparent 65%), radial-gradient(ellipse 60% 55% at 85% 25%, rgba(129, 140, 248, 0.34), transparent 65%), radial-gradient(ellipse 50% 45% at 50% 95%, rgba(16, 185, 129, 0.22), transparent 65%), linear-gradient(160deg, #090d16 0%, #101626 100%)',
  },
  {
    id: 'sunset',
    labelRu: 'Закат',
    labelEn: 'Sunset',
    preview: 'radial-gradient(circle at 25% 25%, #f43f5e66, transparent 55%), radial-gradient(circle at 80% 70%, #f59e0b55, transparent 55%), linear-gradient(150deg, #180d16 0%, #1e1120 100%)',
    cssBackground: 'radial-gradient(ellipse 65% 55% at 20% 20%, rgba(244, 63, 94, 0.30), transparent 65%), radial-gradient(ellipse 60% 50% at 82% 72%, rgba(245, 158, 11, 0.26), transparent 65%), radial-gradient(ellipse 50% 50% at 65% 15%, rgba(168, 85, 247, 0.28), transparent 65%), linear-gradient(150deg, #130b14 0%, #1b1020 100%)',
  },
  {
    id: 'cyber',
    labelRu: 'Неон',
    labelEn: 'Neon',
    preview: 'radial-gradient(circle at 20% 80%, #06b6d466, transparent 55%), radial-gradient(circle at 80% 20%, #a855f766, transparent 55%), linear-gradient(145deg, #0b0a18 0%, #140f24 100%)',
    cssBackground: 'radial-gradient(ellipse 60% 50% at 18% 82%, rgba(6, 182, 212, 0.30), transparent 65%), radial-gradient(ellipse 60% 50% at 82% 18%, rgba(168, 85, 247, 0.34), transparent 65%), linear-gradient(145deg, #090814 0%, #130e24 100%)',
  },
  {
    id: 'ocean',
    labelRu: 'Океан',
    labelEn: 'Ocean',
    preview: 'radial-gradient(circle at 30% 20%, #0ea5e966, transparent 55%), radial-gradient(circle at 75% 80%, #2563eb66, transparent 55%), linear-gradient(160deg, #071320 0%, #0b1c30 100%)',
    cssBackground: 'radial-gradient(ellipse 65% 55% at 25% 18%, rgba(14, 165, 233, 0.30), transparent 65%), radial-gradient(ellipse 60% 55% at 78% 82%, rgba(37, 99, 235, 0.32), transparent 65%), linear-gradient(160deg, #07111e 0%, #0c1b2e 100%)',
  },
  {
    id: 'midnight',
    labelRu: 'Космос',
    labelEn: 'Midnight',
    preview: 'radial-gradient(circle at 50% 15%, #6366f155, transparent 60%), linear-gradient(180deg, #080810 0%, #12121f 100%)',
    cssBackground: 'radial-gradient(ellipse 75% 50% at 50% 10%, rgba(99, 102, 241, 0.28), transparent 68%), radial-gradient(ellipse 45% 40% at 15% 85%, rgba(236, 72, 153, 0.16), transparent 65%), linear-gradient(180deg, #07070e 0%, #10101d 100%)',
  },
];

const STORAGE_KEY = 'zhub.appearance.v1';
const ALLOWED_IMAGE_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/avif',
  'image/bmp',
]);
const VALID_BG_DATA_URL_RE =
  /^data:image\/(png|jpe?g|webp|gif|avif|bmp);base64,[A-Za-z0-9+/=]+$/i;

export function isValidBgDataUrl(val: unknown): val is string {
  return typeof val === 'string' && VALID_BG_DATA_URL_RE.test(val);
}

const listeners = new Set<(next: AppearanceSettings) => void>();
let memoryCache: AppearanceSettings | null = null;

function clamp(n: unknown, min: number, max: number, fallback: number): number {
  const num = typeof n === 'number' && Number.isFinite(n) ? n : fallback;
  return Math.max(min, Math.min(max, Math.round(num)));
}

export function loadAppearance(): AppearanceSettings {
  if (memoryCache) return { ...memoryCache };
  try {
    if (typeof window === 'undefined' || !window.localStorage) return { ...DEFAULT_APPEARANCE };
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_APPEARANCE };
    const parsed = JSON.parse(raw) as Partial<AppearanceSettings>;
    const validPreset = BACKGROUND_PRESETS.some((p) => p.id === parsed.bgPreset)
      ? (parsed.bgPreset as BackgroundPresetId)
      : 'none';
    const validCorner: CornerStyle =
      parsed.cornerStyle === 'sharp' || parsed.cornerStyle === 'rounded' ? parsed.cornerStyle : 'default';
    const validCardStyle: CardStyle =
      parsed.cardStyle === 'glow' || parsed.cardStyle === 'minimal' ? parsed.cardStyle : 'default';
    const customBg = isValidBgDataUrl(parsed.customBgDataUrl) ? parsed.customBgDataUrl : null;
    const loaded: AppearanceSettings = {
      bgPreset: validPreset,
      customBgDataUrl: customBg,
      bgDim: clamp(parsed.bgDim, 15, 92, DEFAULT_APPEARANCE.bgDim),
      bgBlur: clamp(parsed.bgBlur, 0, 24, DEFAULT_APPEARANCE.bgBlur),
      cardGlass: clamp(parsed.cardGlass, 0, 38, DEFAULT_APPEARANCE.cardGlass),
      cornerStyle: validCorner,
      cardStyle: validCardStyle,
    };
    memoryCache = loaded;
    return { ...loaded };
  } catch {
    return { ...DEFAULT_APPEARANCE };
  }
}

export function applyAppearanceToDocument(settings: AppearanceSettings): void {
  if (typeof document === 'undefined' || !document.documentElement) return;
  const root = document.documentElement;
  const hasCustomBg = Boolean(settings.customBgDataUrl || settings.bgPreset !== 'none');

  // Card & sidebar opacity / glassmorphism
  const glass = Math.max(0, Math.min(38, settings.cardGlass));
  const opacityPct = hasCustomBg ? Math.max(62, 100 - glass) : Math.max(82, 100 - Math.round(glass * 0.5));
  root.style.setProperty('--card-opacity', `${opacityPct}%`);
  root.style.setProperty('--card-blur', glass > 0 ? `${Math.round((glass / 38) * 16)}px` : '0px');

  const sidebarOpacityPct = hasCustomBg
    ? Math.max(20, 48 - Math.round(glass * 0.7))
    : Math.max(78, 100 - Math.round(glass * 0.55));
  const sidebarBlurPx = hasCustomBg
    ? Math.max(8, Math.round(8 + (glass / 38) * 10))
    : glass > 0
      ? Math.round((glass / 38) * 12)
      : 0;
  root.style.setProperty('--sidebar-opacity', `${sidebarOpacityPct}%`);
  root.style.setProperty('--sidebar-blur', `${sidebarBlurPx}px`);

  // Corner radii
  if (settings.cornerStyle === 'sharp') {
    root.style.setProperty('--card-radius', '6px');
    root.style.setProperty('--control-radius', '5px');
    root.style.setProperty('--tag-radius', '3px');
  } else if (settings.cornerStyle === 'rounded') {
    root.style.setProperty('--card-radius', '18px');
    root.style.setProperty('--control-radius', '11px');
    root.style.setProperty('--tag-radius', '7px');
  } else {
    root.style.setProperty('--card-radius', 'var(--radius-card)');
    root.style.setProperty('--control-radius', 'var(--radius-control)');
    root.style.setProperty('--tag-radius', 'var(--radius-tag)');
  }

  root.dataset.cardStyle = settings.cardStyle;
  delete root.dataset.density;
}

export interface SaveAppearanceOptions {
  onStorageError?: (err: unknown) => void;
}

export function saveAppearance(
  patch: Partial<AppearanceSettings>,
  options?: SaveAppearanceOptions,
): AppearanceSettings {
  const merged: AppearanceSettings = { ...loadAppearance(), ...patch };
  const next: AppearanceSettings = {
    ...merged,
    customBgDataUrl: isValidBgDataUrl(merged.customBgDataUrl) ? merged.customBgDataUrl : null,
  };
  memoryCache = next;
  applyAppearanceToDocument(next);
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    }
  } catch (err) {
    // Quota exceeded or private mode — keep applied in memoryCache for this session.
    options?.onStorageError?.(err);
  }
  listeners.forEach((cb) => cb({ ...next }));
  return { ...next };
}

export function resetAppearance(): AppearanceSettings {
  const next = { ...DEFAULT_APPEARANCE };
  memoryCache = next;
  applyAppearanceToDocument(next);
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // ignore
  }
  listeners.forEach((cb) => cb({ ...next }));
  return { ...next };
}

export function subscribeAppearance(cb: (next: AppearanceSettings) => void): () => void {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

/**
 * Reads an image file selected by the user and returns a localStorage-safe data URL.
 * Animated GIFs up to 2.5 MiB are preserved intact; larger static images are scaled to <= 1920px.
 */
export async function processBackgroundImageFile(
  file: File,
  lang: 'ru' | 'en' = 'ru',
): Promise<string> {
  const ru = lang === 'ru';
  if (!ALLOWED_IMAGE_TYPES.has(file.type.toLowerCase())) {
    throw new Error(
      ru
        ? 'Выберите растровое изображение (PNG, JPG, WebP, AVIF или GIF)'
        : 'Choose a raster image (PNG, JPG, WebP, AVIF, or GIF)',
    );
  }
  if (file.size > 15 * 1024 * 1024) {
    throw new Error(ru ? 'Файл слишком большой (максимум 15 МБ)' : 'File is too large (max 15 MB)');
  }

  const readAsDataUrl = (blob: Blob) =>
    new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ''));
      reader.onerror = () =>
        reject(new Error(ru ? 'Не удалось прочитать файл' : 'Failed to read image file'));
      reader.readAsDataURL(blob);
    });

  const decodeError = new Error(
    ru
      ? 'Файл повреждён или не является корректным изображением'
      : 'File is corrupted or not a valid image',
  );

  const loadImage = (dataUrl: string) =>
    new Promise<HTMLImageElement>((resolve, reject) => {
      const img = new Image();
      img.onload = () => {
        if (img.naturalWidth > 0 && img.naturalHeight > 0) {
          resolve(img);
        } else {
          reject(decodeError);
        }
      };
      img.onerror = () => reject(decodeError);
      img.src = dataUrl;
    });

  // Preserve animated GIFs directly after verifying they decode cleanly.
  if (file.type.toLowerCase() === 'image/gif') {
    if (file.size > 2.5 * 1024 * 1024) {
      throw new Error(
        ru ? 'GIF-фон должен быть меньше 2.5 МБ' : 'Animated GIF background must be under 2.5 MB',
      );
    }
    const rawGifUrl = await readAsDataUrl(file);
    await loadImage(rawGifUrl);
    return rawGifUrl;
  }

  const rawDataUrl = await readAsDataUrl(file);
  const img = await loadImage(rawDataUrl);
  if (file.size <= 450 * 1024) {
    return rawDataUrl;
  }

  // Downscale large static images via canvas so they stay fast and fit localStorage.
  const maxDim = 1920;
  let { naturalWidth: width, naturalHeight: height } = img;
  if (width > maxDim || height > maxDim) {
    const scale = maxDim / Math.max(width, height);
    width = Math.max(1, Math.round(width * scale));
    height = Math.max(1, Math.round(height * scale));
  }
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    return rawDataUrl;
  }
  ctx.drawImage(img, 0, 0, width, height);
  const webp = canvas.toDataURL('image/webp', 0.84);
  return webp.startsWith('data:image/webp') ? webp : canvas.toDataURL('image/jpeg', 0.85);
}
