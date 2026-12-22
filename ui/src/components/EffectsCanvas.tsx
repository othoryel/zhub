import { useEffect, useRef } from 'react';
import { useZhubStore } from '../store';

interface SnowSurface {
  el: Element;
  left: number;
  right: number;
  top: number;
  bottom: number;
  width: number;
  inset: number;
  step: number;
  visible: boolean;
  buckets: Float32Array;
}

interface SnowFlake {
  x: number;
  y: number;
  r: number;
  vy: number;
  vx: number;
  gustVx: number;
  gustVy: number;
  phase: number;
  angle: number;
  spin: number;
  twinkleSpeed: number;
  layer: number;
  sprite: 0 | 1 | 2;
  alpha: number;
}

interface SnowPuff {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  life: number;
  maxLife: number;
  sparkle: boolean;
}

interface RainDrop {
  x: number;
  y: number;
  len: number;
  speed: number;
  alpha: number;
  layer: number;
  accented: boolean;
}

interface RainRipple {
  x: number;
  y: number;
  r: number;
  maxR: number;
  alpha: number;
  accented: boolean;
}

interface RainSplashDrop {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  life: number;
  maxLife: number;
  accented: boolean;
}

interface StarlightMote {
  x: number;
  y: number;
  vx: number;
  vy: number;
  size: number;
  baseAlpha: number;
  phase: number;
  twinkleSpeed: number;
  tinted: boolean;
  glint: boolean;
}

interface TelemetryNode {
  x: number;
  y: number;
  vx: number;
  vy: number;
}

function parseColorRgb(color: string, fallback: [number, number, number]): [number, number, number] {
  const trimmed = color.trim();
  if (trimmed.startsWith('#')) {
    const hex = trimmed.slice(1);
    if (hex.length === 3) {
      const r = parseInt(hex[0] + hex[0], 16);
      const g = parseInt(hex[1] + hex[1], 16);
      const b = parseInt(hex[2] + hex[2], 16);
      if (!Number.isNaN(r) && !Number.isNaN(g) && !Number.isNaN(b)) return [r, g, b];
    } else if (hex.length === 6) {
      const r = parseInt(hex.slice(0, 2), 16);
      const g = parseInt(hex.slice(2, 4), 16);
      const b = parseInt(hex.slice(4, 6), 16);
      if (!Number.isNaN(r) && !Number.isNaN(g) && !Number.isNaN(b)) return [r, g, b];
    }
  }
  const m = trimmed.match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/);
  if (m) {
    return [Number(m[1]), Number(m[2]), Number(m[3])];
  }
  return fallback;
}

function mixRgb(
  a: [number, number, number],
  b: [number, number, number],
  t: number,
): [number, number, number] {
  return [
    Math.round(a[0] + (b[0] - a[0]) * t),
    Math.round(a[1] + (b[1] - a[1]) * t),
    Math.round(a[2] + (b[2] - a[2]) * t),
  ];
}

function angleDiffPositive(target: number, source: number): number {
  const twoPi = Math.PI * 2;
  return (((source - target) % twoPi) + twoPi) % twoPi;
}

function createSnowSprites(isLight: boolean): [HTMLCanvasElement, HTMLCanvasElement, HTMLCanvasElement] {
  const makeSprite = (draw: (c: CanvasRenderingContext2D, half: number) => void): HTMLCanvasElement => {
    const size = 40;
    const off = document.createElement('canvas');
    off.width = size;
    off.height = size;
    const c = off.getContext('2d');
    if (c) {
      c.save();
      c.translate(size / 2, size / 2);
      draw(c, size / 2);
      c.restore();
    }
    return off;
  };

  const mainRgb = isLight ? '106, 140, 184' : '244, 249, 255';
  const glowRgb = isLight ? '128, 162, 204' : '206, 232, 255';

  // Sprite 0: Soft out-of-focus bokeh frost orb
  const orb = makeSprite((c, half) => {
    const g = c.createRadialGradient(0, 0, 0, 0, 0, half * 0.9);
    g.addColorStop(0, `rgba(${mainRgb}, 0.95)`);
    g.addColorStop(0.38, `rgba(${mainRgb}, 0.62)`);
    g.addColorStop(0.75, `rgba(${glowRgb}, 0.18)`);
    g.addColorStop(1, `rgba(${glowRgb}, 0)`);
    c.fillStyle = g;
    c.beginPath();
    c.arc(0, 0, half * 0.9, 0, Math.PI * 2);
    c.fill();
  });

  // Sprite 1: Crisp 6-pointed frost star crystal
  const star = makeSprite((c, half) => {
    const g = c.createRadialGradient(0, 0, 0, 0, 0, half * 0.85);
    g.addColorStop(0, `rgba(${mainRgb}, 0.55)`);
    g.addColorStop(0.55, `rgba(${glowRgb}, 0.16)`);
    g.addColorStop(1, `rgba(${glowRgb}, 0)`);
    c.fillStyle = g;
    c.beginPath();
    c.arc(0, 0, half * 0.85, 0, Math.PI * 2);
    c.fill();

    c.strokeStyle = `rgba(${mainRgb}, 0.95)`;
    c.lineCap = 'round';
    c.lineWidth = 1.65;
    const arm = half * 0.72;
    for (let k = 0; k < 6; k += 1) {
      const a = (k * Math.PI) / 3;
      const cos = Math.cos(a);
      const sin = Math.sin(a);
      c.beginPath();
      c.moveTo(0, 0);
      c.lineTo(cos * arm, sin * arm);
      c.stroke();
    }
    c.fillStyle = `rgba(${mainRgb}, 1)`;
    c.beginPath();
    c.arc(0, 0, 2.2, 0, Math.PI * 2);
    c.fill();
  });

  // Sprite 2: Detailed 6-armed dendritic snowflake crystal
  const crystal = makeSprite((c, half) => {
    const g = c.createRadialGradient(0, 0, 0, 0, 0, half * 0.92);
    g.addColorStop(0, `rgba(${mainRgb}, 0.42)`);
    g.addColorStop(0.5, `rgba(${glowRgb}, 0.14)`);
    g.addColorStop(1, `rgba(${glowRgb}, 0)`);
    c.fillStyle = g;
    c.beginPath();
    c.arc(0, 0, half * 0.92, 0, Math.PI * 2);
    c.fill();

    c.strokeStyle = `rgba(${mainRgb}, 0.96)`;
    c.lineCap = 'round';
    const arm = half * 0.82;
    for (let k = 0; k < 6; k += 1) {
      c.save();
      c.rotate((k * Math.PI) / 3);
      c.lineWidth = 1.45;
      c.beginPath();
      c.moveTo(0, 0);
      c.lineTo(0, -arm);
      c.stroke();

      // Symmetric frost V-branches
      c.lineWidth = 1.1;
      for (const [frac, branchLen] of [
        [0.48, arm * 0.3],
        [0.74, arm * 0.22],
      ] as const) {
        const y = -arm * frac;
        c.beginPath();
        c.moveTo(0, y);
        c.lineTo(-branchLen * 0.72, y - branchLen * 0.68);
        c.moveTo(0, y);
        c.lineTo(branchLen * 0.72, y - branchLen * 0.68);
        c.stroke();
      }
      c.restore();
    }
    c.fillStyle = `rgba(${mainRgb}, 1)`;
    c.beginPath();
    c.arc(0, 0, 2.1, 0, Math.PI * 2);
    c.fill();
  });

  return [orb, star, crystal];
}

export function EffectsCanvas() {
  const effectMode = useZhubStore((s) => s.state?.ui_prefs.effect_mode ?? 'off');
  const accentHex = useZhubStore((s) => s.state?.detected_theme.accent ?? '#2dd4bf');
  const themeMode = useZhubStore((s) => s.state?.ui_prefs.theme_mode ?? 'dark');
  const detectedMode = useZhubStore((s) => s.state?.detected_theme.mode ?? 'dark');

  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    if (effectMode === 'off') return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const isLight =
      themeMode === 'light' ||
      (themeMode === 'auto' &&
        (detectedMode === 'light' ||
          (detectedMode !== 'dark' &&
            typeof document !== 'undefined' &&
            document.documentElement.classList.contains('light'))));

    const computedAccent =
      typeof window !== 'undefined'
        ? getComputedStyle(document.documentElement).getPropertyValue('--accent') || accentHex
        : accentHex;
    const accRgb = parseColorRgb(computedAccent, [45, 212, 191]);
    const [accR, accG, accB] = accRgb;
    const inkRgb: [number, number, number] = isLight ? [22, 22, 24] : [237, 237, 239];
    const slateRgb: [number, number, number] = isLight ? [68, 102, 146] : [184, 216, 248];
    const rainAccentRgb = mixRgb(slateRgb, accRgb, 0.55);
    const washOrb2Rgb = mixRgb(accRgb, isLight ? [100, 118, 138] : [168, 192, 214], 0.34);
    const washOrb3Rgb = mixRgb(accRgb, inkRgb, isLight ? 0.25 : 0.42);

    let vw = window.innerWidth;
    let vh = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    let paused = useZhubStore.getState().windowPaused || document.hidden;
    let windowFocused = typeof document !== 'undefined' ? document.hasFocus() : true;

    const shrinkCanvas = () => {
      canvas.width = 1;
      canvas.height = 1;
      ctx.setTransform(1, 0, 0, 1, 0, 0);
    };

    const resizeCanvas = () => {
      if (paused || document.hidden) return;
      vw = window.innerWidth;
      vh = window.innerHeight;
      if (vw < 1 || vh < 1) {
        shrinkCanvas();
        return;
      }
      dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = Math.max(1, Math.floor(vw * dpr));
      canvas.height = Math.max(1, Math.floor(vh * dpr));
      canvas.style.width = `${vw}px`;
      canvas.style.height = `${vh}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    if (paused) {
      shrinkCanvas();
    } else {
      resizeCanvas();
    }

    // Tracked [data-snow-surface="true"] elements with persistent WeakMap snowdrift buffers
    // so scrolling never melts, wipes, or teleports snowdrifts.
    const bucketStore = new WeakMap<Element, Float32Array>();
    const surfaceMap = new Map<Element, SnowSurface>();
    let cachedSurfaces: SnowSurface[] = [];
    let refreshTimer: number | null = null;
    let surfacesNeedRectSync = false;
    let mainClipRect = { left: 0, top: 0, width: vw, height: vh };
    const scrollTopStore = new WeakMap<Element, number>();
    const BUCKET_STEP = 4;
    const MAX_DRIFT = 16;

    const updateClipRect = () => {
      const mainEl = document.querySelector('main');
      if (mainEl) {
        const r = mainEl.getBoundingClientRect();
        mainClipRect = {
          left: Math.max(0, r.left),
          top: Math.max(0, r.top),
          width: Math.max(0, r.width),
          height: Math.max(0, r.height),
        };
      } else {
        mainClipRect = { left: 0, top: 0, width: vw, height: vh };
      }
    };

    const syncSurfaceRects = () => {
      surfacesNeedRectSync = false;
      updateClipRect();
      for (let i = 0; i < cachedSurfaces.length; i += 1) {
        const surf = cachedSurfaces[i];
        const rect = surf.el.getBoundingClientRect();
        surf.left = rect.left;
        surf.right = rect.right;
        surf.top = rect.top;
        surf.bottom = rect.bottom;
        surf.width = rect.width;
        const usableWidth = Math.max(8, rect.width - surf.inset * 2);
        surf.step = usableWidth / surf.buckets.length;
        surf.visible =
          rect.width >= 32 &&
          rect.height >= 20 &&
          rect.top >= mainClipRect.top - MAX_DRIFT - 4 &&
          rect.top <= mainClipRect.top + mainClipRect.height + 8 &&
          rect.right > mainClipRect.left &&
          rect.left < mainClipRect.left + mainClipRect.width;
      }
    };

    const refreshSurfaces = () => {
      refreshTimer = null;
      updateClipRect();
      const nodes = document.querySelectorAll('[data-snow-surface="true"]');
      const nextList: SnowSurface[] = [];
      const seen = new Set<Element>();

      nodes.forEach((el) => {
        const rect = el.getBoundingClientRect();
        if (rect.width < 32 || rect.height < 20) return;

        seen.add(el);
        const style = window.getComputedStyle(el);
        const rawRadius = parseFloat(style.borderTopLeftRadius) || 12;
        const inset = Math.min(Math.max(rawRadius * 0.85, 6), rect.width * 0.22);
        const usableWidth = Math.max(8, rect.width - inset * 2);
        const bucketCount = Math.max(4, Math.ceil(usableWidth / BUCKET_STEP));

        const stored = bucketStore.get(el);
        let buckets: Float32Array;
        if (stored && stored.length === bucketCount) {
          buckets = stored;
        } else if (stored && stored.length > 0) {
          // Resample existing snow smoothly if the card resized
          buckets = new Float32Array(bucketCount);
          const ratio = stored.length / bucketCount;
          for (let i = 0; i < bucketCount; i += 1) {
            buckets[i] = stored[Math.min(stored.length - 1, Math.floor(i * ratio))];
          }
          bucketStore.set(el, buckets);
        } else {
          buckets = new Float32Array(bucketCount);
          bucketStore.set(el, buckets);
        }

        const visible =
          rect.top >= mainClipRect.top - MAX_DRIFT - 4 &&
          rect.top <= mainClipRect.top + mainClipRect.height + 8 &&
          rect.right > mainClipRect.left &&
          rect.left < mainClipRect.left + mainClipRect.width;

        const entry: SnowSurface = {
          el,
          left: rect.left,
          right: rect.right,
          top: rect.top,
          bottom: rect.bottom,
          width: rect.width,
          inset,
          step: usableWidth / bucketCount,
          visible,
          buckets,
        };
        surfaceMap.set(el, entry);
        nextList.push(entry);
      });

      for (const el of Array.from(surfaceMap.keys())) {
        if (!seen.has(el)) surfaceMap.delete(el);
      }
      cachedSurfaces = nextList;
      surfacesNeedRectSync = false;
    };

    const scheduleSurfaceRefresh = () => {
      if (paused || document.hidden || refreshTimer !== null) return;
      refreshTimer = window.setTimeout(refreshSurfaces, 180);
    };

    if (!paused) {
      refreshSurfaces();
    }

    let lastW = window.innerWidth;
    let lastH = window.innerHeight;
    const resizeObserver = new ResizeObserver(() => {
      if (paused || document.hidden) return;
      if (window.innerWidth !== lastW || window.innerHeight !== lastH) {
        lastW = window.innerWidth;
        lastH = window.innerHeight;
        resizeCanvas();
      }
      scheduleSurfaceRefresh();
    });
    resizeObserver.observe(document.body);

    const mutationObserver = new MutationObserver(() => {
      if (paused || document.hidden) return;
      scheduleSurfaceRefresh();
    });
    const rootEl = document.getElementById('root');
    if (rootEl) {
      mutationObserver.observe(rootEl, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: ['hidden', 'class', 'style', 'aria-expanded'],
      });
    }

    const onScroll = (e: Event) => {
      if (paused || document.hidden) return;
      // Sync card rects on the very next animation frame — zero 60ms delay, zero teleportation!
      surfacesNeedRectSync = true;
      const target = e.target;
      if (target instanceof Element) {
        const prevTop = scrollTopStore.get(target);
        const curTop = target.scrollTop;
        scrollTopStore.set(target, curTop);
        if (prevTop !== undefined) {
          const dy = curTop - prevTop;
          if (Math.abs(dy) > 0 && Math.abs(dy) < vh) {
            // Keep brushed snow puffs traveling smoothly with the scrolled content
            for (let i = 0; i < puffs.length; i += 1) {
              puffs[i].y -= dy;
            }
          }
        }
      }
    };
    const onResize = () => {
      if (paused || document.hidden) return;
      resizeCanvas();
      surfacesNeedRectSync = true;
      scheduleSurfaceRefresh();
    };
    const onFocus = () => {
      windowFocused = true;
    };
    const onBlur = () => {
      windowFocused = false;
    };
    window.addEventListener('scroll', onScroll, { passive: true, capture: true });
    window.addEventListener('resize', onResize, { passive: true });
    window.addEventListener('focus', onFocus, { passive: true });
    window.addEventListener('blur', onBlur, { passive: true });

    const pointer = {
      x: -9999,
      y: -9999,
      prevX: -9999,
      prevY: -9999,
      vx: 0,
      vy: 0,
      active: false,
      down: false,
    };
    const onPointerMove = (e: PointerEvent) => {
      if (pointer.active) {
        pointer.prevX = pointer.x;
        pointer.prevY = pointer.y;
        pointer.vx = e.clientX - pointer.x;
        pointer.vy = e.clientY - pointer.y;
      } else {
        pointer.prevX = e.clientX;
        pointer.prevY = e.clientY;
      }
      pointer.x = e.clientX;
      pointer.y = e.clientY;
      pointer.active = true;
    };
    const onPointerDown = (e: PointerEvent) => {
      pointer.down = e.button === 0;
      pointer.prevX = e.clientX;
      pointer.prevY = e.clientY;
      pointer.x = e.clientX;
      pointer.y = e.clientY;
      pointer.active = true;
    };
    const onPointerUp = () => {
      pointer.down = false;
    };
    const onPointerLeave = () => {
      pointer.active = false;
      pointer.down = false;
      pointer.x = -9999;
      pointer.y = -9999;
      pointer.prevX = -9999;
      pointer.prevY = -9999;
    };
    window.addEventListener('pointermove', onPointerMove, { passive: true });
    window.addEventListener('pointerdown', onPointerDown, { passive: true });
    window.addEventListener('pointerup', onPointerUp, { passive: true });
    window.addEventListener('pointerleave', onPointerLeave, { passive: true });

    const snowSprites = effectMode === 'snow' ? createSnowSprites(isLight) : null;

    // Mode-specific particle pools
    const flakes: SnowFlake[] = [];
    const puffs: SnowPuff[] = [];
    const drops: RainDrop[] = [];
    const ripples: RainRipple[] = [];
    const splashDrops: RainSplashDrop[] = [];
    const motes: StarlightMote[] = [];
    const nodes: TelemetryNode[] = [];

    const spawnFlake = (randomY: boolean): SnowFlake => {
      const roll = Math.random();
      const layer = roll < 0.38 ? 0 : roll < 0.76 ? 1 : 2;
      const sprite: 0 | 1 | 2 =
        layer === 0 ? 0 : layer === 1 ? (Math.random() < 0.55 ? 1 : 0) : Math.random() < 0.68 ? 2 : 1;
      return {
        x: Math.random() * vw,
        y: randomY ? Math.random() * vh : -16 - Math.random() * 44,
        r:
          layer === 0
            ? 2.2 + Math.random() * 1.4
            : layer === 1
              ? 3.8 + Math.random() * 2.1
              : 6.2 + Math.random() * 3.2,
        vy:
          layer === 0
            ? 18 + Math.random() * 12
            : layer === 1
              ? 34 + Math.random() * 18
              : 52 + Math.random() * 24,
        vx: -8 + Math.random() * 16,
        gustVx: 0,
        gustVy: 0,
        phase: Math.random() * Math.PI * 2,
        angle: Math.random() * Math.PI * 2,
        spin: (Math.random() - 0.5) * (layer === 2 ? 1.15 : 0.75),
        twinkleSpeed: 1.2 + Math.random() * 1.8,
        layer,
        sprite,
        alpha: layer === 0 ? 0.34 : layer === 1 ? 0.64 : 0.88,
      };
    };

    const spawnRainDrop = (randomY: boolean): RainDrop => {
      const roll = Math.random();
      const layer = roll < 0.38 ? 0 : roll < 0.76 ? 1 : 2;
      return {
        x: Math.random() * (vw + 200),
        y: randomY ? Math.random() * vh : -26 - Math.random() * 70,
        len: layer === 0 ? 11 + Math.random() * 5 : layer === 1 ? 18 + Math.random() * 7 : 26 + Math.random() * 10,
        speed: layer === 0 ? 440 + Math.random() * 110 : layer === 1 ? 640 + Math.random() * 150 : 860 + Math.random() * 180,
        alpha: layer === 0 ? 0.14 : layer === 1 ? 0.25 : 0.38,
        layer,
        accented: Math.random() < 0.28,
      };
    };

    if (effectMode === 'snow') {
      const count = Math.min(136, Math.max(72, Math.floor((vw * vh) / 9600)));
      for (let i = 0; i < count; i += 1) flakes.push(spawnFlake(true));
    } else if (effectMode === 'rain') {
      const count = Math.min(132, Math.max(68, Math.floor(vw / 10.5)));
      for (let i = 0; i < count; i += 1) drops.push(spawnRainDrop(true));
    } else if (effectMode === 'ambient') {
      const count = Math.min(72, Math.max(40, Math.floor((vw * vh) / 20000)));
      for (let i = 0; i < count; i += 1) {
        motes.push({
          x: Math.random() * vw,
          y: Math.random() * vh,
          vx: (Math.random() - 0.5) * 8,
          vy: -4 - Math.random() * 9,
          size: Math.random() < 0.36 ? 2 : 1,
          baseAlpha: 0.16 + Math.random() * 0.18,
          phase: Math.random() * Math.PI * 2,
          twinkleSpeed: 0.8 + Math.random() * 1.4,
          tinted: Math.random() < 0.38,
          glint: Math.random() < 0.22,
        });
      }
    } else if (effectMode === 'telemetry') {
      const count = 28;
      for (let i = 0; i < count; i += 1) {
        nodes.push({
          x: Math.random() * vw,
          y: Math.random() * vh,
          vx: (Math.random() - 0.5) * 17,
          vy: (Math.random() - 0.5) * 17,
        });
      }
    }

    let rafId: number | null = null;
    let lastTs = performance.now();
    let elapsed = 0;

    const depositSnow = (surf: SnowSurface, x: number, amount: number) => {
      const startX = surf.left + surf.inset;
      const idx = Math.floor((x - startX) / surf.step);
      const len = surf.buckets.length;
      if (idx < 0 || idx >= len) return;

      for (let d = -2; d <= 2; d += 1) {
        const j = idx + d;
        if (j < 0 || j >= len) continue;
        const weight = d === 0 ? 1 : Math.abs(d) === 1 ? 0.64 : 0.28;
        const u = (j + 0.5) / len;
        const edgeEnvelope = Math.pow(Math.sin(Math.PI * u), 0.55);
        const cap = MAX_DRIFT * edgeEnvelope;
        surf.buckets[j] = Math.min(cap, surf.buckets[j] + amount * weight);
      }
    };

    const drawSnow = (dt: number) => {
      const wind = Math.sin(elapsed * 0.32) * 16 + Math.cos(elapsed * 0.15) * 8;
      const pointerSpeed = Math.hypot(pointer.vx, pointer.vy);
      let clearedThisFrame = 0;

      // 1. Tactile mouse snow clearing along visible snowdrifts (interpolated for fast strokes)
      if (pointer.active && (pointerSpeed > 0.25 || pointer.down)) {
        const brushPx = pointer.down ? 72 : 40;
        const steps = pointerSpeed > 18 ? 3 : 1;
        for (let surfIdx = 0; surfIdx < cachedSurfaces.length; surfIdx += 1) {
          const surf = cachedSurfaces[surfIdx];
          if (!surf.visible) continue;
          const startX = surf.left + surf.inset;
          const endX = surf.right - surf.inset;
          const radiusBuckets = Math.max(4, Math.ceil(brushPx / surf.step));

          for (let st = 0; st < steps; st += 1) {
            const frac = steps === 1 ? 1 : (st + 1) / steps;
            const px = pointer.prevX + (pointer.x - pointer.prevX) * frac;
            const py = pointer.prevY + (pointer.y - pointer.prevY) * frac;

            if (py < surf.top - MAX_DRIFT - 28 || py > surf.top + 22) continue;
            if (px < startX - brushPx || px > endX + brushPx) continue;

            const centerIdx = Math.floor((px - startX) / surf.step);
            const lo = Math.max(0, centerIdx - radiusBuckets);
            const hi = Math.min(surf.buckets.length - 1, centerIdx + radiusBuckets);

            for (let j = lo; j <= hi; j += 1) {
              const h = surf.buckets[j];
              if (h <= 0.1) continue;
              const normDist = Math.abs(j - centerIdx) / (radiusBuckets + 0.5);
              if (normDist >= 1) continue;
              const falloff = 1 - normDist * normDist;
              const clearFrac = pointer.down
                ? Math.min(1, falloff * 1.15)
                : Math.min(1, falloff * (0.68 + Math.min(0.32, pointerSpeed * 0.032)));
              const carved = h * clearFrac;
              const nextH = h - carved;
              surf.buckets[j] = nextH < 0.35 ? 0 : nextH;
              clearedThisFrame += carved;

              if (carved > 0.25 && puffs.length < 180 && Math.random() < 0.62) {
                const bx = startX + (j + 0.5) * surf.step;
                const dirX = pointer.vx !== 0 ? pointer.vx * 0.35 : (Math.random() - 0.5) * 40;
                puffs.push({
                  x: bx,
                  y: surf.top - h * (0.4 + Math.random() * 0.5),
                  vx: Math.max(-180, Math.min(180, dirX + (Math.random() - 0.5) * 72)),
                  vy: -34 - Math.random() * 68 + Math.min(20, pointer.vy * 0.2),
                  r: 1.3 + Math.random() * 2.2,
                  life: 0,
                  maxLife: 0.48 + Math.random() * 0.46,
                  sparkle: Math.random() < 0.32,
                });
              }
            }
          }
        }
      }

      // 2. Pillowy multi-layer snowdrifts clipped strictly to <main> viewport (zero scroll bleed/teleport)
      ctx.save();
      ctx.beginPath();
      ctx.rect(mainClipRect.left, mainClipRect.top, mainClipRect.width, mainClipRect.height);
      ctx.clip();

      for (let s = 0; s < cachedSurfaces.length; s += 1) {
        const surf = cachedSurfaces[s];
        const b = surf.buckets;
        const len = b.length;
        let hasSnow = false;

        for (let i = 0; i < len; i += 1) {
          if (b[i] > 0) {
            b[i] = Math.max(0, b[i] - dt * 0.018);
            if (b[i] > 0.14) hasSnow = true;
          }
        }
        if (!hasSnow || !surf.visible) continue;

        for (let i = 1; i < len - 1; i += 1) {
          const avg = (b[i - 1] + b[i] * 2 + b[i + 1]) * 0.25;
          b[i] += (avg - b[i]) * Math.min(1, dt * 3.2);
        }

        const startX = surf.left + surf.inset;
        const endX = surf.right - surf.inset;

        // Smooth midpoint quadratic curve for pillowy snowdrift crest
        ctx.beginPath();
        ctx.moveTo(startX, surf.top + 0.8);
        let prevX = startX;
        let prevY = surf.top + 0.8;
        for (let i = 0; i < len; i += 1) {
          const x = startX + (i + 0.5) * surf.step;
          const u = (i + 0.5) / len;
          const taper = Math.pow(Math.sin(Math.PI * u), 0.52);
          const y = surf.top - b[i] * taper;
          const midX = (prevX + x) * 0.5;
          const midY = (prevY + y) * 0.5;
          ctx.quadraticCurveTo(prevX, prevY, midX, midY);
          prevX = x;
          prevY = y;
        }
        ctx.quadraticCurveTo(prevX, prevY, endX, surf.top + 0.8);
        ctx.closePath();

        // Subtle seating shadow along the card top edge
        ctx.save();
        ctx.strokeStyle = isLight ? 'rgba(92, 122, 160, 0.22)' : 'rgba(6, 12, 22, 0.36)';
        ctx.lineWidth = 1.6;
        ctx.stroke();
        ctx.restore();

        const grad = ctx.createLinearGradient(0, surf.top - MAX_DRIFT, 0, surf.top + 1.5);
        if (isLight) {
          grad.addColorStop(0, 'rgba(232, 241, 252, 0.96)');
          grad.addColorStop(0.55, 'rgba(206, 222, 242, 0.9)');
          grad.addColorStop(1, 'rgba(176, 198, 226, 0.82)');
        } else {
          grad.addColorStop(0, 'rgba(250, 253, 255, 0.97)');
          grad.addColorStop(0.55, 'rgba(224, 236, 252, 0.88)');
          grad.addColorStop(1, 'rgba(182, 206, 236, 0.72)');
        }
        ctx.fillStyle = grad;
        ctx.fill();

        // Crisp frost rim highlight along drift crest
        ctx.strokeStyle = isLight ? 'rgba(138, 168, 204, 0.45)' : 'rgba(255, 255, 255, 0.55)';
        ctx.lineWidth = 0.85;
        ctx.stroke();

        // Subtle ice crystal glints sparkling along taller drift crests
        for (let i = 4; i < len - 4; i += 11) {
          if (b[i] < 3.2) continue;
          const glint = Math.sin(elapsed * 2.4 + i * 1.7 + s * 3.1);
          if (glint <= 0.86) continue;
          const gx = startX + (i + 0.5) * surf.step;
          const u = (i + 0.5) / len;
          const gy = surf.top - b[i] * Math.pow(Math.sin(Math.PI * u), 0.52) + 1.2;
          const a = (glint - 0.86) * 5.2;
          ctx.fillStyle = isLight ? `rgba(120, 158, 206, ${a})` : `rgba(255, 255, 255, ${a})`;
          ctx.fillRect(gx - 2, gy, 5, 1);
          ctx.fillRect(gx, gy - 2, 1, 5);
        }
      }
      ctx.restore();

      // 3. Layered crystalline & bokeh snowflakes with aerodynamic mouse parting
      const airRadius = pointer.down ? 140 : 96;
      const airRadius2 = airRadius * airRadius;

      for (let i = 0; i < flakes.length; i += 1) {
        const f = flakes[i];
        const prevY = f.y;

        // Aerodynamic cursor push + swirl in mid-air
        if (pointer.active) {
          const dx = f.x - pointer.x;
          const dy = f.y - pointer.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < airRadius2 && d2 > 4) {
            const dist = Math.sqrt(d2);
            const falloff = 1 - dist / airRadius;
            const depthWeight = 0.45 + f.layer * 0.35;
            const push = (pointer.down ? 340 : 190 + Math.min(220, pointerSpeed * 10)) * falloff * depthWeight;
            f.gustVx += ((dx / dist) * push + pointer.vx * 10 * falloff) * dt;
            f.gustVy += ((dy / dist) * push * 0.65 + pointer.vy * 6 * falloff) * dt;
          }
        }

        // Decay cursor wake smoothly
        const decay = Math.max(0, 1 - dt * 2.8);
        f.gustVx *= decay;
        f.gustVy *= decay;

        f.y += (f.vy + f.gustVy) * dt;
        const sway = Math.sin(elapsed * (0.95 + f.layer * 0.25) + f.phase) * (9 + f.layer * 5);
        f.x += (f.vx + wind * (0.35 + f.layer * 0.32) + sway + f.gustVx) * dt;
        f.angle += f.spin * dt;

        if (f.x < -20) f.x = vw + 20;
        if (f.x > vw + 20) f.x = -20;

        let landed = false;
        for (let s = 0; s < cachedSurfaces.length; s += 1) {
          const surf = cachedSurfaces[s];
          if (!surf.visible) continue;
          if (
            prevY <= surf.top + 2 &&
            f.y >= surf.top - 1 &&
            f.x >= surf.left + surf.inset &&
            f.x <= surf.right - surf.inset
          ) {
            depositSnow(surf, f.x, 0.7 + f.layer * 0.46);
            landed = true;
            break;
          }
        }

        if (landed || f.y > vh + 22) {
          flakes[i] = spawnFlake(false);
          continue;
        }

        const shimmer = 0.8 + 0.2 * Math.sin(elapsed * f.twinkleSpeed + f.phase);
        const drawAlpha = Math.min(0.96, f.alpha * shimmer);

        if (snowSprites) {
          const img = snowSprites[f.sprite];
          const size = f.r * 2.2;
          ctx.save();
          ctx.globalAlpha = drawAlpha;
          ctx.translate(f.x, f.y);
          if (f.sprite !== 0) {
            ctx.rotate(f.angle);
          }
          ctx.drawImage(img, -size * 0.5, -size * 0.5, size, size);
          ctx.restore();
        }
      }

      // 4. Sparkling snow puffs scattered by mouse clearing
      for (let i = puffs.length - 1; i >= 0; i -= 1) {
        const p = puffs[i];
        p.life += dt;
        if (p.life >= p.maxLife) {
          puffs.splice(i, 1);
          continue;
        }
        p.vx *= Math.max(0, 1 - dt * 1.9);
        p.vy += 135 * dt;
        p.x += p.vx * dt;
        p.y += p.vy * dt;
        const tLife = 1 - p.life / p.maxLife;
        const alpha = tLife * tLife * 0.88;
        ctx.fillStyle = isLight
          ? `rgba(116, 150, 194, ${alpha})`
          : `rgba(244, 249, 255, ${alpha})`;
        const pr = p.r * (0.55 + 0.45 * tLife);
        ctx.beginPath();
        ctx.arc(p.x, p.y, pr, 0, Math.PI * 2);
        ctx.fill();
        if (p.sparkle && tLife > 0.35) {
          ctx.fillStyle = isLight
            ? `rgba(130, 168, 214, ${alpha * 0.7})`
            : `rgba(255, 255, 255, ${alpha * 0.85})`;
          ctx.fillRect(p.x - pr * 1.4, p.y - 0.5, pr * 2.8, 1);
          ctx.fillRect(p.x - 0.5, p.y - pr * 1.4, 1, pr * 2.8);
        }
      }

      // Subtle tactile frost swirl ring ONLY while actively wiping snow off a card
      if (clearedThisFrame > 0.4 && pointer.active) {
        const ringR = pointer.down ? 30 : 20;
        ctx.strokeStyle = isLight ? 'rgba(116, 150, 194, 0.22)' : 'rgba(232, 244, 255, 0.2)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(pointer.x, pointer.y, ringR, 0, Math.PI * 2);
        ctx.stroke();
      }
    };

    const drawRain = (dt: number) => {
      const slantX = -0.22;
      ctx.lineCap = 'round';

      for (let i = 0; i < drops.length; i += 1) {
        const d = drops[i];
        const prevY = d.y;
        d.y += d.speed * dt;
        d.x += d.speed * slantX * dt;

        let hit = false;
        for (let s = 0; s < cachedSurfaces.length; s += 1) {
          const surf = cachedSurfaces[s];
          if (!surf.visible) continue;
          if (
            prevY <= surf.top &&
            d.y >= surf.top &&
            d.x >= surf.left + surf.inset &&
            d.x <= surf.right - surf.inset
          ) {
            if (ripples.length < 56) {
              ripples.push({
                x: d.x,
                y: surf.top,
                r: 1,
                maxR: 7 + d.layer * 4.5,
                alpha: 0.32 + d.layer * 0.1,
                accented: d.accented,
              });
            }
            // Spawn tiny bounce droplets for mid & foreground impacts
            if (d.layer >= 1 && splashDrops.length < 64) {
              const count = d.layer === 2 ? 2 : 1;
              for (let k = 0; k < count; k += 1) {
                splashDrops.push({
                  x: d.x,
                  y: surf.top - 0.5,
                  vx: (Math.random() - 0.5) * 76,
                  vy: -(46 + Math.random() * 54),
                  r: 0.8 + Math.random() * 0.65,
                  life: 0,
                  maxLife: 0.24 + Math.random() * 0.18,
                  accented: d.accented,
                });
              }
            }
            hit = true;
            break;
          }
        }

        if (hit || d.y > vh + 24) {
          drops[i] = spawnRainDrop(false);
          continue;
        }

        const tailX = d.x - d.len * slantX;
        const tailY = d.y - d.len;
        const rgb = d.accented ? rainAccentRgb : slateRgb;

        if (d.layer === 2) {
          // Luminous gradient streak for foreground drops
          const grad = ctx.createLinearGradient(tailX, tailY, d.x, d.y);
          grad.addColorStop(0, `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, 0)`);
          grad.addColorStop(0.65, `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${d.alpha * 0.65})`);
          grad.addColorStop(1, `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${d.alpha})`);
          ctx.strokeStyle = grad;
          ctx.lineWidth = 1.25;
        } else {
          ctx.strokeStyle = `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${d.alpha})`;
          ctx.lineWidth = d.layer === 1 ? 0.95 : 0.7;
        }
        ctx.beginPath();
        ctx.moveTo(tailX, tailY);
        ctx.lineTo(d.x, d.y);
        ctx.stroke();
      }

      // Elliptical splash ripples on card tops
      for (let i = ripples.length - 1; i >= 0; i -= 1) {
        const rp = ripples[i];
        rp.r += 36 * dt;
        rp.alpha -= 1.25 * dt;
        if (rp.alpha <= 0 || rp.r >= rp.maxR) {
          ripples.splice(i, 1);
          continue;
        }
        const rgb = rp.accented ? rainAccentRgb : slateRgb;
        ctx.strokeStyle = `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${rp.alpha})`;
        ctx.lineWidth = 0.9;
        ctx.beginPath();
        ctx.ellipse(rp.x, rp.y, rp.r, rp.r * 0.28, 0, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Tiny bounce droplets
      for (let i = splashDrops.length - 1; i >= 0; i -= 1) {
        const sd = splashDrops[i];
        sd.life += dt;
        if (sd.life >= sd.maxLife) {
          splashDrops.splice(i, 1);
          continue;
        }
        sd.vy += 290 * dt;
        sd.x += sd.vx * dt;
        sd.y += sd.vy * dt;
        const alpha = (1 - sd.life / sd.maxLife) * (isLight ? 0.55 : 0.65);
        const rgb = sd.accented ? rainAccentRgb : slateRgb;
        ctx.fillStyle = `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${alpha})`;
        ctx.beginPath();
        ctx.arc(sd.x, sd.y, sd.r, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    const drawAmbient = (dt: number) => {
      // 1. Slow-drifting volumetric radial light washes synced to --accent (0.10-0.16 opacity)
      const baseScale = Math.max(vw, vh);
      const peakScale = isLight ? 0.8 : 1;
      const orbs: Array<{
        x: number;
        y: number;
        r: number;
        rgb: [number, number, number];
        peak: number;
      }> = [
        {
          x: vw * (0.56 + 0.17 * Math.sin(elapsed * 0.11)),
          y: vh * (0.28 + 0.14 * Math.cos(elapsed * 0.085)),
          r: baseScale * 0.44,
          rgb: accRgb,
          peak: 0.155 * peakScale,
        },
        {
          x: vw * (0.3 + 0.16 * Math.cos(elapsed * 0.09 + 1.4)),
          y: vh * (0.72 + 0.13 * Math.sin(elapsed * 0.075 + 0.6)),
          r: baseScale * 0.4,
          rgb: washOrb2Rgb,
          peak: 0.125 * peakScale,
        },
        {
          x: vw * (0.78 + 0.12 * Math.sin(elapsed * 0.07 + 2.8)),
          y: vh * (0.64 + 0.16 * Math.cos(elapsed * 0.1 + 1.1)),
          r: baseScale * 0.34,
          rgb: washOrb3Rgb,
          peak: 0.105 * peakScale,
        },
      ];

      for (let i = 0; i < orbs.length; i += 1) {
        const orb = orbs[i];
        const grad = ctx.createRadialGradient(orb.x, orb.y, 0, orb.x, orb.y, orb.r);
        grad.addColorStop(0, `rgba(${orb.rgb[0]}, ${orb.rgb[1]}, ${orb.rgb[2]}, ${orb.peak})`);
        grad.addColorStop(0.42, `rgba(${orb.rgb[0]}, ${orb.rgb[1]}, ${orb.rgb[2]}, ${orb.peak * 0.48})`);
        grad.addColorStop(0.76, `rgba(${orb.rgb[0]}, ${orb.rgb[1]}, ${orb.rgb[2]}, ${orb.peak * 0.12})`);
        grad.addColorStop(1, `rgba(${orb.rgb[0]}, ${orb.rgb[1]}, ${orb.rgb[2]}, 0)`);
        ctx.fillStyle = grad;
        ctx.fillRect(0, 0, vw, vh);
      }

      // 2. Gently drifting crisp starlight motes
      for (let i = 0; i < motes.length; i += 1) {
        const m = motes[i];
        m.x += (m.vx + Math.sin(elapsed * 0.42 + m.phase) * 4.5) * dt;
        m.y += m.vy * dt;

        if (m.x < -6) m.x = vw + 6;
        else if (m.x > vw + 6) m.x = -6;
        if (m.y < -6) {
          m.y = vh + 6;
          m.x = Math.random() * vw;
        }

        const twinkle = 0.68 + 0.32 * Math.sin(elapsed * m.twinkleSpeed + m.phase);
        let boost = 0;
        if (pointer.active) {
          const pd = Math.hypot(m.x - pointer.x, m.y - pointer.y);
          if (pd < 150) boost = (1 - pd / 150) * 0.22;
        }
        const alpha = Math.min(0.45, m.baseAlpha * twinkle * (isLight ? 0.85 : 1) + boost);
        const rgb = m.tinted ? accRgb : inkRgb;
        const rx = Math.round(m.x);
        const ry = Math.round(m.y);

        ctx.fillStyle = `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${alpha})`;
        ctx.fillRect(rx, ry, m.size, m.size);

        if (m.glint && twinkle > 0.78) {
          const glintAlpha = alpha * 0.42;
          ctx.fillStyle = `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${glintAlpha})`;
          ctx.fillRect(rx - 2, ry, m.size + 4, 1);
          ctx.fillRect(rx, ry - 2, 1, m.size + 4);
        }
      }
    };

    const drawTelemetry = (dt: number) => {
      const radarCx = vw > 720 ? 228 + (vw - 228) * 0.5 : vw * 0.5;
      const radarCy = vh * 0.5;
      const radarRadius = Math.min(Math.max(vw - 228, 320), vh) * 0.48;
      const sweepAngle = (elapsed * 0.34) % (Math.PI * 2);
      const trailArc = 0.88; // ~50 degrees soft trailing beam

      // 1. Slow subtle orbital radar rings + trailing sweep beam synced to --accent
      const ringAlphas = isLight ? [0.065, 0.05, 0.038] : [0.065, 0.048, 0.035];
      const ringScales = [0.42, 0.72, 1.0];
      ctx.lineWidth = 1;
      for (let i = 0; i < ringScales.length; i += 1) {
        ctx.strokeStyle = `rgba(${accR}, ${accG}, ${accB}, ${ringAlphas[i]})`;
        ctx.beginPath();
        ctx.arc(radarCx, radarCy, radarRadius * ringScales[i], 0, Math.PI * 2);
        ctx.stroke();
      }

      // Feathered trailing radar wedge (10 smooth alpha slices)
      const slices = 10;
      const sliceStep = trailArc / slices;
      for (let s = 0; s < slices; s += 1) {
        const start = sweepAngle - (s + 1) * sliceStep;
        const end = sweepAngle - s * sliceStep;
        const progress = 1 - s / slices;
        const sliceAlpha = progress * progress * (isLight ? 0.045 : 0.055);
        ctx.fillStyle = `rgba(${accR}, ${accG}, ${accB}, ${sliceAlpha})`;
        ctx.beginPath();
        ctx.moveTo(radarCx, radarCy);
        ctx.arc(radarCx, radarCy, radarRadius, start, end);
        ctx.closePath();
        ctx.fill();
      }

      // Crisp leading orbital radar vector
      const leadX = radarCx + Math.cos(sweepAngle) * radarRadius;
      const leadY = radarCy + Math.sin(sweepAngle) * radarRadius;
      const leadGrad = ctx.createLinearGradient(radarCx, radarCy, leadX, leadY);
      leadGrad.addColorStop(0, `rgba(${accR}, ${accG}, ${accB}, 0.02)`);
      leadGrad.addColorStop(0.7, `rgba(${accR}, ${accG}, ${accB}, ${isLight ? 0.14 : 0.18})`);
      leadGrad.addColorStop(1, `rgba(${accR}, ${accG}, ${accB}, ${isLight ? 0.24 : 0.3})`);
      ctx.strokeStyle = leadGrad;
      ctx.lineWidth = 1.1;
      ctx.beginPath();
      ctx.moveTo(radarCx, radarCy);
      ctx.lineTo(leadX, leadY);
      ctx.stroke();

      // 2. Live glowing cursor proximity halo + precision reticle
      if (pointer.active) {
        const haloRadius = 150;
        const haloGrad = ctx.createRadialGradient(
          pointer.x,
          pointer.y,
          0,
          pointer.x,
          pointer.y,
          haloRadius,
        );
        haloGrad.addColorStop(0, `rgba(${accR}, ${accG}, ${accB}, ${isLight ? 0.1 : 0.13})`);
        haloGrad.addColorStop(0.5, `rgba(${accR}, ${accG}, ${accB}, ${isLight ? 0.04 : 0.055})`);
        haloGrad.addColorStop(1, `rgba(${accR}, ${accG}, ${accB}, 0)`);
        ctx.fillStyle = haloGrad;
        ctx.beginPath();
        ctx.arc(pointer.x, pointer.y, haloRadius, 0, Math.PI * 2);
        ctx.fill();

        // Subtle crisp cursor reticle ticks
        ctx.strokeStyle = `rgba(${accR}, ${accG}, ${accB}, ${isLight ? 0.26 : 0.32})`;
        ctx.lineWidth = 1;
        const rx = Math.round(pointer.x) + 0.5;
        const ry = Math.round(pointer.y) + 0.5;
        ctx.beginPath();
        ctx.moveTo(rx - 10, ry);
        ctx.lineTo(rx - 4, ry);
        ctx.moveTo(rx + 4, ry);
        ctx.lineTo(rx + 10, ry);
        ctx.moveTo(rx, ry - 10);
        ctx.lineTo(rx, ry - 4);
        ctx.moveTo(rx, ry + 4);
        ctx.lineTo(rx, ry + 10);
        ctx.stroke();
      }

      // 3. Precision dot-matrix grid with cursor proximity & radar illumination
      const spacing = 44;
      const baseDotAlpha = isLight ? 0.085 : 0.078;
      let colIdx = 0;
      for (let gx = spacing / 2; gx < vw; gx += spacing) {
        let rowIdx = 0;
        for (let gy = spacing / 2; gy < vh; gy += spacing) {
          let a = baseDotAlpha;
          let size = 1;

          // Radar sweep ping illumination
          const rdx = gx - radarCx;
          const rdy = gy - radarCy;
          const rDist = Math.hypot(rdx, rdy);
          if (rDist <= radarRadius) {
            const ang = Math.atan2(rdy, rdx);
            const delta = angleDiffPositive(ang, sweepAngle);
            if (delta < trailArc) {
              const beam = 1 - delta / trailArc;
              a += beam * beam * 0.16;
            }
          }

          if (pointer.active) {
            const dist = Math.hypot(gx - pointer.x, gy - pointer.y);
            if (dist < 155) {
              const boost = 1 - dist / 155;
              a += boost * 0.32;
              size = boost > 0.42 ? 2 : 1;
            }
          }

          ctx.fillStyle = `rgba(${accR}, ${accG}, ${accB}, ${Math.min(0.65, a)})`;
          ctx.fillRect(Math.round(gx - size / 2), Math.round(gy - size / 2), size, size);

          // Crisp micro-crosshair every 4th intersection
          if (colIdx % 4 === 1 && rowIdx % 4 === 1) {
            const crossAlpha = Math.min(0.32, a * 0.72);
            ctx.fillStyle = `rgba(${accR}, ${accG}, ${accB}, ${crossAlpha})`;
            ctx.fillRect(Math.round(gx) - 3, Math.round(gy), 7, 1);
            ctx.fillRect(Math.round(gx), Math.round(gy) - 3, 1, 7);
          }

          rowIdx += 1;
        }
        colIdx += 1;
      }

      // 4. Connected constellation nodes with crisp vectors
      for (const n of nodes) {
        n.x += n.vx * dt;
        n.y += n.vy * dt;
        if (n.x < 0 || n.x > vw) n.vx *= -1;
        if (n.y < 0 || n.y > vh) n.vy *= -1;
      }

      ctx.lineWidth = 0.85;
      for (let i = 0; i < nodes.length; i += 1) {
        const a = nodes[i];
        const adx = a.x - radarCx;
        const ady = a.y - radarCy;
        const aRadarDist = Math.hypot(adx, ady);
        let radarBoost = 0;
        if (aRadarDist <= radarRadius) {
          const delta = angleDiffPositive(Math.atan2(ady, adx), sweepAngle);
          if (delta < trailArc) {
            const p = 1 - delta / trailArc;
            radarBoost = p * p * 0.35;
          }
        }

        for (let j = i + 1; j < nodes.length; j += 1) {
          const b = nodes[j];
          const dist = Math.hypot(a.x - b.x, a.y - b.y);
          if (dist < 148) {
            const alpha = (1 - dist / 148) * (0.16 + radarBoost * 0.3);
            ctx.strokeStyle = `rgba(${accR}, ${accG}, ${accB}, ${alpha})`;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }

        if (pointer.active) {
          const pd = Math.hypot(a.x - pointer.x, a.y - pointer.y);
          if (pd < 175) {
            const alpha = (1 - pd / 175) * 0.3;
            ctx.strokeStyle = `rgba(${accR}, ${accG}, ${accB}, ${alpha})`;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(pointer.x, pointer.y);
            ctx.stroke();
          }
        }

        const nodeAlpha = Math.min(0.85, 0.36 + radarBoost);
        ctx.fillStyle = `rgba(${accR}, ${accG}, ${accB}, ${nodeAlpha})`;
        ctx.fillRect(Math.round(a.x - 1.5), Math.round(a.y - 1.5), 3, 3);
      }
    };

    const tick = (now: number) => {
      if (paused || document.hidden) {
        rafId = null;
        return;
      }

      // Pace slow effects (ambient/telemetry) & unfocused snow/rain to ~30 FPS
      // (exact 2:1 divisor of 60Hz/120Hz -> zero judder, ~50% lower GPU/CPU load).
      const minFrameMs =
        effectMode === 'ambient' || effectMode === 'telemetry' || !windowFocused ? 31 : 0;
      const deltaMs = now - lastTs;
      if (minFrameMs > 0 && deltaMs < minFrameMs) {
        rafId = window.requestAnimationFrame(tick);
        return;
      }

      const dt = Math.min(0.05, Math.max(0.001, deltaMs / 1000));
      lastTs = now;
      elapsed += dt;

      if (surfacesNeedRectSync) {
        syncSurfaceRects();
      }

      ctx.clearRect(0, 0, vw, vh);

      if (effectMode === 'snow') drawSnow(dt);
      else if (effectMode === 'rain') drawRain(dt);
      else if (effectMode === 'ambient') drawAmbient(dt);
      else if (effectMode === 'telemetry') drawTelemetry(dt);

      pointer.prevX = pointer.x;
      pointer.prevY = pointer.y;
      pointer.vx *= 0.82;
      pointer.vy *= 0.82;

      rafId = window.requestAnimationFrame(tick);
    };

    const startLoop = () => {
      if (rafId !== null || paused || document.hidden) return;
      lastTs = performance.now();
      rafId = window.requestAnimationFrame(tick);
    };

    const applyPauseState = (nextPaused: boolean) => {
      paused = nextPaused;
      if (paused) {
        if (rafId !== null) {
          window.cancelAnimationFrame(rafId);
          rafId = null;
        }
        if (refreshTimer !== null) {
          window.clearTimeout(refreshTimer);
          refreshTimer = null;
        }
        shrinkCanvas();
      } else {
        resizeCanvas();
        scheduleSurfaceRefresh();
        startLoop();
      }
    };

    const onVisibilityChange = () => {
      applyPauseState(useZhubStore.getState().windowPaused || document.hidden);
    };
    const unsubStore = useZhubStore.subscribe((next, prev) => {
      if (next.windowPaused !== prev.windowPaused) {
        applyPauseState(next.windowPaused || document.hidden);
      }
    });
    document.addEventListener('visibilitychange', onVisibilityChange);
    startLoop();

    return () => {
      if (rafId !== null) window.cancelAnimationFrame(rafId);
      if (refreshTimer !== null) window.clearTimeout(refreshTimer);
      unsubStore();
      resizeObserver.disconnect();
      mutationObserver.disconnect();
      window.removeEventListener('scroll', onScroll, true);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('focus', onFocus);
      window.removeEventListener('blur', onBlur);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('pointerup', onPointerUp);
      window.removeEventListener('pointerleave', onPointerLeave);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [effectMode, accentHex, themeMode, detectedMode]);

  if (effectMode === 'off') return null;

  return (
    <canvas
      ref={canvasRef}
      className="pointer-events-none fixed inset-0 z-30"
      aria-hidden="true"
    />
  );
}
