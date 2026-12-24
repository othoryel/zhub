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

interface SnowBall {
  x: number;
  y: number;
  vx: number;
  r: number;
  angle: number;
  grounded: boolean;
}

interface Snowman {
  x: number;
  y: number;
  scale: number;
  spawnT: number;
  phase: number;
  tilt: number;
  vx: number;
  scarfPhase: number;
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
      dragInteractive: false,
      downX: -9999,
      downY: -9999,
      travelX: 0,
    };

    const isInteractiveTarget = (target: EventTarget | null): boolean => {
      if (!(target instanceof Element)) return false;
      return Boolean(
        target.closest(
          'button, a, input, textarea, select, label, [role="button"], [role="tab"], [role="switch"], [contenteditable="true"]',
        ),
      );
    };

    // Interactive snowballs & snowmen (snow mode)
    const SNOWMAN_THRESHOLD = 33;
    const snowballs: SnowBall[] = [];
    const snowmen: Snowman[] = [];
    let activeBall: SnowBall | null = null;
    let draggedSnowman: Snowman | null = null;
    let dragOffsetX = 0;

    let floorStep = 10;
    let floorBuckets = new Float32Array(Math.max(16, Math.ceil(vw / floorStep)));
    const resizeFloorDrift = () => {
      const nextCount = Math.max(16, Math.ceil(vw / floorStep));
      if (nextCount === floorBuckets.length) return;
      const next = new Float32Array(nextCount);
      for (let i = 0; i < nextCount; i += 1) {
        const srcIdx = Math.min(floorBuckets.length - 1, Math.floor((i / nextCount) * floorBuckets.length));
        next[i] = floorBuckets[srcIdx] ?? 0;
      }
      floorBuckets = next;
    };

    const spawnSnowBurst = (cx: number, cy: number, count: number, power = 1) => {
      for (let i = 0; i < count; i += 1) {
        if (puffs.length >= 220) break;
        const a = Math.random() * Math.PI * 2;
        const spd = (38 + Math.random() * 125) * power;
        puffs.push({
          x: cx + (Math.random() - 0.5) * 14,
          y: cy + (Math.random() - 0.5) * 14,
          vx: Math.cos(a) * spd,
          vy: Math.sin(a) * spd - 42 * power,
          r: 1.5 + Math.random() * 2.8,
          life: 0,
          maxLife: 0.55 + Math.random() * 0.55,
          sparkle: Math.random() < 0.55,
        });
      }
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

      if (effectMode === 'snow' && pointer.down && !pointer.dragInteractive) {
        const dx = pointer.x - pointer.prevX;
        pointer.travelX += Math.abs(dx);

        if (draggedSnowman) {
          const targetX = Math.max(46, Math.min(vw - 46, pointer.x - dragOffsetX));
          const moveDx = targetX - draggedSnowman.x;
          draggedSnowman.x = targetX;
          draggedSnowman.vx = moveDx * 14;
          draggedSnowman.tilt = Math.max(-0.28, Math.min(0.28, draggedSnowman.tilt + moveDx * 0.008));
          if (Math.abs(moveDx) > 2 && puffs.length < 200 && Math.random() < 0.45) {
            puffs.push({
              x: draggedSnowman.x + (Math.random() - 0.5) * 24,
              y: draggedSnowman.y - 4,
              vx: -moveDx * 4 + (Math.random() - 0.5) * 35,
              vy: -24 - Math.random() * 40,
              r: 1.3 + Math.random() * 1.9,
              life: 0,
              maxLife: 0.4 + Math.random() * 0.35,
              sparkle: Math.random() < 0.35,
            });
          }
          return;
        }

        if (!activeBall && pointer.travelX >= 8) {
          activeBall = {
            x: pointer.x,
            y: Math.min(vh - 10, pointer.y),
            vx: dx * 12,
            r: 8.5,
            angle: 0,
            grounded: false,
          };
          spawnSnowBurst(activeBall.x, activeBall.y, 7, 0.55);
        }

        if (activeBall) {
          activeBall.x = Math.max(activeBall.r + 6, Math.min(vw - activeBall.r - 6, pointer.x));
          activeBall.y = Math.max(activeBall.r + 6, Math.min(vh - activeBall.r - 2, pointer.y));
          activeBall.vx = dx * 18;
          const dist = Math.hypot(dx, pointer.y - pointer.prevY);
          if (Math.abs(dx) > 0.1) {
            activeBall.angle += dx / Math.max(8, activeBall.r);
          }

          // Gather snow faster when rolling horizontally or over floor/card drifts
          let driftBoost = 1;
          if (activeBall.y + activeBall.r >= vh - 26) {
            const idx = Math.floor(activeBall.x / floorStep);
            if (idx >= 0 && idx < floorBuckets.length && floorBuckets[idx] > 1) {
              floorBuckets[idx] = Math.max(0, floorBuckets[idx] - 0.45);
              driftBoost = 1.65;
            }
          }
          const grow = (Math.abs(dx) * 0.036 + dist * 0.008) * driftBoost;
          activeBall.r = Math.min(SNOWMAN_THRESHOLD + 2, activeBall.r + grow);

          if (Math.abs(dx) > 1.2 && puffs.length < 200 && Math.random() < 0.55) {
            puffs.push({
              x: activeBall.x - Math.sign(dx) * activeBall.r * 0.65,
              y: activeBall.y + activeBall.r * 0.72,
              vx: -dx * 2.4 + (Math.random() - 0.5) * 42,
              vy: -28 - Math.random() * 52,
              r: 1.3 + Math.random() * 2.1,
              life: 0,
              maxLife: 0.42 + Math.random() * 0.36,
              sparkle: activeBall.r > 24 || Math.random() < 0.3,
            });
          }

          // Giant snowball transforms into a Snowman!
          if (activeBall.r >= SNOWMAN_THRESHOLD) {
            const sx = Math.max(48, Math.min(vw - 48, activeBall.x));
            const sy = vh - 6;
            spawnSnowBurst(sx, Math.min(activeBall.y, sy - 40), 28, 1.15);
            snowmen.push({
              x: sx,
              y: sy,
              scale: 0.92 + Math.random() * 0.16,
              spawnT: 0,
              phase: Math.random() * Math.PI * 2,
              tilt: Math.max(-0.22, Math.min(0.22, dx * 0.012)),
              vx: 0,
              scarfPhase: Math.random() * Math.PI * 2,
            });
            if (snowmen.length > 3) {
              snowmen.shift();
            }
            activeBall = null;
            pointer.down = false;
          }
        }
      }
    };
    const onPointerDown = (e: PointerEvent) => {
      pointer.down = e.button === 0;
      pointer.dragInteractive = isInteractiveTarget(e.target);
      pointer.prevX = e.clientX;
      pointer.prevY = e.clientY;
      pointer.x = e.clientX;
      pointer.y = e.clientY;
      pointer.downX = e.clientX;
      pointer.downY = e.clientY;
      pointer.travelX = 0;
      pointer.active = true;

      if (effectMode === 'snow' && pointer.down && !pointer.dragInteractive) {
        // Check if grabbing an existing snowman first
        for (let i = snowmen.length - 1; i >= 0; i -= 1) {
          const sm = snowmen[i];
          const hitH = 112 * sm.scale;
          if (
            Math.abs(e.clientX - sm.x) <= 38 * sm.scale &&
            e.clientY <= sm.y + 8 &&
            e.clientY >= sm.y - hitH
          ) {
            draggedSnowman = sm;
            dragOffsetX = e.clientX - sm.x;
            return;
          }
        }
        // Check if grabbing an existing resting snowball to keep rolling it
        for (let i = snowballs.length - 1; i >= 0; i -= 1) {
          const b = snowballs[i];
          if (Math.hypot(e.clientX - b.x, e.clientY - b.y) <= Math.max(24, b.r + 10)) {
            activeBall = snowballs.splice(i, 1)[0];
            activeBall.grounded = false;
            return;
          }
        }
      }
    };
    const releaseSnowDrag = () => {
      if (activeBall) {
        activeBall.vx = Math.max(-420, Math.min(420, activeBall.vx));
        snowballs.push(activeBall);
        if (snowballs.length > 6) snowballs.shift();
        activeBall = null;
      }
      draggedSnowman = null;
    };
    const onPointerUp = () => {
      pointer.down = false;
      releaseSnowDrag();
    };
    const onPointerLeave = () => {
      pointer.active = false;
      pointer.down = false;
      releaseSnowDrag();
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

    const drawSnowBallVisual = (b: SnowBall, isActive: boolean) => {
      ctx.save();
      // Soft contact shadow
      ctx.fillStyle = isLight ? 'rgba(72, 102, 142, 0.18)' : 'rgba(4, 10, 20, 0.34)';
      ctx.beginPath();
      ctx.ellipse(b.x, b.y + b.r * 0.92, b.r * 0.88, Math.max(2.5, b.r * 0.24), 0, 0, Math.PI * 2);
      ctx.fill();

      // Subtle glowing aura when getting close to snowman size
      if (isActive && b.r >= 24) {
        const progress = Math.min(1, (b.r - 24) / (SNOWMAN_THRESHOLD - 24));
        const pulse = 0.65 + 0.35 * Math.sin(elapsed * 8);
        ctx.strokeStyle = `rgba(${accR}, ${accG}, ${accB}, ${(0.22 + progress * 0.45) * pulse})`;
        ctx.lineWidth = 1.6 + progress * 1.2;
        ctx.beginPath();
        ctx.arc(b.x, b.y, b.r + 4 + progress * 3, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Main 3D shaded snow sphere
      const grad = ctx.createRadialGradient(
        b.x - b.r * 0.32,
        b.y - b.r * 0.34,
        b.r * 0.1,
        b.x,
        b.y,
        b.r,
      );
      if (isLight) {
        grad.addColorStop(0, 'rgba(255, 255, 255, 0.99)');
        grad.addColorStop(0.62, 'rgba(226, 238, 252, 0.96)');
        grad.addColorStop(1, 'rgba(176, 198, 228, 0.94)');
      } else {
        grad.addColorStop(0, 'rgba(255, 255, 255, 0.99)');
        grad.addColorStop(0.62, 'rgba(228, 240, 255, 0.95)');
        grad.addColorStop(1, 'rgba(174, 202, 236, 0.9)');
      }
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(b.x, b.y, b.r, 0, Math.PI * 2);
      ctx.fill();

      // Rotating snow texture dimples so rolling motion is clearly visible
      ctx.save();
      ctx.beginPath();
      ctx.arc(b.x, b.y, b.r - 0.5, 0, Math.PI * 2);
      ctx.clip();
      ctx.translate(b.x, b.y);
      ctx.rotate(b.angle);
      ctx.fillStyle = isLight ? 'rgba(156, 184, 218, 0.32)' : 'rgba(150, 184, 226, 0.28)';
      const spots = [
        [0.42, -0.18, 0.17],
        [-0.35, 0.32, 0.15],
        [0.12, 0.48, 0.12],
        [-0.44, -0.34, 0.13],
      ];
      for (let k = 0; k < spots.length; k += 1) {
        const [sx, sy, sr] = spots[k];
        ctx.beginPath();
        ctx.arc(sx * b.r, sy * b.r, Math.max(1.2, sr * b.r), 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();

      // Crisp frost rim
      ctx.strokeStyle = isLight ? 'rgba(136, 168, 206, 0.55)' : 'rgba(255, 255, 255, 0.6)';
      ctx.lineWidth = 0.9;
      ctx.beginPath();
      ctx.arc(b.x, b.y, b.r, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    };

    const drawSnowmanVisual = (sm: Snowman) => {
      const pop = sm.spawnT < 1 ? 1 + Math.sin(sm.spawnT * Math.PI) * 0.18 : 1;
      const s = sm.scale * Math.min(1, sm.spawnT * 1.4) * pop;
      if (s <= 0.02) return;

      const sway = Math.sin(elapsed * 1.7 + sm.phase) * 0.038 + sm.tilt;
      const rBot = 26 * s;
      const rMid = 19 * s;
      const rHead = 13.5 * s;

      ctx.save();
      // Ground shadow
      ctx.fillStyle = isLight ? 'rgba(72, 102, 142, 0.22)' : 'rgba(4, 10, 20, 0.42)';
      ctx.beginPath();
      ctx.ellipse(sm.x, sm.y + 1, rBot * 1.12, 6 * s, 0, 0, Math.PI * 2);
      ctx.fill();

      ctx.translate(sm.x, sm.y);
      ctx.rotate(sway);

      const drawSphere = (cx: number, cy: number, r: number) => {
        const g = ctx.createRadialGradient(cx - r * 0.3, cy - r * 0.32, r * 0.1, cx, cy, r);
        g.addColorStop(0, 'rgba(255, 255, 255, 0.99)');
        g.addColorStop(0.65, 'rgba(230, 241, 255, 0.97)');
        g.addColorStop(1, isLight ? 'rgba(176, 198, 228, 0.95)' : 'rgba(170, 198, 234, 0.92)');
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.arc(cx, cy, r, 0, Math.PI * 2);
        ctx.fill();
        ctx.strokeStyle = isLight ? 'rgba(136, 168, 206, 0.5)' : 'rgba(255, 255, 255, 0.55)';
        ctx.lineWidth = 0.85;
        ctx.stroke();
      };

      const yBot = -rBot + 3 * s;
      const yMid = yBot - rBot * 0.82 - rMid * 0.72;
      const yHead = yMid - rMid * 0.82 - rHead * 0.72;

      // Twig arms (behind/beside torso)
      const wave = Math.sin(elapsed * 2.4 + sm.phase) * 0.14;
      ctx.strokeStyle = isLight ? '#6b4c35' : '#8c6648';
      ctx.lineWidth = Math.max(1.5, 2.2 * s);
      ctx.lineCap = 'round';
      // Left arm
      ctx.save();
      ctx.translate(-rMid * 0.88, yMid - 2 * s);
      ctx.rotate(-0.48 + wave);
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.lineTo(-20 * s, -8 * s);
      ctx.moveTo(-13 * s, -5 * s);
      ctx.lineTo(-17 * s, -12 * s);
      ctx.stroke();
      ctx.restore();
      // Right arm
      ctx.save();
      ctx.translate(rMid * 0.88, yMid - 2 * s);
      ctx.rotate(0.45 - wave);
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.lineTo(20 * s, -9 * s);
      ctx.moveTo(13 * s, -6 * s);
      ctx.lineTo(17 * s, -13 * s);
      ctx.stroke();
      ctx.restore();

      // 3 snowballs
      drawSphere(0, yBot, rBot);
      drawSphere(0, yMid, rMid);
      drawSphere(0, yHead, rHead);

      // Coal buttons on torso
      ctx.fillStyle = '#1e2530';
      for (let bIdx = -1; bIdx <= 1; bIdx += 1) {
        ctx.beginPath();
        ctx.arc(0, yMid + bIdx * 5.2 * s, 1.8 * s, 0, Math.PI * 2);
        ctx.fill();
      }

      // Cozy theme-accent scarf
      const scarfY = yHead + rHead * 0.78;
      ctx.fillStyle = `rgb(${accR}, ${accG}, ${accB})`;
      ctx.beginPath();
      ctx.roundRect(-rHead * 0.92, scarfY - 2.6 * s, rHead * 1.84, 5.4 * s, 3 * s);
      ctx.fill();
      // Fluttering scarf tail
      const flutter = Math.sin(elapsed * 3.1 + sm.scarfPhase) * 2.5 * s;
      ctx.beginPath();
      ctx.moveTo(rHead * 0.32, scarfY + 1.5 * s);
      ctx.quadraticCurveTo(rHead * 0.75 + flutter, scarfY + 8 * s, rHead * 0.55 + flutter * 1.2, scarfY + 16 * s);
      ctx.lineTo(rHead * 0.18 + flutter, scarfY + 15 * s);
      ctx.quadraticCurveTo(rHead * 0.32 + flutter * 0.5, scarfY + 8 * s, rHead * 0.02, scarfY + 2 * s);
      ctx.closePath();
      ctx.fill();

      // Coal eyes
      ctx.fillStyle = '#161b24';
      ctx.beginPath();
      ctx.arc(-4.2 * s, yHead - 3.2 * s, 1.65 * s, 0, Math.PI * 2);
      ctx.arc(4.2 * s, yHead - 3.2 * s, 1.65 * s, 0, Math.PI * 2);
      ctx.fill();

      // Cute smile
      for (let m = -2; m <= 2; m += 1) {
        ctx.beginPath();
        ctx.arc(m * 2.3 * s, yHead + 3.6 * s - Math.abs(m) * 0.55 * s, 0.95 * s, 0, Math.PI * 2);
        ctx.fill();
      }

      // Carrot nose
      const noseGrad = ctx.createLinearGradient(0, yHead, 11 * s, yHead + 2 * s);
      noseGrad.addColorStop(0, '#ff8c2b');
      noseGrad.addColorStop(1, '#e85a19');
      ctx.fillStyle = noseGrad;
      ctx.beginPath();
      ctx.moveTo(0, yHead - 1.4 * s);
      ctx.lineTo(11.5 * s, yHead + 0.8 * s);
      ctx.lineTo(0, yHead + 2.1 * s);
      ctx.closePath();
      ctx.fill();

      // Classic winter hat with accent ribbon
      ctx.save();
      ctx.translate(0, yHead - rHead * 0.82);
      ctx.rotate(-0.08);
      ctx.fillStyle = '#1f2430';
      ctx.beginPath();
      ctx.roundRect(-14 * s, -2.2 * s, 28 * s, 3.6 * s, 2 * s);
      ctx.fill();
      ctx.beginPath();
      ctx.roundRect(-9.5 * s, -15 * s, 19 * s, 13.5 * s, [3 * s, 3 * s, 1 * s, 1 * s]);
      ctx.fill();
      ctx.fillStyle = `rgb(${accR}, ${accG}, ${accB})`;
      ctx.fillRect(-9.5 * s, -5.2 * s, 19 * s, 2.8 * s);
      ctx.restore();

      ctx.restore();
    };

    const drawSnow = (dt: number) => {
      resizeFloorDrift();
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

        if (landed) {
          flakes[i] = spawnFlake(false);
          continue;
        }
        if (f.y >= vh - 3) {
          const fIdx = Math.floor(f.x / floorStep);
          if (fIdx >= 0 && fIdx < floorBuckets.length) {
            for (let d = -2; d <= 2; d += 1) {
              const j = fIdx + d;
              if (j < 0 || j >= floorBuckets.length) continue;
              const w = d === 0 ? 1 : Math.abs(d) === 1 ? 0.62 : 0.25;
              floorBuckets[j] = Math.min(18, floorBuckets[j] + (0.42 + f.layer * 0.28) * w);
            }
          }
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

      // 4. Bottom viewport snowdrift + resting snowballs + active rolled snowball + snowmen
      let hasFloorSnow = false;
      for (let i = 0; i < floorBuckets.length; i += 1) {
        if (floorBuckets[i] > 0) {
          floorBuckets[i] = Math.max(0, floorBuckets[i] - dt * 0.008);
          if (floorBuckets[i] > 0.2) hasFloorSnow = true;
        }
      }
      if (hasFloorSnow) {
        for (let i = 1; i < floorBuckets.length - 1; i += 1) {
          const avg = (floorBuckets[i - 1] + floorBuckets[i] * 2 + floorBuckets[i + 1]) * 0.25;
          floorBuckets[i] += (avg - floorBuckets[i]) * Math.min(1, dt * 2.8);
        }
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(0, vh + 2);
        let prevFX = 0;
        let prevFY = vh;
        for (let i = 0; i < floorBuckets.length; i += 1) {
          const fx = (i + 0.5) * floorStep;
          const fy = vh - floorBuckets[i];
          ctx.quadraticCurveTo(prevFX, prevFY, (prevFX + fx) * 0.5, (prevFY + fy) * 0.5);
          prevFX = fx;
          prevFY = fy;
        }
        ctx.lineTo(vw, vh + 2);
        ctx.closePath();
        const floorGrad = ctx.createLinearGradient(0, vh - 18, 0, vh);
        if (isLight) {
          floorGrad.addColorStop(0, 'rgba(234, 243, 254, 0.92)');
          floorGrad.addColorStop(1, 'rgba(182, 204, 232, 0.85)');
        } else {
          floorGrad.addColorStop(0, 'rgba(246, 251, 255, 0.9)');
          floorGrad.addColorStop(1, 'rgba(178, 204, 236, 0.72)');
        }
        ctx.fillStyle = floorGrad;
        ctx.fill();
        ctx.strokeStyle = isLight ? 'rgba(138, 168, 204, 0.35)' : 'rgba(255, 255, 255, 0.45)';
        ctx.lineWidth = 0.8;
        ctx.stroke();
        ctx.restore();
      }

      // Update & draw resting snowballs (roll with inertia & settle gently to bottom)
      for (let i = 0; i < snowballs.length; i += 1) {
        const b = snowballs[i];
        const floorY = vh - b.r - 3;
        if (b.y < floorY) {
          b.y = Math.min(floorY, b.y + 320 * dt);
        } else {
          b.y = floorY;
          b.grounded = true;
        }
        if (Math.abs(b.vx) > 2) {
          b.x += b.vx * dt;
          b.angle += (b.vx * dt) / Math.max(8, b.r);
          b.vx *= Math.max(0, 1 - dt * 2.4);
          if (b.x < b.r + 6) {
            b.x = b.r + 6;
            b.vx = Math.abs(b.vx) * 0.45;
          } else if (b.x > vw - b.r - 6) {
            b.x = vw - b.r - 6;
            b.vx = -Math.abs(b.vx) * 0.45;
          }
        }
        drawSnowBallVisual(b, false);
      }

      // Update & draw snowmen
      for (let i = 0; i < snowmen.length; i += 1) {
        const sm = snowmen[i];
        sm.y = vh - 6;
        if (sm.spawnT < 1) {
          sm.spawnT = Math.min(1, sm.spawnT + dt * 2.6);
        }
        if (sm !== draggedSnowman) {
          sm.tilt *= Math.max(0, 1 - dt * 5.2);
          if (Math.abs(sm.vx) > 2) {
            sm.x = Math.max(46, Math.min(vw - 46, sm.x + sm.vx * dt));
            sm.vx *= Math.max(0, 1 - dt * 5.5);
          }
        }
        drawSnowmanVisual(sm);
      }

      // Draw currently rolled snowball on top
      if (activeBall) {
        drawSnowBallVisual(activeBall, true);
      }

      // 5. Sparkling snow puffs scattered by mouse clearing & snowball rolling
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
