import { useEffect, useRef } from 'react';
import { useZhubStore } from '../store';
import {
  createSnowSprites,
  parseColorRgb,
  type RainDrop,
  type RainRipple,
  type RainSplashDrop,
  type SnowBall,
  type SnowFlake,
  type Snowman,
  type SnowPuff,
  type SnowSurface,
  type StarlightMote,
  type TelemetryNode,
} from './effects/canvasHelpers';
import {
  drawAmbientEffect,
  drawRainEffect,
  drawTelemetryEffect,
} from './effects/classicEffects';
import {
  createExtraEffectsState,
  drawFirefliesEffect,
  drawMatrixEffect,
  drawSakuraEffect,
  drawStarsEffect,
  mixRgb,
  resizeExtraEffectsState,
  type ExtraEffectsState,
} from './effects/extraEffects';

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

    let extraStateRef: ExtraEffectsState | null = null;
    const resizeCanvas = () => {
      if (paused || document.hidden) return;
      const prevVw = vw;
      const prevVh = vh;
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
      if (extraStateRef && (vw !== prevVw || vh !== prevVh)) {
        resizeExtraEffectsState(extraStateRef, effectMode, prevVw, prevVh, vw, vh);
      }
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
    const MAX_DRIFT = 34;
    const MAX_FLOOR_DRIFT = 46;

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
      surfacesNeedRectSync = true;
      scheduleSurfaceRefresh();
    });
    const needsSurfaces = effectMode === 'snow' || effectMode === 'rain';
    const rootEl = document.getElementById('root');
    if (needsSurfaces && rootEl) {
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
    let snowDragLocked = false;
    const setSnowDragLock = (locked: boolean) => {
      if (snowDragLocked === locked) return;
      snowDragLocked = locked;
      if (typeof document !== 'undefined') {
        document.documentElement.classList.toggle('zhub-snow-dragging', locked);
      }
      if (locked && typeof window !== 'undefined') {
        window.getSelection()?.removeAllRanges();
      }
    };
    const onSelectStart = (e: Event) => {
      if (snowDragLocked) {
        e.preventDefault();
      }
    };

    const onBlur = () => {
      windowFocused = false;
      pointer.down = false;
      releaseSnowDrag();
    };
    window.addEventListener('scroll', onScroll, { passive: true, capture: true });
    window.addEventListener('resize', onResize, { passive: true });
    window.addEventListener('focus', onFocus, { passive: true });
    window.addEventListener('blur', onBlur, { passive: true });
    document.addEventListener('selectstart', onSelectStart);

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
          'button, a, input, textarea, select, label, code, pre, .select-text, [role="button"], [role="tab"], [role="switch"], [contenteditable="true"]',
        ),
      );
    };

    // Interactive snowballs & snowmen (Claude-style snow physics)
    const MAX_BALL_R = 32; // ~64px diameter cap; rolling past this crumbles the ball
    const snowballs: SnowBall[] = [];
    const snowmen: Snowman[] = [];
    let activeBall: SnowBall | null = null;
    let draggedSnowman: Snowman | null = null;
    let dragOffsetX = 0;
    let dragOffsetY = 0;
    let dragTargetX = 0;
    let dragTargetY = 0;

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

    /**
     * Scoops real fallen snow from the bottom snowdrift or any snow-covered card surface
     * near (x, y). Returns { scooped, surfaceY } so snowballs only form and grow where
     * actual snow has fallen.
     */
    const scoopRealSnow = (
      x: number,
      y: number,
      radius: number,
      takeFraction: number,
    ): { scooped: number; surfaceY: number | null } => {
      let scooped = 0;
      let surfaceY: number | null = null;

      // 1. Bottom viewport snowdrift
      if (y + radius >= vh - 38) {
        const iStart = Math.max(0, Math.floor((x - radius) / floorStep));
        const iEnd = Math.min(floorBuckets.length - 1, Math.ceil((x + radius) / floorStep));
        for (let i = iStart; i <= iEnd; i += 1) {
          const avail = floorBuckets[i];
          if (avail > 0.35) {
            const take = Math.min(avail, avail * takeFraction + 0.18);
            floorBuckets[i] = Math.max(0, avail - take);
            scooped += take;
            surfaceY = vh - 2;
          }
        }
      }

      // 2. Card top snowdrifts
      for (let sIdx = 0; sIdx < cachedSurfaces.length; sIdx += 1) {
        const surf = cachedSurfaces[sIdx];
        if (!surf.visible || x < surf.left - 10 || x > surf.right + 10) continue;
        if (Math.abs(y - surf.top) > Math.max(36, radius + 24)) continue;
        const startX = surf.left + surf.inset;
        const iStart = Math.max(0, Math.floor((x - radius - startX) / surf.step));
        const iEnd = Math.min(surf.buckets.length - 1, Math.ceil((x + radius - startX) / surf.step));
        for (let i = iStart; i <= iEnd; i += 1) {
          const avail = surf.buckets[i];
          if (avail > 0.35) {
            const take = Math.min(avail, avail * takeFraction + 0.18);
            surf.buckets[i] = Math.max(0, avail - take);
            scooped += take;
            if (surfaceY === null) surfaceY = surf.top;
          }
        }
      }

      return { scooped, surfaceY };
    };

    const findLandingY = (x: number, prevBottomY: number, nextBottomY: number): number | null => {
      let bestY: number | null = null;
      for (let s = 0; s < cachedSurfaces.length; s += 1) {
        const surf = cachedSurfaces[s];
        if (!surf.visible) continue;
        if (x < surf.left + surf.inset - 6 || x > surf.right - surf.inset + 6) continue;
        if (prevBottomY <= surf.top + 8 && nextBottomY >= surf.top - 1) {
          if (bestY === null || surf.top < bestY) {
            bestY = surf.top;
          }
        }
      }
      const floorY = vh - 3;
      if (nextBottomY >= floorY) {
        if (bestY === null || floorY < bestY) bestY = floorY;
      }
      return bestY;
    };

    const hasSurfaceUnder = (x: number, bottomY: number): boolean => {
      if (bottomY >= vh - 9) return true;
      for (let s = 0; s < cachedSurfaces.length; s += 1) {
        const surf = cachedSurfaces[s];
        if (!surf.visible) continue;
        if (x >= surf.left + surf.inset - 6 && x <= surf.right - surf.inset + 6 && Math.abs(bottomY - surf.top) <= 6) {
          return true;
        }
      }
      return false;
    };

    const findShadowFloorY = (x: number, bottomY: number): number => {
      let bestY = vh - 3;
      for (let s = 0; s < cachedSurfaces.length; s += 1) {
        const surf = cachedSurfaces[s];
        if (!surf.visible) continue;
        if (x < surf.left + surf.inset - 6 || x > surf.right - surf.inset + 6) continue;
        if (surf.top >= bottomY - 4 && surf.top < bestY) {
          bestY = surf.top;
        }
      }
      return bestY;
    };

    const depositLooseSnowAt = (x: number, y: number, amount: number) => {
      // Drop crumbled snow onto the nearest card below or the bottom snowdrift
      for (let s = 0; s < cachedSurfaces.length; s += 1) {
        const surf = cachedSurfaces[s];
        if (!surf.visible) continue;
        if (x >= surf.left + surf.inset && x <= surf.right - surf.inset && Math.abs(y - surf.top) <= 36) {
          depositSnow(surf, x, amount);
          return;
        }
      }
      const centerBucket = Math.floor(x / floorStep);
      for (let d = -4; d <= 4; d += 1) {
        const j = centerBucket + d;
        if (j >= 0 && j < floorBuckets.length) {
          const w = Math.max(0.15, 1 - Math.abs(d) / 5);
          floorBuckets[j] = Math.min(20, floorBuckets[j] + amount * w);
        }
      }
    };

    const shatterSnowBall = (b: SnowBall, dirHint = 0) => {
      const count = Math.min(34, Math.max(14, Math.round(b.r * 1.1)));
      for (let k = 0; k < count; k += 1) {
        if (puffs.length >= 260) break;
        const angle = Math.random() * Math.PI * 2;
        const speed = 45 + Math.random() * 170;
        const vx = dirHint !== 0
          ? dirHint * (60 + Math.random() * 170)
          : Math.cos(angle) * speed;
        const vy = Math.sin(angle) * speed - 65;
        puffs.push({
          x: b.x + (Math.random() - 0.5) * b.r * 0.9,
          y: b.y + (Math.random() - 0.5) * b.r * 0.9,
          vx,
          vy,
          r: k < 4 ? 2.6 + Math.random() * 2.2 : 1.3 + Math.random() * 2.1,
          life: 0,
          maxLife: 0.48 + Math.random() * 0.52,
          sparkle: Math.random() < 0.4,
        });
      }
      depositLooseSnowAt(b.x, b.y + b.r, Math.max(2.2, b.r * 0.16));
    };

    const createSnowmanFromStack = (base: SnowBall, top: SnowBall) => {
      const clampedX = Math.max(46, Math.min(vw - 46, base.x));
      const baseBottomY = base.y + base.r;
      const rBot = Math.max(14, Math.min(28, Math.max(base.r, top.r)));
      const rMid = Math.max(10, Math.min(rBot * 0.84, Math.min(base.r, top.r)));
      const scale = rBot / 24;
      spawnSnowBurst(clampedX, baseBottomY - rBot - rMid * 0.6, 20, 0.85);
      snowmen.push({
        x: clampedX,
        y: baseBottomY,
        tiers: 2,
        rBot,
        rMid,
        rHead: Math.max(8.5, rMid * 0.72),
        scale,
        spawnT: 0,
        phase: Math.random() * Math.PI * 2,
        tilt: Math.max(-0.18, Math.min(0.18, top.vx * 0.00025)),
        vx: base.vx * 0.3,
        vy: 0,
        squash: 0.82,
        grounded: hasSurfaceUnder(clampedX, baseBottomY),
        scarfPhase: Math.random() * Math.PI * 2,
      });
      if (snowmen.length > 5) {
        snowmen.shift();
      }
    };

    const upgradeSnowmanTo3Tier = (sm: Snowman, headBall: SnowBall) => {
      sm.tiers = 3;
      sm.rHead = Math.max(8.5, Math.min(sm.rMid * 0.84, headBall.r));
      sm.squash = 0.8;
      sm.spawnT = 0.25;
      spawnSnowBurst(sm.x, sm.y - sm.rBot * 1.7 - sm.rMid * 1.3, 28, 1.05);
    };

    const shatterSnowman = (sm: Snowman, wallSide: 'left' | 'right' | 'floor') => {
      const idx = snowmen.indexOf(sm);
      if (idx !== -1) snowmen.splice(idx, 1);
      if (draggedSnowman === sm) {
        draggedSnowman = null;
        pointer.down = false;
        setSnowDragLock(false);
      }

      const bounceDir = wallSide === 'left' ? 1 : wallSide === 'right' ? -1 : 0;
      const heights = sm.tiers === 3
        ? [sm.y - sm.rBot, sm.y - sm.rBot * 1.8 - sm.rMid * 0.6, sm.y - sm.rBot * 1.8 - sm.rMid * 1.5 - sm.rHead * 0.5]
        : [sm.y - sm.rBot, sm.y - sm.rBot * 1.8 - sm.rMid * 0.6];
      for (let hIdx = 0; hIdx < heights.length; hIdx += 1) {
        const cy = heights[hIdx];
        for (let k = 0; k < 18; k += 1) {
          if (puffs.length >= 260) break;
          const speed = 70 + Math.random() * 210;
          const spreadY = (Math.random() - 0.65) * 180;
          puffs.push({
            x: sm.x + (bounceDir !== 0 ? bounceDir * (4 + Math.random() * 14) : (Math.random() - 0.5) * 28),
            y: cy + (Math.random() - 0.5) * 16,
            vx: bounceDir !== 0
              ? bounceDir * speed * (0.45 + Math.random() * 0.85)
              : (Math.random() - 0.5) * speed * 1.6,
            vy: bounceDir !== 0 ? spreadY - 40 : -70 - Math.random() * 170,
            r: k < 4 ? 3.2 + Math.random() * 2.8 : 1.5 + Math.random() * 2.4,
            life: 0,
            maxLife: 0.6 + Math.random() * 0.65,
            sparkle: Math.random() < 0.45,
          });
        }
      }

      depositLooseSnowAt(sm.x, sm.y, 5.5);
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

      if (pointer.down && (e.buttons & 1) === 0) {
        pointer.down = false;
        releaseSnowDrag();
      }

      if (effectMode === 'snow' && pointer.down && !pointer.dragInteractive) {
        const dx = pointer.x - pointer.prevX;
        const dy = pointer.y - pointer.prevY;
        pointer.travelX += Math.hypot(dx, dy);
        if (activeBall || draggedSnowman) {
          setSnowDragLock(true);
        }

        if (draggedSnowman) {
          dragTargetX = pointer.x - dragOffsetX;
          dragTargetY = pointer.y - dragOffsetY;
          return;
        }

        if (!activeBall && pointer.travelX >= 6) {
          // Only start forming a snowball where actual fallen snow exists (floor or card drift)
          const initial = scoopRealSnow(pointer.x, pointer.y, 28, 0.32);
          if (initial.scooped >= 0.25) {
            const startR = Math.min(11, 6.2 + Math.sqrt(initial.scooped) * 1.6);
            const snapY = initial.surfaceY !== null ? initial.surfaceY - startR + 1 : Math.min(vh - startR - 2, pointer.y);
            activeBall = {
              x: pointer.x,
              y: snapY,
              vx: 0,
              vy: 0,
              r: startR,
              angle: 0,
              grounded: initial.surfaceY !== null,
            };
            setSnowDragLock(true);
            spawnSnowBurst(activeBall.x, activeBall.y, 6, 0.48);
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
            dragOffsetY = e.clientY - sm.y;
            dragTargetX = sm.x;
            dragTargetY = sm.y;
            sm.grounded = false;
            setSnowDragLock(true);
            return;
          }
        }
        // Check if grabbing an existing resting snowball to keep rolling it
        for (let i = snowballs.length - 1; i >= 0; i -= 1) {
          const b = snowballs[i];
          if (Math.hypot(e.clientX - b.x, e.clientY - b.y) <= Math.max(24, b.r + 10)) {
            activeBall = snowballs.splice(i, 1)[0];
            activeBall.grounded = false;
            setSnowDragLock(true);
            return;
          }
        }
      }
    };
    const releaseSnowDrag = () => {
      if (activeBall) {
        const b = activeBall;
        activeBall = null;
        // 1. Check if dropped on top of a 2-tier snowman -> upgrade to 3-tier with scarf & hat!
        let stacked = false;
        for (let i = snowmen.length - 1; i >= 0; i -= 1) {
          const sm = snowmen[i];
          if (sm.tiers !== 2) continue;
          const topCenterY = sm.y - sm.rBot * 1.65 - sm.rMid * 0.7;
          if (Math.hypot(b.x - sm.x, b.y - topCenterY) <= sm.rMid + b.r + 14) {
            upgradeSnowmanTo3Tier(sm, b);
            stacked = true;
            break;
          }
        }
        // 2. Check if dropped on top of another snowball -> stack into a 2-tier snowman!
        if (!stacked) {
          for (let i = snowballs.length - 1; i >= 0; i -= 1) {
            const other = snowballs[i];
            if (Math.hypot(b.x - other.x, b.y - other.y) <= b.r + other.r + 10) {
              snowballs.splice(i, 1);
              createSnowmanFromStack(other, b);
              stacked = true;
              break;
            }
          }
        }
        if (!stacked) {
          b.vx = Math.max(-720, Math.min(720, b.vx));
          b.vy = Math.max(-560, Math.min(560, b.vy));
          snowballs.push(b);
          if (snowballs.length > 12) snowballs.shift();
        }
      }
      if (draggedSnowman) {
        draggedSnowman.vx = Math.max(-1350, Math.min(1350, draggedSnowman.vx));
        draggedSnowman.vy = Math.max(-900, Math.min(900, draggedSnowman.vy));
        draggedSnowman = null;
      }
      setSnowDragLock(false);
    };
    const onPointerUp = () => {
      pointer.down = false;
      releaseSnowDrag();
    };
    const onPointerCancel = () => {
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
    window.addEventListener('pointercancel', onPointerCancel, { passive: true });
    document.documentElement.addEventListener('pointerleave', onPointerLeave, { passive: true });
    window.addEventListener('blur', onPointerLeave, { passive: true });

    const snowSprites = effectMode === 'snow' ? createSnowSprites(isLight) : null;

    // Mode-specific particle pools
    const flakes: SnowFlake[] = [];
    const puffs: SnowPuff[] = [];
    const drops: RainDrop[] = [];
    const ripples: RainRipple[] = [];
    const splashDrops: RainSplashDrop[] = [];
    const motes: StarlightMote[] = [];
    const nodes: TelemetryNode[] = [];
    const extraState = createExtraEffectsState(effectMode, vw, vh);
    extraStateRef = extraState;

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

    const relaxSnowSlope = (buckets: Float32Array, maxSlope: number, dt: number) => {
      // Angle-of-repose avalanche: snow only slides when a cliff is steeper than maxSlope.
      // Cleared gaps stay clean and varied mounds keep their natural shapes!
      const transfer = Math.min(0.45, dt * 10);
      for (let i = 0; i < buckets.length - 1; i += 1) {
        const diff = buckets[i] - buckets[i + 1];
        if (diff > maxSlope) {
          const move = (diff - maxSlope) * transfer;
          buckets[i] -= move;
          buckets[i + 1] += move;
        } else if (diff < -maxSlope) {
          const move = (-diff - maxSlope) * transfer;
          buckets[i + 1] -= move;
          buckets[i] += move;
        }
      }
    };

    const depositSnow = (surf: SnowSurface, x: number, amount: number) => {
      const startX = surf.left + surf.inset;
      const idx = Math.floor((x - startX) / surf.step);
      const len = surf.buckets.length;
      if (idx < 0 || idx >= len) return;

      const surfSeed = (surf.left * 0.037 + surf.top * 0.071) % 6.28;
      for (let d = -3; d <= 3; d += 1) {
        const j = idx + d;
        if (j < 0 || j >= len) continue;
        const ad = Math.abs(d);
        const weight = ad === 0 ? 1 : ad === 1 ? 0.72 : ad === 2 ? 0.38 : 0.14;
        const u = (j + 0.5) / len;
        const edgeEnvelope = Math.pow(Math.sin(Math.PI * u), 0.48);
        // Organic varied drift height profile so mounds grow unevenly upward
        const hillWave = 0.62 + 0.38 * Math.abs(Math.sin(u * Math.PI * 4.5 + surfSeed) * Math.cos(u * Math.PI * 2.1 - surfSeed));
        const cap = MAX_DRIFT * edgeEnvelope * hillWave;
        surf.buckets[j] = Math.min(cap, surf.buckets[j] + amount * weight);
      }
    };

    const drawSnowBallVisual = (b: SnowBall, isActive: boolean, stackHighlight = false) => {
      ctx.save();
      // Soft contact shadow projected onto the surface directly below (card or floor)
      const shadowY = findShadowFloorY(b.x, b.y + b.r);
      const heightAbove = Math.max(0, shadowY - (b.y + b.r));
      const shadowScale = Math.max(0.28, 1 - heightAbove / 360);
      const shadowAlpha = Math.max(0.08, 1 - heightAbove / 300);
      ctx.fillStyle = isLight
        ? `rgba(72, 102, 142, ${0.18 * shadowAlpha})`
        : `rgba(4, 10, 20, ${0.34 * shadowAlpha})`;
      ctx.beginPath();
      ctx.ellipse(b.x, shadowY + 0.5, b.r * 0.88 * shadowScale, Math.max(2.2, b.r * 0.24 * shadowScale), 0, 0, Math.PI * 2);
      ctx.fill();

      // Subtle glowing aura when about to crumble (near max size) or when ready to stack
      if (stackHighlight) {
        const pulse = 0.65 + 0.35 * Math.sin(elapsed * 9);
        ctx.strokeStyle = `rgba(${accR}, ${accG}, ${accB}, ${0.55 * pulse})`;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(b.x, b.y, b.r + 4.5, 0, Math.PI * 2);
        ctx.stroke();
      } else if (isActive && b.r >= MAX_BALL_R - 5) {
        const progress = Math.min(1, (b.r - (MAX_BALL_R - 5)) / 5);
        const pulse = 0.65 + 0.35 * Math.sin(elapsed * 11);
        ctx.strokeStyle = `rgba(255, 255, 255, ${(0.25 + progress * 0.5) * pulse})`;
        ctx.lineWidth = 1.4 + progress * 1.1;
        ctx.beginPath();
        ctx.arc(b.x, b.y, b.r + 3.5 + progress * 2.5, 0, Math.PI * 2);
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

    const drawSnowmanVisual = (sm: Snowman, stackHighlight = false) => {
      const pop = sm.spawnT < 1 ? 1 + Math.sin(sm.spawnT * Math.PI) * 0.14 : 1;
      const grow = Math.min(1, sm.spawnT * 1.6) * pop;
      if (grow <= 0.02) return;

      const s = sm.scale * grow;
      const sway = Math.sin(elapsed * 1.7 + sm.phase) * 0.032 + sm.tilt;
      const rBot = sm.rBot * grow;
      const rMid = sm.rMid * grow;
      const rHead = sm.rHead * grow;

      ctx.save();
      // Ground shadow projected onto the surface directly below (card or bottom floor)
      const shadowY = findShadowFloorY(sm.x, sm.y);
      const heightAbove = Math.max(0, shadowY - sm.y);
      const shadowScale = Math.max(0.28, 1 - heightAbove / 420);
      const shadowAlpha = Math.max(0.08, 1 - heightAbove / 340);
      ctx.fillStyle = isLight
        ? `rgba(72, 102, 142, ${0.22 * shadowAlpha})`
        : `rgba(4, 10, 20, ${0.42 * shadowAlpha})`;
      ctx.beginPath();
      ctx.ellipse(sm.x, shadowY + 1, rBot * 1.12 * shadowScale, Math.max(2.5, 5.5 * s * shadowScale), 0, 0, Math.PI * 2);
      ctx.fill();

      ctx.translate(sm.x, sm.y);
      ctx.rotate(sway);
      const syScale = Math.max(0.7, Math.min(1.25, sm.squash));
      const sxScale = 1 / Math.sqrt(syScale);
      ctx.scale(sxScale, syScale);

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

      const yBot = -rBot + 2.5 * s;
      const yMid = yBot - rBot * 0.82 - rMid * 0.72;
      const yHead = yMid - rMid * 0.82 - rHead * 0.72;

      const faceY = sm.tiers === 3 ? yHead : yMid;
      const faceR = sm.tiers === 3 ? rHead : rMid;
      const torsoY = sm.tiers === 3 ? yMid : yBot;
      const torsoR = sm.tiers === 3 ? rMid : rBot;
      const fs = faceR / 13.5;

      // Twig arms (behind/beside torso)
      const wave = Math.sin(elapsed * 2.4 + sm.phase) * 0.14;
      ctx.strokeStyle = isLight ? '#6b4c35' : '#8c6648';
      ctx.lineWidth = Math.max(1.4, 2.1 * s);
      ctx.lineCap = 'round';
      ctx.save();
      ctx.translate(-torsoR * 0.88, torsoY - 2 * s);
      ctx.rotate(-0.48 + wave);
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.lineTo(-18 * s, -7.5 * s);
      ctx.moveTo(-12 * s, -4.8 * s);
      ctx.lineTo(-15.5 * s, -11 * s);
      ctx.stroke();
      ctx.restore();
      ctx.save();
      ctx.translate(torsoR * 0.88, torsoY - 2 * s);
      ctx.rotate(0.45 - wave);
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.lineTo(18 * s, -8.5 * s);
      ctx.moveTo(12 * s, -5.5 * s);
      ctx.lineTo(15.5 * s, -12 * s);
      ctx.stroke();
      ctx.restore();

      // Stacked snowballs (2 tiers or 3 tiers)
      drawSphere(0, yBot, rBot);
      drawSphere(0, yMid, rMid);
      if (sm.tiers === 3) {
        drawSphere(0, yHead, rHead);
      }

      // Highlight ring on a 2-tier snowman when hovering a 3rd snowball over it
      if (stackHighlight && sm.tiers === 2) {
        const pulse = 0.65 + 0.35 * Math.sin(elapsed * 9);
        ctx.strokeStyle = `rgba(${accR}, ${accG}, ${accB}, ${0.58 * pulse})`;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(0, yMid - rMid * 0.85, rMid * 0.72, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Coal buttons on torso
      ctx.fillStyle = '#1e2530';
      const btnCount = sm.tiers === 3 ? 3 : 2;
      for (let bIdx = 0; bIdx < btnCount; bIdx += 1) {
        const offset = (bIdx - (btnCount - 1) / 2) * (torsoR * 0.34);
        ctx.beginPath();
        ctx.arc(0, torsoY + offset, Math.max(1.3, 1.75 * s), 0, Math.PI * 2);
        ctx.fill();
      }

      // 3-tier bonus (just like Claude.ai): cozy fluttering accent scarf!
      if (sm.tiers === 3) {
        const scarfY = yHead + rHead * 0.78;
        ctx.fillStyle = `rgb(${accR}, ${accG}, ${accB})`;
        ctx.beginPath();
        ctx.roundRect(-rHead * 0.92, scarfY - 2.6 * fs, rHead * 1.84, 5.4 * fs, 3 * fs);
        ctx.fill();
        const flutter = Math.sin(elapsed * 3.1 + sm.scarfPhase) * 2.5 * fs;
        ctx.beginPath();
        ctx.moveTo(rHead * 0.32, scarfY + 1.5 * fs);
        ctx.quadraticCurveTo(rHead * 0.75 + flutter, scarfY + 8 * fs, rHead * 0.55 + flutter * 1.2, scarfY + 16 * fs);
        ctx.lineTo(rHead * 0.18 + flutter, scarfY + 15 * fs);
        ctx.quadraticCurveTo(rHead * 0.32 + flutter * 0.5, scarfY + 8 * fs, rHead * 0.02, scarfY + 2 * fs);
        ctx.closePath();
        ctx.fill();
      }

      // Coal eyes
      ctx.fillStyle = '#161b24';
      ctx.beginPath();
      ctx.arc(-4.2 * fs, faceY - 3.0 * fs, Math.max(1.2, 1.65 * fs), 0, Math.PI * 2);
      ctx.arc(4.2 * fs, faceY - 3.0 * fs, Math.max(1.2, 1.65 * fs), 0, Math.PI * 2);
      ctx.fill();

      // Cute smile
      for (let m = -2; m <= 2; m += 1) {
        ctx.beginPath();
        ctx.arc(m * 2.2 * fs, faceY + 3.5 * fs - Math.abs(m) * 0.52 * fs, Math.max(0.8, 0.95 * fs), 0, Math.PI * 2);
        ctx.fill();
      }

      // Carrot nose
      const noseGrad = ctx.createLinearGradient(0, faceY, 11 * fs, faceY + 2 * fs);
      noseGrad.addColorStop(0, '#ff8c2b');
      noseGrad.addColorStop(1, '#e85a19');
      ctx.fillStyle = noseGrad;
      ctx.beginPath();
      ctx.moveTo(0, faceY - 1.4 * fs);
      ctx.lineTo(11.5 * fs, faceY + 0.8 * fs);
      ctx.lineTo(0, faceY + 2.1 * fs);
      ctx.closePath();
      ctx.fill();

      // Classic winter hat on 3-tier snowman
      if (sm.tiers === 3) {
        ctx.save();
        ctx.translate(0, yHead - rHead * 0.82);
        ctx.rotate(-0.08);
        ctx.fillStyle = '#1f2430';
        ctx.beginPath();
        ctx.roundRect(-14 * fs, -2.2 * fs, 28 * fs, 3.6 * fs, 2 * fs);
        ctx.fill();
        ctx.beginPath();
        ctx.roundRect(-9.5 * fs, -15 * fs, 19 * fs, 13.5 * fs, [3 * fs, 3 * fs, 1 * fs, 1 * fs]);
        ctx.fill();
        ctx.fillStyle = `rgb(${accR}, ${accG}, ${accB})`;
        ctx.fillRect(-9.5 * fs, -5.2 * fs, 19 * fs, 2.8 * fs);
        ctx.restore();
      }

      ctx.restore();
    };

    const drawSnow = (dt: number) => {
      resizeFloorDrift();
      const wind = Math.sin(elapsed * 0.32) * 16 + Math.cos(elapsed * 0.15) * 8;
      const pointerSpeed = Math.hypot(pointer.vx, pointer.vy);
      let clearedThisFrame = 0;

      // 1. Tactile mouse snow plowing along visible snowdrifts & bottom floor (hover only — holding LMB rolls a snowball)
      if (pointer.active && !pointer.down && !activeBall && pointerSpeed > 0.25) {
        const brushPx = 38;
        const steps = pointerSpeed > 18 ? 3 : 1;
        const pushDir = pointer.vx >= 0 ? 1 : -1;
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
              const clearFrac = normDist < 0.65 ? 1 : Math.min(1, falloff * 1.35);
              const carved = h * clearFrac;
              const nextH = h - carved;
              surf.buckets[j] = nextH < 0.4 ? 0 : nextH;
              clearedThisFrame += carved;

              // Shove displaced snow strictly OUTSIDE the cursor brush so cleared gaps stay clean!
              const destIdx = centerIdx + pushDir * (radiusBuckets + 1);
              if (destIdx >= 0 && destIdx < surf.buckets.length) {
                surf.buckets[destIdx] = Math.min(MAX_DRIFT * 1.15, surf.buckets[destIdx] + carved * 0.24);
                const dest2 = destIdx + pushDir;
                if (dest2 >= 0 && dest2 < surf.buckets.length) {
                  surf.buckets[dest2] = Math.min(MAX_DRIFT * 1.15, surf.buckets[dest2] + carved * 0.14);
                }
              }

              if (carved > 0.25 && puffs.length < 180 && Math.random() < 0.58) {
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

        // Also plow the bottom floor snowdrift when hovering near the bottom edge
        if (pointer.y >= vh - MAX_FLOOR_DRIFT - 24) {
          const centerIdx = Math.floor(pointer.x / floorStep);
          const radiusBuckets = Math.max(3, Math.ceil(brushPx / floorStep));
          const lo = Math.max(0, centerIdx - radiusBuckets);
          const hi = Math.min(floorBuckets.length - 1, centerIdx + radiusBuckets);
          for (let j = lo; j <= hi; j += 1) {
            const h = floorBuckets[j];
            if (h <= 0.15) continue;
            const normDist = Math.abs(j - centerIdx) / (radiusBuckets + 0.5);
            if (normDist >= 1) continue;
            const carved = normDist < 0.65 ? h : h * (1 - normDist * normDist) * 0.9;
            floorBuckets[j] = h - carved < 0.4 ? 0 : h - carved;
            const destIdx = centerIdx + pushDir * (radiusBuckets + 1);
            if (destIdx >= 0 && destIdx < floorBuckets.length) {
              floorBuckets[destIdx] = Math.min(MAX_FLOOR_DRIFT, floorBuckets[destIdx] + carved * 0.25);
            }
            clearedThisFrame += carved;
          }
        }
      }

      // 2. Pillowy multi-mound snowdrifts clipped strictly to <main> viewport (zero strip when cleared)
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
            b[i] = Math.max(0, b[i] - dt * 0.006);
            if (b[i] > 0.25) hasSnow = true;
          }
        }
        if (!hasSnow || !surf.visible) continue;

        // Angle-of-repose relaxation (natural snow mounds; cleared gaps stay clean!)
        relaxSnowSlope(b, 2.35, dt);

        const startX = surf.left + surf.inset;
        const grad = ctx.createLinearGradient(0, surf.top - MAX_DRIFT, 0, surf.top + 1.5);
        if (isLight) {
          grad.addColorStop(0, 'rgba(242, 248, 255, 0.98)');
          grad.addColorStop(0.55, 'rgba(210, 226, 246, 0.92)');
          grad.addColorStop(1, 'rgba(176, 198, 226, 0.84)');
        } else {
          grad.addColorStop(0, 'rgba(252, 254, 255, 0.98)');
          grad.addColorStop(0.55, 'rgba(226, 238, 254, 0.9)');
          grad.addColorStop(1, 'rgba(180, 206, 238, 0.76)');
        }

        // Render each contiguous snowdrift mound separately so cleared gaps have ZERO white border line
        let segStart = -1;
        for (let i = 0; i <= len; i += 1) {
          const val = i < len ? b[i] : 0;
          if (val > 0.28) {
            if (segStart === -1) segStart = i;
          } else if (segStart !== -1) {
            const segEnd = i - 1;
            const leftX = startX + Math.max(0, segStart - 0.5) * surf.step;
            const rightX = startX + Math.min(len, segEnd + 1.5) * surf.step;

            ctx.beginPath();
            ctx.moveTo(leftX, surf.top + 0.8);
            let prevX = leftX;
            let prevY = surf.top + 0.8;
            for (let k = segStart; k <= segEnd; k += 1) {
              const x = startX + (k + 0.5) * surf.step;
              const u = (k + 0.5) / len;
              const taper = Math.pow(Math.sin(Math.PI * u), 0.45);
              const y = surf.top - b[k] * taper;
              const midX = (prevX + x) * 0.5;
              const midY = (prevY + y) * 0.5;
              ctx.quadraticCurveTo(prevX, prevY, midX, midY);
              prevX = x;
              prevY = y;
            }
            ctx.quadraticCurveTo(prevX, prevY, rightX, surf.top + 0.8);
            ctx.closePath();

            ctx.fillStyle = grad;
            ctx.fill();

            // Soft crest highlight only along the snow mound itself
            ctx.strokeStyle = isLight ? 'rgba(138, 168, 204, 0.42)' : 'rgba(255, 255, 255, 0.52)';
            ctx.lineWidth = 0.85;
            ctx.stroke();

            segStart = -1;
          }
        }

        // Subtle ice crystal glints sparkling along taller drift crests
        for (let i = 4; i < len - 4; i += 11) {
          if (b[i] < 4.5) continue;
          const glint = Math.sin(elapsed * 2.4 + i * 1.7 + s * 3.1);
          if (glint <= 0.86) continue;
          const gx = startX + (i + 0.5) * surf.step;
          const u = (i + 0.5) / len;
          const gy = surf.top - b[i] * Math.pow(Math.sin(Math.PI * u), 0.45) + 1.4;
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
            depositSnow(surf, f.x, 1.05 + f.layer * 0.65);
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
            for (let d = -3; d <= 3; d += 1) {
              const j = fIdx + d;
              if (j < 0 || j >= floorBuckets.length) continue;
              const ad = Math.abs(d);
              const w = ad === 0 ? 1 : ad === 1 ? 0.7 : ad === 2 ? 0.36 : 0.14;
              const u = (j + 0.5) / floorBuckets.length;
              const hillCap = MAX_FLOOR_DRIFT * (0.64 + 0.36 * Math.abs(Math.sin(u * Math.PI * 5.2) * Math.cos(u * Math.PI * 2.4)));
              floorBuckets[j] = Math.min(hillCap, floorBuckets[j] + (0.68 + f.layer * 0.42) * w);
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

      // 4. Bottom viewport snowdrifts (contiguous mounds with angle-of-repose; cleared gaps stay clean)
      let hasFloorSnow = false;
      for (let i = 0; i < floorBuckets.length; i += 1) {
        if (floorBuckets[i] > 0) {
          floorBuckets[i] = Math.max(0, floorBuckets[i] - dt * 0.004);
          if (floorBuckets[i] > 0.28) hasFloorSnow = true;
        }
      }
      if (hasFloorSnow) {
        relaxSnowSlope(floorBuckets, 3.4, dt);
        ctx.save();
        const floorGrad = ctx.createLinearGradient(0, vh - MAX_FLOOR_DRIFT, 0, vh);
        if (isLight) {
          floorGrad.addColorStop(0, 'rgba(242, 248, 255, 0.96)');
          floorGrad.addColorStop(0.55, 'rgba(210, 226, 246, 0.92)');
          floorGrad.addColorStop(1, 'rgba(182, 204, 232, 0.86)');
        } else {
          floorGrad.addColorStop(0, 'rgba(250, 253, 255, 0.95)');
          floorGrad.addColorStop(0.55, 'rgba(222, 236, 254, 0.88)');
          floorGrad.addColorStop(1, 'rgba(178, 204, 236, 0.74)');
        }

        let segStart = -1;
        for (let i = 0; i <= floorBuckets.length; i += 1) {
          const val = i < floorBuckets.length ? floorBuckets[i] : 0;
          if (val > 0.28) {
            if (segStart === -1) segStart = i;
          } else if (segStart !== -1) {
            const segEnd = i - 1;
            const leftX = Math.max(0, (segStart - 0.5) * floorStep);
            const rightX = Math.min(vw, (segEnd + 1.5) * floorStep);
            ctx.beginPath();
            ctx.moveTo(leftX, vh + 2);
            let prevFX = leftX;
            let prevFY = vh + 2;
            for (let k = segStart; k <= segEnd; k += 1) {
              const fx = (k + 0.5) * floorStep;
              const fy = vh - floorBuckets[k];
              ctx.quadraticCurveTo(prevFX, prevFY, (prevFX + fx) * 0.5, (prevFY + fy) * 0.5);
              prevFX = fx;
              prevFY = fy;
            }
            ctx.quadraticCurveTo(prevFX, prevFY, rightX, vh + 2);
            ctx.closePath();
            ctx.fillStyle = floorGrad;
            ctx.fill();
            ctx.strokeStyle = isLight ? 'rgba(138, 168, 204, 0.35)' : 'rgba(255, 255, 255, 0.45)';
            ctx.lineWidth = 0.85;
            ctx.stroke();
            segStart = -1;
          }
        }
        ctx.restore();
      }

      // Update & draw resting snowballs (sit on cards & floor, roll off edges, collide, and shatter on hard impact)
      for (let i = snowballs.length - 1; i >= 0; i -= 1) {
        const b = snowballs[i];
        if (b.grounded && !hasSurfaceUnder(b.x, b.y + b.r)) {
          b.grounded = false;
        }

        const prevBottom = b.y + b.r;
        if (!b.grounded || b.vy < 0) {
          b.vy += 1320 * dt;
          b.y += b.vy * dt;
          const landingY = b.vy >= 0 ? findLandingY(b.x, prevBottom, b.y + b.r) : null;
          if (landingY !== null) {
            if (b.vy > 700) {
              b.y = landingY - b.r;
              snowballs.splice(i, 1);
              shatterSnowBall(b, 0);
              continue;
            }
            b.y = landingY - b.r;
            if (b.vy > 140) {
              b.vy = -b.vy * 0.32;
              b.vx *= 0.86;
            } else {
              b.vy = 0;
              b.grounded = true;
            }
          }
        }

        if (Math.abs(b.vx) > 1.5) {
          b.x += b.vx * dt;
          b.angle += (b.vx * dt) / Math.max(8, b.r);
          const drag = b.grounded ? Math.exp(-2.6 * dt) : Math.exp(-0.45 * dt);
          b.vx *= drag;
          if (b.x < b.r + 6) {
            if (b.vx < -440) {
              b.x = b.r + 6;
              snowballs.splice(i, 1);
              shatterSnowBall(b, 1);
              continue;
            }
            b.x = b.r + 6;
            b.vx = Math.abs(b.vx) * 0.45;
          } else if (b.x > vw - b.r - 6) {
            if (b.vx > 440) {
              b.x = vw - b.r - 6;
              snowballs.splice(i, 1);
              shatterSnowBall(b, -1);
              continue;
            }
            b.x = vw - b.r - 6;
            b.vx = -Math.abs(b.vx) * 0.45;
          }
        } else {
          b.vx = 0;
        }
      }

      // Gentle snowball-snowball elastic collisions
      for (let i = 0; i < snowballs.length; i += 1) {
        for (let j = i + 1; j < snowballs.length; j += 1) {
          const a = snowballs[i];
          const b = snowballs[j];
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const minDist = a.r + b.r;
          const d2 = dx * dx + dy * dy;
          if (d2 > 0.01 && d2 < minDist * minDist) {
            const dist = Math.sqrt(d2);
            const nx = dx / dist;
            const ny = dy / dist;
            const overlap = (minDist - dist) * 0.5;
            a.x -= nx * overlap;
            b.x += nx * overlap;
            const relV = (b.vx - a.vx) * nx + (b.vy - a.vy) * ny;
            if (relV < 0) {
              const imp = -relV * 0.55;
              a.vx -= nx * imp;
              b.vx += nx * imp;
            }
          }
        }
      }

      for (let i = 0; i < snowballs.length; i += 1) {
        const b = snowballs[i];
        const highlight = activeBall !== null && Math.hypot(activeBall.x - b.x, activeBall.y - b.y) <= activeBall.r + b.r + 12;
        drawSnowBallVisual(b, false, highlight);
      }

      // Update & draw snowmen (sit on cards & floor, smooth 2D spring drag, real gravity, wall/drop shatter)
      const snowmanFloorY = vh - 3;
      for (let i = snowmen.length - 1; i >= 0; i -= 1) {
        const sm = snowmen[i];
        if (sm.spawnT < 1) {
          sm.spawnT = Math.min(1, sm.spawnT + dt * 3.2);
        }
        sm.squash += (1 - sm.squash) * (1 - Math.exp(-14 * dt));

        if (sm === draggedSnowman) {
          const minY = Math.min(snowmanFloorY, (sm.rBot * 2 + sm.rMid * 2) * 0.9);
          const clampedX = Math.max(42, Math.min(vw - 42, dragTargetX));
          const clampedY = Math.max(minY, Math.min(snowmanFloorY, dragTargetY));
          const follow = 1 - Math.exp(-26 * dt);
          const stepX = (clampedX - sm.x) * follow;
          const stepY = (clampedY - sm.y) * follow;
          sm.x += stepX;
          sm.y += stepY;
          sm.grounded = false;

          const instVx = stepX / dt;
          const instVy = stepY / dt;
          sm.vx = sm.vx * 0.45 + instVx * 0.55;
          sm.vy = sm.vy * 0.45 + instVy * 0.55;

          const targetTilt = Math.max(-0.34, Math.min(0.34, sm.vx * 0.00042));
          sm.tilt += (targetTilt - sm.tilt) * (1 - Math.exp(-16 * dt));

          // Slamming a dragged snowman hard into the left/right screen edge shatters it
          if (dragTargetX <= 42 && sm.x <= 52 && sm.vx < -220) {
            sm.x = 42;
            shatterSnowman(sm, 'left');
            continue;
          }
          if (dragTargetX >= vw - 42 && sm.x >= vw - 52 && sm.vx > 220) {
            sm.x = vw - 42;
            shatterSnowman(sm, 'right');
            continue;
          }

          if (Math.hypot(stepX, stepY) > 2.2 && puffs.length < 200 && Math.random() < 0.42) {
            puffs.push({
              x: sm.x + (Math.random() - 0.5) * 24,
              y: sm.y - 8,
              vx: -sm.vx * 0.16 + (Math.random() - 0.5) * 35,
              vy: -24 - Math.random() * 40,
              r: 1.3 + Math.random() * 1.9,
              life: 0,
              maxLife: 0.4 + Math.random() * 0.35,
              sparkle: Math.random() < 0.35,
            });
          }
        } else {
          if (sm.grounded && !hasSurfaceUnder(sm.x, sm.y)) {
            sm.grounded = false;
          }

          const prevY = sm.y;
          if (!sm.grounded || sm.vy < 0) {
            sm.vy += 1360 * dt;
          }

          sm.x += sm.vx * dt;
          sm.y += sm.vy * dt;

          // Left/right wall impact: shatter if thrown fast, gently bounce if slow
          if (sm.x <= 42) {
            if (sm.vx < -200) {
              sm.x = 42;
              shatterSnowman(sm, 'left');
              continue;
            }
            sm.x = 42;
            sm.vx = Math.abs(sm.vx) * 0.36;
          } else if (sm.x >= vw - 42) {
            if (sm.vx > 200) {
              sm.x = vw - 42;
              shatterSnowman(sm, 'right');
              continue;
            }
            sm.x = vw - 42;
            sm.vx = -Math.abs(sm.vx) * 0.36;
          }

          // Soft ceiling clamp
          const minY = Math.min(snowmanFloorY, (sm.rBot * 2 + sm.rMid * 2) * 0.9);
          if (sm.y < minY) {
            sm.y = minY;
            if (sm.vy < 0) sm.vy = -sm.vy * 0.2;
          }

          // Card or bottom-floor landing with elastic squash, soft bounce, or shatter on extreme fall
          const landingY = sm.vy >= 0 ? findLandingY(sm.x, prevY, sm.y) : null;
          if (landingY !== null) {
            if (sm.vy > 860) {
              sm.y = landingY;
              shatterSnowman(sm, 'floor');
              continue;
            }
            sm.y = landingY;
            if (sm.vy > 170) {
              sm.squash = Math.max(0.72, 1 - sm.vy * 0.00028);
              spawnSnowBurst(sm.x, landingY - 6, Math.min(18, Math.round(sm.vy * 0.025)), 0.65);
              sm.vy = -sm.vy * 0.22;
              sm.vx *= 0.82;
            } else {
              sm.vy = 0;
              sm.grounded = true;
            }
          }

          const horizDrag = sm.grounded ? Math.exp(-4.4 * dt) : Math.exp(-0.5 * dt);
          sm.vx *= horizDrag;
          if (Math.abs(sm.vx) < 1.5) sm.vx = 0;

          const targetTilt = sm.grounded ? 0 : Math.max(-0.28, Math.min(0.28, sm.vx * 0.0003));
          sm.tilt += (targetTilt - sm.tilt) * (1 - Math.exp(-7.5 * dt));
        }

        const topCenterY = sm.y - sm.rBot * 1.65 - sm.rMid * 0.7;
        const smHighlight =
          activeBall !== null &&
          sm.tiers === 2 &&
          Math.hypot(activeBall.x - sm.x, activeBall.y - topCenterY) <= sm.rMid + activeBall.r + 14;
        drawSnowmanVisual(sm, smHighlight);
      }

      // Smoothly update & draw currently rolled/dragged snowball on top (Claude-style: stays a ball; stack to build snowmen!)
      if (activeBall) {
        const targetX = Math.max(activeBall.r + 6, Math.min(vw - activeBall.r - 6, pointer.x));
        let targetY = Math.max(activeBall.r + 6, Math.min(vh - activeBall.r - 2, pointer.y));

        const follow = 1 - Math.exp(-28 * dt);
        const nextX = activeBall.x + (targetX - activeBall.x) * follow;
        const rawNextY = activeBall.y + (targetY - activeBall.y) * follow;
        const stepDist = Math.hypot(nextX - activeBall.x, rawNextY - activeBall.y);

        let scoopedNow = 0;
        if (stepDist > 0.35) {
          const res = scoopRealSnow(nextX, rawNextY, activeBall.r + 10, 0.42);
          scoopedNow = res.scooped;
          if (res.surfaceY !== null && Math.abs(pointer.y - res.surfaceY) < 42) {
            targetY = Math.min(vh - activeBall.r - 2, res.surfaceY - activeBall.r + 1);
            activeBall.grounded = true;
          } else {
            activeBall.grounded = false;
          }
        }

        const stepX = nextX - activeBall.x;
        const stepY = (targetY - activeBall.y) * follow;
        activeBall.x = nextX;
        activeBall.y += stepY;
        activeBall.vx = activeBall.vx * 0.45 + (stepX / dt) * 0.55;
        activeBall.vy = activeBall.vy * 0.45 + (stepY / dt) * 0.55;

        if (Math.abs(stepX) > 0.08) {
          activeBall.angle += stepX / Math.max(8, activeBall.r);
        }

        if (scoopedNow > 0) {
          const areaGain = scoopedNow * 24;
          activeBall.r = Math.sqrt(activeBall.r * activeBall.r + areaGain);
        }

        if (scoopedNow > 0.15 && Math.abs(stepX) > 0.9 && puffs.length < 200 && Math.random() < 0.6) {
          puffs.push({
            x: activeBall.x - Math.sign(stepX) * activeBall.r * 0.65,
            y: activeBall.y + activeBall.r * 0.72,
            vx: -activeBall.vx * 0.18 + (Math.random() - 0.5) * 42,
            vy: -28 - Math.random() * 52,
            r: 1.3 + Math.random() * 2.1,
            life: 0,
            maxLife: 0.42 + Math.random() * 0.36,
            sparkle: activeBall.r > 20 || Math.random() < 0.3,
          });
        }

        // Just like Claude.ai: rolling a snowball past max size (~64px diameter) crumbles it back into snow!
        if (activeBall.r >= MAX_BALL_R) {
          shatterSnowBall(activeBall, 0);
          activeBall = null;
          pointer.down = false;
          setSnowDragLock(false);
        }

        if (activeBall) {
          drawSnowBallVisual(activeBall, true, false);
        }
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

    const drawRain = (dt: number) =>
      drawRainEffect({
        ctx,
        vw,
        vh,
        dt,
        isLight,
        drops,
        ripples,
        splashDrops,
        cachedSurfaces,
        rainAccentRgb,
        slateRgb,
        spawnRainDrop,
      });

    const drawAmbient = (dt: number) =>
      drawAmbientEffect({
        ctx,
        vw,
        vh,
        dt,
        elapsed,
        isLight,
        accRgb,
        washOrb2Rgb,
        washOrb3Rgb,
        inkRgb,
        motes,
        pointer,
      });

    const drawTelemetry = (dt: number) =>
      drawTelemetryEffect({
        ctx,
        vw,
        vh,
        dt,
        elapsed,
        isLight,
        accRgb,
        nodes,
        pointer,
      });

    const extraCtx = (dt: number) => ({ ctx, vw, vh, dt, elapsed, isLight, accRgb, pointer });
    const drawMatrix = (dt: number) => drawMatrixEffect(extraState, extraCtx(dt));
    const drawSakura = (dt: number) => drawSakuraEffect(extraState, extraCtx(dt));
    const drawFireflies = (dt: number) => drawFirefliesEffect(extraState, extraCtx(dt));
    const drawStars = (dt: number) => drawStarsEffect(extraState, extraCtx(dt));

    const tick = (now: number) => {
      if (paused || document.hidden) {
        rafId = null;
        return;
      }

      // Pace slow effects (ambient/telemetry/matrix/stars/fireflies) & unfocused snow/rain to ~30 FPS
      // (exact 2:1 divisor of 60Hz/120Hz -> zero judder, ~50% lower GPU/CPU load).
      const minFrameMs =
        effectMode === 'ambient' ||
        effectMode === 'telemetry' ||
        effectMode === 'matrix' ||
        effectMode === 'stars' ||
        effectMode === 'fireflies' ||
        !windowFocused
          ? 31
          : 0;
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
      else if (effectMode === 'matrix') drawMatrix(dt);
      else if (effectMode === 'sakura') drawSakura(dt);
      else if (effectMode === 'fireflies') drawFireflies(dt);
      else if (effectMode === 'stars') drawStars(dt);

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
      if (next.activePage !== prev.activePage) {
        surfacesNeedRectSync = true;
        scheduleSurfaceRefresh();
      }
    });
    document.addEventListener('visibilitychange', onVisibilityChange);
    startLoop();

    return () => {
      if (rafId !== null) window.cancelAnimationFrame(rafId);
      if (refreshTimer !== null) window.clearTimeout(refreshTimer);
      setSnowDragLock(false);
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
      window.removeEventListener('pointercancel', onPointerCancel);
      document.documentElement.removeEventListener('pointerleave', onPointerLeave);
      window.removeEventListener('blur', onPointerLeave);
      document.removeEventListener('selectstart', onSelectStart);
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
