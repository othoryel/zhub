import {
  angleDiffPositive,
  type RainDrop,
  type RainRipple,
  type RainSplashDrop,
  type SnowSurface,
  type StarlightMote,
  type TelemetryNode,
} from './canvasHelpers';
import type { ExtraEffectPointer } from './extraEffects';

export interface RainDrawParams {
  ctx: CanvasRenderingContext2D;
  vw: number;
  vh: number;
  dt: number;
  isLight: boolean;
  drops: RainDrop[];
  ripples: RainRipple[];
  splashDrops: RainSplashDrop[];
  cachedSurfaces: SnowSurface[];
  rainAccentRgb: [number, number, number];
  slateRgb: [number, number, number];
  spawnRainDrop: (randomY: boolean) => RainDrop;
}

export function drawRainEffect({
  ctx,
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
}: RainDrawParams): void {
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
}

export interface AmbientDrawParams {
  ctx: CanvasRenderingContext2D;
  vw: number;
  vh: number;
  dt: number;
  elapsed: number;
  isLight: boolean;
  accRgb: [number, number, number];
  washOrb2Rgb: [number, number, number];
  washOrb3Rgb: [number, number, number];
  inkRgb: [number, number, number];
  motes: StarlightMote[];
  pointer: ExtraEffectPointer;
}

export function drawAmbientEffect({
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
}: AmbientDrawParams): void {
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
}

export interface TelemetryDrawParams {
  ctx: CanvasRenderingContext2D;
  vw: number;
  vh: number;
  dt: number;
  elapsed: number;
  isLight: boolean;
  accRgb: [number, number, number];
  nodes: TelemetryNode[];
  pointer: ExtraEffectPointer;
}

export function drawTelemetryEffect({
  ctx,
  vw,
  vh,
  dt,
  elapsed,
  isLight,
  accRgb,
  nodes,
  pointer,
}: TelemetryDrawParams): void {
  const [accR, accG, accB] = accRgb;
  const radarCx = vw > 720 ? 228 + (vw - 228) * 0.5 : vw * 0.5;
  const radarCy = vh * 0.5;
  const radarRadius = Math.min(Math.max(vw - 228, 320), vh) * 0.48;
  const sweepAngle = (elapsed * 0.34) % (Math.PI * 2);
  const trailArc = 0.88;

  const ringAlphas = isLight ? [0.065, 0.05, 0.038] : [0.065, 0.048, 0.035];
  const ringScales = [0.42, 0.72, 1.0];
  ctx.lineWidth = 1;
  for (let i = 0; i < ringScales.length; i += 1) {
    ctx.strokeStyle = `rgba(${accR}, ${accG}, ${accB}, ${ringAlphas[i]})`;
    ctx.beginPath();
    ctx.arc(radarCx, radarCy, radarRadius * ringScales[i], 0, Math.PI * 2);
    ctx.stroke();
  }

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

  const spacing = 44;
  const baseDotAlpha = isLight ? 0.085 : 0.078;
  let colIdx = 0;
  for (let gx = spacing / 2; gx < vw; gx += spacing) {
    let rowIdx = 0;
    for (let gy = spacing / 2; gy < vh; gy += spacing) {
      let a = baseDotAlpha;
      let size = 1;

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

  for (const n of nodes) {
    n.x += n.vx * dt;
    n.y += n.vy * dt;
    if (n.x < 0 || n.x > vw) {
      n.x = Math.max(0, Math.min(vw, n.x));
      n.vx *= -1;
    }
    if (n.y < 0 || n.y > vh) {
      n.y = Math.max(0, Math.min(vh, n.y));
      n.vy *= -1;
    }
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
}
