export interface SnowSurface {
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

export interface SnowFlake {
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

export interface SnowPuff {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  life: number;
  maxLife: number;
  sparkle: boolean;
}

export interface SnowBall {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  angle: number;
  grounded: boolean;
}

export interface Snowman {
  x: number;
  y: number;
  tiers: 2 | 3;
  rBot: number;
  rMid: number;
  rHead: number;
  scale: number;
  spawnT: number;
  phase: number;
  tilt: number;
  vx: number;
  vy: number;
  squash: number;
  grounded: boolean;
  scarfPhase: number;
}

export interface RainDrop {
  x: number;
  y: number;
  len: number;
  speed: number;
  alpha: number;
  layer: number;
  accented: boolean;
}

export interface RainRipple {
  x: number;
  y: number;
  r: number;
  maxR: number;
  alpha: number;
  accented: boolean;
}

export interface RainSplashDrop {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  life: number;
  maxLife: number;
  accented: boolean;
}

export interface StarlightMote {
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

export interface TelemetryNode {
  x: number;
  y: number;
  vx: number;
  vy: number;
}

export function parseColorRgb(
  color: string,
  fallback: [number, number, number],
): [number, number, number] {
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

export function angleDiffPositive(target: number, source: number): number {
  const twoPi = Math.PI * 2;
  return (((source - target) % twoPi) + twoPi) % twoPi;
}

export function createSnowSprites(
  isLight: boolean,
): [HTMLCanvasElement, HTMLCanvasElement, HTMLCanvasElement] {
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
