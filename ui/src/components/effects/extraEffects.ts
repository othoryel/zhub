export interface MatrixStream {
  x: number;
  y: number;
  speed: number;
  len: number;
  fontSize: number;
  chars: string[];
  changeTimer: number;
  alpha: number;
}

export interface SakuraPetal {
  x: number;
  y: number;
  vx: number;
  vy: number;
  size: number;
  angle: number;
  spin: number;
  tumble: number;
  tumbleSpeed: number;
  swayPhase: number;
  alpha: number;
  tint: number;
}

export interface Firefly {
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  phase: number;
  pulseSpeed: number;
  wanderAngle: number;
  accented: boolean;
}

export interface StarDot {
  x: number;
  y: number;
  r: number;
  depth: number;
  phase: number;
  twinkleSpeed: number;
  tinted: boolean;
}

export interface ShootingStar {
  x: number;
  y: number;
  vx: number;
  vy: number;
  len: number;
  life: number;
  maxLife: number;
}

export interface ExtraEffectPointer {
  x: number;
  y: number;
  vx: number;
  vy: number;
  active: boolean;
}

export interface ExtraEffectContext {
  ctx: CanvasRenderingContext2D;
  vw: number;
  vh: number;
  dt: number;
  elapsed: number;
  isLight: boolean;
  accRgb: [number, number, number];
  pointer: ExtraEffectPointer;
}

export interface ExtraEffectsState {
  matrixStreams: MatrixStream[];
  sakuraPetals: SakuraPetal[];
  fireflies: Firefly[];
  stars: StarDot[];
  shootingStars: ShootingStar[];
  nextMeteorIn: number;
  sakuraSpritesKey: string;
  sakuraSprites: HTMLCanvasElement[];
  fireflySpritesKey: string;
  fireflyWarmSprite: HTMLCanvasElement | null;
  fireflyAccentSprite: HTMLCanvasElement | null;
}

const SAKURA_SPRITE_SIZE = 40;
const FIREFLY_SPRITE_SIZE = 48;

function ensureSakuraSprites(state: ExtraEffectsState, isLight: boolean): HTMLCanvasElement[] {
  const key = isLight ? 'light' : 'dark';
  if (state.sakuraSpritesKey === key && state.sakuraSprites.length === 4) {
    return state.sakuraSprites;
  }
  state.sakuraSpritesKey = key;
  state.sakuraSprites = [];
  if (typeof document === 'undefined') return state.sakuraSprites;

  const tints = [0.1, 0.38, 0.68, 0.95];
  const half = SAKURA_SPRITE_SIZE / 2;
  const s = 15;
  for (const tint of tints) {
    const c = document.createElement('canvas');
    c.width = SAKURA_SPRITE_SIZE;
    c.height = SAKURA_SPRITE_SIZE;
    const gctx = c.getContext('2d');
    if (gctx) {
      const r = isLight ? 236 : 255;
      const g = Math.round((isLight ? 142 : 182) + tint * 34);
      const b = Math.round((isLight ? 172 : 206) + tint * 28);
      gctx.translate(half, half);
      const grad = gctx.createRadialGradient(-s * 0.2, -s * 0.2, 0.5, 0, 0, s * 1.15);
      grad.addColorStop(0, 'rgba(255, 245, 250, 0.95)');
      grad.addColorStop(0.55, `rgba(${r}, ${g}, ${b}, 0.85)`);
      grad.addColorStop(1, `rgba(${r}, ${g - 26}, ${b - 12}, 0.35)`);
      gctx.fillStyle = grad;
      gctx.beginPath();
      gctx.moveTo(0, s * 0.85);
      gctx.bezierCurveTo(-s * 0.95, s * 0.35, -s * 0.9, -s * 0.75, -s * 0.18, -s * 0.9);
      gctx.lineTo(0, -s * 0.55);
      gctx.lineTo(s * 0.18, -s * 0.9);
      gctx.bezierCurveTo(s * 0.9, -s * 0.75, s * 0.95, s * 0.35, 0, s * 0.85);
      gctx.closePath();
      gctx.fill();
    }
    state.sakuraSprites.push(c);
  }
  return state.sakuraSprites;
}

function buildGlowSprite(rgb: [number, number, number]): HTMLCanvasElement | null {
  if (typeof document === 'undefined') return null;
  const c = document.createElement('canvas');
  c.width = FIREFLY_SPRITE_SIZE;
  c.height = FIREFLY_SPRITE_SIZE;
  const gctx = c.getContext('2d');
  if (!gctx) return null;
  const half = FIREFLY_SPRITE_SIZE / 2;
  const grad = gctx.createRadialGradient(half, half, 0, half, half, half);
  grad.addColorStop(0, 'rgba(255, 255, 240, 0.92)');
  grad.addColorStop(0.28, `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, 0.55)`);
  grad.addColorStop(1, `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, 0)`);
  gctx.fillStyle = grad;
  gctx.beginPath();
  gctx.arc(half, half, half, 0, Math.PI * 2);
  gctx.fill();
  return c;
}

function ensureFireflySprites(
  state: ExtraEffectsState,
  isLight: boolean,
  accRgb: [number, number, number],
  warmRgb: [number, number, number],
): void {
  const key = `${isLight ? 'l' : 'd'}:${accRgb[0]},${accRgb[1]},${accRgb[2]}`;
  if (state.fireflySpritesKey === key && state.fireflyWarmSprite && state.fireflyAccentSprite) {
    return;
  }
  state.fireflySpritesKey = key;
  state.fireflyWarmSprite = buildGlowSprite(warmRgb);
  state.fireflyAccentSprite = buildGlowSprite(accRgb);
}

const MATRIX_GLYPHS =
  'アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン0123456789ABCDEF';

function randomMatrixGlyph(): string {
  return MATRIX_GLYPHS[Math.floor(Math.random() * MATRIX_GLYPHS.length)];
}

export function mixRgb(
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

function spawnSakuraPetal(vw: number, vh: number, randomY: boolean): SakuraPetal {
  return {
    x: Math.random() * (vw + 120) - 60,
    y: randomY ? Math.random() * vh : -18 - Math.random() * 50,
    vx: 14 + Math.random() * 22,
    vy: 24 + Math.random() * 28,
    size: 5 + Math.random() * 5.5,
    angle: Math.random() * Math.PI * 2,
    spin: (Math.random() - 0.5) * 1.6,
    tumble: Math.random() * Math.PI * 2,
    tumbleSpeed: 1.4 + Math.random() * 2.2,
    swayPhase: Math.random() * Math.PI * 2,
    alpha: 0.45 + Math.random() * 0.4,
    tint: Math.random(),
  };
}

export function createExtraEffectsState(
  mode: string,
  vw: number,
  vh: number,
): ExtraEffectsState {
  const state: ExtraEffectsState = {
    matrixStreams: [],
    sakuraPetals: [],
    fireflies: [],
    stars: [],
    shootingStars: [],
    nextMeteorIn: 1.6 + Math.random() * 2.4,
    sakuraSpritesKey: '',
    sakuraSprites: [],
    fireflySpritesKey: '',
    fireflyWarmSprite: null,
    fireflyAccentSprite: null,
  };

  if (mode === 'matrix') {
    const cols = Math.max(22, Math.min(64, Math.floor(vw / 24)));
    const colStep = vw / cols;
    for (let i = 0; i < cols; i += 1) {
      const len = 8 + Math.floor(Math.random() * 14);
      const chars: string[] = [];
      for (let k = 0; k < len; k += 1) chars.push(randomMatrixGlyph());
      state.matrixStreams.push({
        x: i * colStep + colStep * 0.5,
        y: Math.random() * (vh + 260) - 260,
        speed: 75 + Math.random() * 145,
        len,
        fontSize: Math.random() < 0.3 ? 11 : 13,
        chars,
        changeTimer: Math.random() * 0.14,
        alpha: 0.35 + Math.random() * 0.45,
      });
    }
  } else if (mode === 'sakura') {
    const count = Math.min(68, Math.max(32, Math.floor((vw * vh) / 20000)));
    for (let i = 0; i < count; i += 1) {
      state.sakuraPetals.push(spawnSakuraPetal(vw, vh, true));
    }
  } else if (mode === 'fireflies') {
    const count = Math.min(54, Math.max(26, Math.floor((vw * vh) / 26000)));
    for (let i = 0; i < count; i += 1) {
      state.fireflies.push({
        x: Math.random() * vw,
        y: Math.random() * vh,
        vx: (Math.random() - 0.5) * 24,
        vy: (Math.random() - 0.5) * 24,
        r: 1.8 + Math.random() * 2.2,
        phase: Math.random() * Math.PI * 2,
        pulseSpeed: 1.1 + Math.random() * 1.8,
        wanderAngle: Math.random() * Math.PI * 2,
        accented: Math.random() < 0.35,
      });
    }
  } else if (mode === 'stars') {
    const count = Math.min(130, Math.max(68, Math.floor((vw * vh) / 11000)));
    for (let i = 0; i < count; i += 1) {
      const depth = Math.random();
      state.stars.push({
        x: Math.random() * vw,
        y: Math.random() * vh,
        r: 0.65 + depth * 1.45,
        depth,
        phase: Math.random() * Math.PI * 2,
        twinkleSpeed: 0.9 + Math.random() * 2.4,
        tinted: Math.random() < 0.25,
      });
    }
  }

  return state;
}

export function resizeExtraEffectsState(
  state: ExtraEffectsState,
  mode: string,
  prevVw: number,
  prevVh: number,
  nextVw: number,
  nextVh: number,
): void {
  if (nextVw < 1 || nextVh < 1) return;

  if (mode === 'matrix') {
    const cols = Math.max(22, Math.min(64, Math.floor(nextVw / 24)));
    const colStep = nextVw / cols;
    const streams = state.matrixStreams;
    const keep = Math.min(streams.length, cols);
    for (let i = 0; i < keep; i += 1) {
      streams[i].x = i * colStep + colStep * 0.5;
    }
    if (cols < streams.length) {
      streams.length = cols;
    } else {
      for (let i = keep; i < cols; i += 1) {
        const len = 8 + Math.floor(Math.random() * 14);
        const chars: string[] = [];
        for (let k = 0; k < len; k += 1) chars.push(randomMatrixGlyph());
        streams.push({
          x: i * colStep + colStep * 0.5,
          y: Math.random() * (nextVh + 260) - 260,
          speed: 75 + Math.random() * 145,
          len,
          fontSize: Math.random() < 0.3 ? 11 : 13,
          chars,
          changeTimer: Math.random() * 0.14,
          alpha: 0.35 + Math.random() * 0.45,
        });
      }
    }
  } else if (mode === 'stars') {
    const stars = state.stars;
    const scaleX = prevVw > 0 ? nextVw / prevVw : 0;
    const scaleY = prevVh > 0 ? nextVh / prevVh : 0;
    for (let i = 0; i < stars.length; i += 1) {
      stars[i].x = scaleX > 0 ? stars[i].x * scaleX : Math.random() * nextVw;
      stars[i].y = scaleY > 0 ? stars[i].y * scaleY : Math.random() * nextVh;
    }
    const targetCount = Math.min(130, Math.max(68, Math.floor((nextVw * nextVh) / 11000)));
    if (targetCount < stars.length) {
      stars.length = targetCount;
    } else {
      for (let i = stars.length; i < targetCount; i += 1) {
        const depth = Math.random();
        stars.push({
          x: Math.random() * nextVw,
          y: Math.random() * nextVh,
          r: 0.65 + depth * 1.45,
          depth,
          phase: Math.random() * Math.PI * 2,
          twinkleSpeed: 0.9 + Math.random() * 2.4,
          tinted: Math.random() < 0.25,
        });
      }
    }
  }
}

export function drawMatrixEffect(
  state: ExtraEffectsState,
  { ctx, vh, dt, isLight, accRgb, pointer }: ExtraEffectContext,
): void {
  const [accR, accG, accB] = accRgb;
  const trailRgb: [number, number, number] = isLight
    ? mixRgb([24, 130, 82], [accR, accG, accB], 0.35)
    : mixRgb([46, 226, 138], [accR, accG, accB], 0.28);
  const headRgb: [number, number, number] = isLight ? [15, 76, 52] : [224, 255, 238];

  ctx.save();
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';

  for (let i = 0; i < state.matrixStreams.length; i += 1) {
    const s = state.matrixStreams[i];
    s.y += s.speed * dt;
    s.changeTimer -= dt;
    if (s.changeTimer <= 0) {
      s.changeTimer = 0.07 + Math.random() * 0.1;
      const idx = Math.floor(Math.random() * s.chars.length);
      s.chars[idx] = randomMatrixGlyph();
    }

    const totalH = s.len * (s.fontSize + 2);
    if (s.y - totalH > vh + 24) {
      s.y = -20 - Math.random() * 140;
      s.speed = 75 + Math.random() * 145;
    }

    const nearPointer =
      pointer.active && Math.abs(s.x - pointer.x) < 88 && Math.abs(s.y - pointer.y) < 120;
    ctx.font = `500 ${s.fontSize}px ui-monospace, "JetBrains Mono", monospace`;

    for (let k = 0; k < s.len; k += 1) {
      const cy = s.y - k * (s.fontSize + 2);
      if (cy < -16 || cy > vh + 16) continue;
      const fade = Math.pow(1 - k / s.len, 1.5);
      if (k === 0) {
        const a = Math.min(0.95, s.alpha * (nearPointer ? 1.35 : 1.1));
        ctx.fillStyle = `rgba(${headRgb[0]}, ${headRgb[1]}, ${headRgb[2]}, ${a})`;
      } else {
        const a = fade * s.alpha * (nearPointer ? 0.85 : 0.56);
        ctx.fillStyle = `rgba(${trailRgb[0]}, ${trailRgb[1]}, ${trailRgb[2]}, ${a})`;
      }
      ctx.fillText(s.chars[k], s.x, cy);
    }
  }
  ctx.restore();
}

export function drawSakuraEffect(
  state: ExtraEffectsState,
  { ctx, vw, vh, dt, elapsed, isLight, pointer }: ExtraEffectContext,
): void {
  const breeze = Math.sin(elapsed * 0.55) * 18 + Math.cos(elapsed * 0.23) * 10;
  const sprites = ensureSakuraSprites(state, isLight);
  ctx.save();
  for (let i = 0; i < state.sakuraPetals.length; i += 1) {
    const p = state.sakuraPetals[i];
    p.swayPhase += dt * 1.45;
    p.angle += p.spin * dt;
    p.tumble += p.tumbleSpeed * dt;

    let pushX = 0;
    let pushY = 0;
    if (pointer.active) {
      const dx = p.x - pointer.x;
      const dy = p.y - pointer.y;
      const d = Math.hypot(dx, dy);
      if (d < 130 && d > 1) {
        const f = (1 - d / 130) * 95;
        pushX = (dx / d) * f + pointer.vx * 1.4;
        pushY = (dy / d) * f + pointer.vy * 1.4;
      }
    }

    p.x += (p.vx + breeze + Math.sin(p.swayPhase) * 18 + pushX) * dt;
    p.y += (p.vy + Math.cos(p.swayPhase * 0.7) * 6 + pushY) * dt;

    if (p.y > vh + 24 || p.x > vw + 50 || p.x < -70) {
      Object.assign(p, spawnSakuraPetal(vw, vh, false));
      if (p.x > vw + 40) p.x = -20;
    }

    const scaleY = 0.35 + Math.abs(Math.cos(p.tumble)) * 0.65;

    ctx.save();
    ctx.translate(p.x, p.y);
    ctx.rotate(p.angle);
    ctx.scale(1, scaleY);

    if (sprites.length > 0) {
      const spriteIdx = Math.min(sprites.length - 1, Math.floor(p.tint * sprites.length));
      const drawSize = (p.size / 15) * SAKURA_SPRITE_SIZE;
      ctx.globalAlpha = p.alpha;
      ctx.drawImage(sprites[spriteIdx], -drawSize / 2, -drawSize / 2, drawSize, drawSize);
    } else {
      const r = isLight ? 236 : 255;
      const g = Math.round((isLight ? 142 : 182) + p.tint * 34);
      const b = Math.round((isLight ? 172 : 206) + p.tint * 28);
      ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${p.alpha * 0.85})`;
      const s = p.size;
      ctx.beginPath();
      ctx.moveTo(0, s * 0.85);
      ctx.bezierCurveTo(-s * 0.95, s * 0.35, -s * 0.9, -s * 0.75, -s * 0.18, -s * 0.9);
      ctx.lineTo(0, -s * 0.55);
      ctx.lineTo(s * 0.18, -s * 0.9);
      ctx.bezierCurveTo(s * 0.9, -s * 0.75, s * 0.95, s * 0.35, 0, s * 0.85);
      ctx.closePath();
      ctx.fill();
    }
    ctx.restore();
  }
  ctx.restore();
}

export function drawFirefliesEffect(
  state: ExtraEffectsState,
  { ctx, vw, vh, dt, isLight, accRgb, pointer }: ExtraEffectContext,
): void {
  const [accR, accG, accB] = accRgb;
  const warmRgb: [number, number, number] = isLight ? [217, 140, 28] : [255, 224, 118];
  ensureFireflySprites(state, isLight, accRgb, warmRgb);

  ctx.save();
  for (let i = 0; i < state.fireflies.length; i += 1) {
    const f = state.fireflies[i];
    f.phase += f.pulseSpeed * dt;
    f.wanderAngle += (Math.random() - 0.5) * 2.4 * dt;

    let ax = Math.cos(f.wanderAngle) * 18;
    let ay = Math.sin(f.wanderAngle) * 18;

    if (pointer.active) {
      const dx = pointer.x - f.x;
      const dy = pointer.y - f.y;
      const d = Math.hypot(dx, dy);
      if (d < 220 && d > 28) {
        const pull = (1 - d / 220) * 32;
        ax += (dx / d) * pull - (dy / d) * pull * 0.55;
        ay += (dy / d) * pull + (dx / d) * pull * 0.55;
      }
    }

    f.vx = (f.vx + ax * dt) * Math.max(0, 1 - dt * 1.1);
    f.vy = (f.vy + ay * dt) * Math.max(0, 1 - dt * 1.1);
    const speed = Math.hypot(f.vx, f.vy);
    if (speed > 44) {
      f.vx = (f.vx / speed) * 44;
      f.vy = (f.vy / speed) * 44;
    }

    f.x += f.vx * dt;
    f.y += f.vy * dt;
    if (f.x < -20) f.x = vw + 20;
    else if (f.x > vw + 20) f.x = -20;
    if (f.y < -20) f.y = vh + 20;
    else if (f.y > vh + 20) f.y = -20;

    const pulse = 0.28 + 0.72 * (0.5 + 0.5 * Math.sin(f.phase));
    const haloR = f.r * (4.2 + pulse * 3.2);
    const sprite = f.accented ? state.fireflyAccentSprite : state.fireflyWarmSprite;
    if (sprite) {
      ctx.globalAlpha = pulse;
      ctx.drawImage(sprite, f.x - haloR, f.y - haloR, haloR * 2, haloR * 2);
    } else {
      const rgb = f.accented ? [accR, accG, accB] : warmRgb;
      ctx.globalAlpha = 1;
      ctx.fillStyle = `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${0.6 * pulse})`;
      ctx.beginPath();
      ctx.arc(f.x, f.y, haloR * 0.5, 0, Math.PI * 2);
      ctx.fill();
    }
  }
  ctx.restore();
}

export function drawStarsEffect(
  state: ExtraEffectsState,
  { ctx, vw, vh, dt, isLight, accRgb, pointer }: ExtraEffectContext,
): void {
  const [accR, accG, accB] = accRgb;
  const baseRgb: [number, number, number] = isLight ? [72, 96, 138] : [236, 244, 255];
  const parX = pointer.active ? (pointer.x / Math.max(1, vw) - 0.5) * 18 : 0;
  const parY = pointer.active ? (pointer.y / Math.max(1, vh) - 0.5) * 14 : 0;

  ctx.save();
  for (let i = 0; i < state.stars.length; i += 1) {
    const s = state.stars[i];
    s.phase += s.twinkleSpeed * dt;
    const twinkle = 0.3 + 0.7 * (0.5 + 0.5 * Math.sin(s.phase));
    const sx = (((s.x - parX * s.depth) % vw) + vw) % vw;
    const sy = (((s.y - parY * s.depth) % vh) + vh) % vh;
    const rgb = s.tinted ? [accR, accG, accB] : baseRgb;
    const a = twinkle * (0.28 + s.depth * 0.58);

    ctx.fillStyle = `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${a})`;
    ctx.beginPath();
    ctx.arc(sx, sy, s.r, 0, Math.PI * 2);
    ctx.fill();

    if (s.depth > 0.78 && twinkle > 0.72) {
      const gl = s.r * 3.4 * twinkle;
      ctx.strokeStyle = `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${a * 0.55})`;
      ctx.lineWidth = 0.8;
      ctx.beginPath();
      ctx.moveTo(sx - gl, sy);
      ctx.lineTo(sx + gl, sy);
      ctx.moveTo(sx, sy - gl);
      ctx.lineTo(sx, sy + gl);
      ctx.stroke();
    }
  }

  state.nextMeteorIn -= dt;
  if (state.nextMeteorIn <= 0 && state.shootingStars.length < 2) {
    state.nextMeteorIn = 2.6 + Math.random() * 4.2;
    const speed = 520 + Math.random() * 280;
    const angle = Math.PI * (0.14 + Math.random() * 0.16);
    state.shootingStars.push({
      x: Math.random() * vw * 0.85,
      y: Math.random() * vh * 0.42,
      vx: Math.cos(angle) * speed,
      vy: Math.sin(angle) * speed,
      len: 75 + Math.random() * 65,
      life: 0,
      maxLife: 0.65 + Math.random() * 0.45,
    });
  }

  for (let i = state.shootingStars.length - 1; i >= 0; i -= 1) {
    const m = state.shootingStars[i];
    m.life += dt;
    m.x += m.vx * dt;
    m.y += m.vy * dt;
    if (m.life >= m.maxLife || m.x > vw + 120 || m.y > vh + 120) {
      state.shootingStars.splice(i, 1);
      continue;
    }
    const tLife = Math.sin((m.life / m.maxLife) * Math.PI);
    const norm = Math.hypot(m.vx, m.vy) || 1;
    const tx = m.x - (m.vx / norm) * m.len;
    const ty = m.y - (m.vy / norm) * m.len;
    const grad = ctx.createLinearGradient(m.x, m.y, tx, ty);
    grad.addColorStop(0, `rgba(255, 255, 255, ${0.9 * tLife})`);
    grad.addColorStop(0.35, `rgba(${accR}, ${accG}, ${accB}, ${0.55 * tLife})`);
    grad.addColorStop(1, `rgba(${accR}, ${accG}, ${accB}, 0)`);
    ctx.strokeStyle = grad;
    ctx.lineWidth = 1.8;
    ctx.lineCap = 'round';
    ctx.beginPath();
    ctx.moveTo(m.x, m.y);
    ctx.lineTo(tx, ty);
    ctx.stroke();
  }
  ctx.restore();
}
