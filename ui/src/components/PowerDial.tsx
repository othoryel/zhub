import { useCallback, useId, useRef, useState } from 'react';

export interface PowerDialProps {
  active: boolean;
  busy?: boolean;
  mode: string;
  label: string;
  sublabel?: string;
  title?: string;
  disabled?: boolean;
  onToggle: () => void;
}

const TICK_COUNT = 60;
const SIZE = 224;
const CENTER = SIZE / 2;
const OUTER_BEZEL_R = 109.5;
const OUTER_TICK_R = 105.5;
const RING_R = 86;
const RING_CIRC = 2 * Math.PI * RING_R;
const DISC_R = 72;
const INNER_CHAMFER_R = 65;

export function PowerDial({
  active,
  busy = false,
  mode,
  label,
  sublabel,
  title,
  disabled = false,
  onToggle,
}: PowerDialProps) {
  const wrapRef = useRef<HTMLButtonElement | null>(null);
  const [glintAngle, setGlintAngle] = useState<number | null>(null);
  const uid = useId().replace(/:/g, '');
  const coreGradId = `dial-core-${uid}`;
  const glintGradId = `dial-glint-${uid}`;
  const discRimGradId = `dial-rim-${uid}`;

  const handlePointerMove = useCallback(
    (e: React.PointerEvent<HTMLButtonElement>) => {
      if (disabled) return;
      const el = wrapRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      const rad = Math.atan2(e.clientY - cy, e.clientX - cx);
      setGlintAngle((rad * 180) / Math.PI + 90);
    },
    [disabled],
  );

  const handlePointerLeave = useCallback(() => {
    setGlintAngle(null);
  }, []);

  const statusDotColor = active
    ? mode === 'vpn'
      ? 'var(--accent)'
      : 'var(--status-ok)'
    : 'var(--text-muted)';

  return (
    <div className="flex flex-col items-center select-none">
      <div className="relative flex items-center justify-center">
        {/* Soft radial atmospheric halo synced to --accent when active */}
        <div
          aria-hidden="true"
          className={`pointer-events-none absolute -inset-9 rounded-full transition-[opacity,transform] duration-[320ms] ease-[var(--ease-out)] ${
            active ? 'opacity-100 scale-100' : 'opacity-0 scale-90'
          }`}
          style={{
            background:
              'radial-gradient(circle, color-mix(in srgb, var(--accent) 22%, transparent) 0%, color-mix(in srgb, var(--accent) 9%, transparent) 42%, transparent 72%)',
          }}
        />

        <button
          ref={wrapRef}
          type="button"
          disabled={disabled}
          onClick={onToggle}
          onPointerMove={handlePointerMove}
          onPointerLeave={handlePointerLeave}
          aria-pressed={active}
          aria-busy={busy}
          aria-label={title || label}
          title={title || label}
          className="group relative z-10 w-[224px] h-[224px] rounded-full flex items-center justify-center transition-[transform,opacity] duration-[160ms] ease-[var(--ease-out)] hover:scale-[1.015] disabled:hover:scale-100 active:scale-[0.97] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)]"
        >
          <svg
            width={SIZE}
            height={SIZE}
            viewBox={`0 0 ${SIZE} ${SIZE}`}
            className="w-full h-full"
            aria-hidden="true"
          >
            <defs>
              <linearGradient id={glintGradId} x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="currentColor" stopOpacity="0" />
                <stop offset="50%" stopColor="currentColor" stopOpacity="0.52" />
                <stop offset="100%" stopColor="currentColor" stopOpacity="0" />
              </linearGradient>
              <radialGradient id={coreGradId} cx="50%" cy="24%" r="82%">
                <stop offset="0%" stopColor="var(--bg-elevated)" />
                <stop offset="56%" stopColor="var(--bg-card)" />
                <stop offset="100%" stopColor="var(--bg-input)" />
              </radialGradient>
              <linearGradient id={discRimGradId} x1="0%" y1="0%" x2="0%" y2="100%">
                <stop offset="0%" stopColor="var(--text-primary)" stopOpacity="0.16" />
                <stop offset="45%" stopColor="var(--text-primary)" stopOpacity="0.03" />
                <stop offset="100%" stopColor="var(--text-primary)" stopOpacity="0" />
              </linearGradient>
            </defs>

            {/* Outer machined bezel hairline */}
            <circle
              cx={CENTER}
              cy={CENTER}
              r={OUTER_BEZEL_R}
              fill="none"
              stroke={active ? 'var(--accent)' : 'var(--border-subtle)'}
              strokeOpacity={active ? 0.28 : 1}
              strokeWidth="1"
            />

            {/* 60 ultra-crisp calibration ticks (12 major) */}
            <g>
              {Array.from({ length: TICK_COUNT }).map((_, i) => {
                const angleDeg = i * (360 / TICK_COUNT) - 90;
                const rad = (angleDeg * Math.PI) / 180;
                const major = i % 5 === 0;
                const len = major ? 8 : 4;
                const x1 = CENTER + Math.cos(rad) * (OUTER_TICK_R - len);
                const y1 = CENTER + Math.sin(rad) * (OUTER_TICK_R - len);
                const x2 = CENTER + Math.cos(rad) * OUTER_TICK_R;
                const y2 = CENTER + Math.sin(rad) * OUTER_TICK_R;
                const lit = active && !busy;
                return (
                  <line
                    key={i}
                    x1={x1}
                    y1={y1}
                    x2={x2}
                    y2={y2}
                    stroke={lit ? 'var(--accent)' : 'var(--border-strong)'}
                    strokeWidth={major ? 1.25 : 1}
                    strokeLinecap="butt"
                    opacity={lit ? (major ? 0.92 : 0.42) : major ? 0.75 : 0.38}
                  />
                );
              })}
            </g>

            {/* Recessed track ring */}
            <circle
              cx={CENTER}
              cy={CENTER}
              r={RING_R}
              fill="none"
              stroke="var(--border-subtle)"
              strokeWidth="2.5"
            />

            {/* Solid status arc when active (non-busy) */}
            <circle
              cx={CENTER}
              cy={CENTER}
              r={RING_R}
              fill="none"
              stroke="var(--accent)"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeDasharray={RING_CIRC}
              strokeDashoffset={active && !busy ? 0 : RING_CIRC}
              transform={`rotate(-90 ${CENTER} ${CENTER})`}
              style={{
                transition:
                  'stroke-dashoffset 380ms cubic-bezier(0.22, 1, 0.36, 1), opacity 200ms cubic-bezier(0.22, 1, 0.36, 1)',
                opacity: active && !busy ? 0.92 : 0,
              }}
            />

            {/* Subtle recessed trench shadow around chamfered disc */}
            <circle
              cx={CENTER}
              cy={CENTER + 1.5}
              r={DISC_R + 1.5}
              fill="none"
              stroke="rgba(0, 0, 0, 0.24)"
              strokeWidth="3"
              opacity={0.7}
            />

            {/* Chamfered inner anodized graphite disc */}
            <circle
              cx={CENTER}
              cy={CENTER}
              r={DISC_R}
              fill={`url(#${coreGradId})`}
              stroke={active ? 'var(--accent)' : 'var(--border-strong)'}
              strokeOpacity={active ? 0.65 : 1}
              strokeWidth="1.15"
            />

            {/* Subtle top specular rim inside disc */}
            <circle
              cx={CENTER}
              cy={CENTER}
              r={DISC_R - 1}
              fill="none"
              stroke={`url(#${discRimGradId})`}
              strokeWidth="1"
            />

            {/* Inner machined chamfer ring */}
            <circle
              cx={CENTER}
              cy={CENTER}
              r={INNER_CHAMFER_R}
              fill="none"
              stroke={active ? 'var(--accent)' : 'var(--border-subtle)'}
              strokeOpacity={active ? 0.22 : 1}
              strokeWidth="1"
            />

            {/* Cursor-tracking subtle specular rim glint */}
            <g
              className="text-[var(--text-primary)]"
              style={{
                opacity: glintAngle !== null ? 0.72 : 0.24,
                transition: 'opacity 180ms cubic-bezier(0.22, 1, 0.36, 1)',
              }}
              transform={`rotate(${glintAngle ?? -35} ${CENTER} ${CENTER})`}
            >
              <path
                d={`M ${CENTER - 33} ${CENTER - 64} A ${DISC_R} ${DISC_R} 0 0 1 ${CENTER + 33} ${CENTER - 64}`}
                fill="none"
                stroke={`url(#${glintGradId})`}
                strokeWidth="1.75"
                strokeLinecap="round"
              />
            </g>

            {/* Crisp center power glyph */}
            <g
              strokeWidth="2.4"
              strokeLinecap="round"
              fill="none"
              className={
                active
                  ? 'stroke-[var(--accent)] transition-colors duration-[160ms] ease-[var(--ease-out)]'
                  : 'stroke-[var(--text-secondary)] group-hover:stroke-[var(--text-primary)] transition-colors duration-[160ms] ease-[var(--ease-out)]'
              }
              style={{ opacity: busy ? 0.45 : 1 }}
            >
              <line x1={CENTER} y1={CENTER - 23} x2={CENTER} y2={CENTER - 4} />
              <path
                d={`M ${CENTER - 14} ${CENTER - 13.8} A 19.5 19.5 0 1 0 ${CENTER + 14} ${CENTER - 13.8}`}
              />
            </g>
          </svg>

          {/* Quiet sweeping progress arc shown strictly when busy */}
          {busy && (
            <svg
              width={SIZE}
              height={SIZE}
              viewBox={`0 0 ${SIZE} ${SIZE}`}
              className="pointer-events-none absolute inset-0 animate-spin"
              style={{ animationDuration: '1.1s' }}
              aria-hidden="true"
            >
              <circle
                cx={CENTER}
                cy={CENTER}
                r={RING_R}
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2"
                strokeLinecap="round"
                strokeDasharray={RING_CIRC}
                strokeDashoffset={RING_CIRC * (1 - 0.28)}
                transform={`rotate(-90 ${CENTER} ${CENTER})`}
              />
            </svg>
          )}
        </button>
      </div>

      {/* Crisp sentence-case status readout */}
      <div className="mt-4 text-center">
        <div className="flex items-center justify-center gap-2">
          <span
            className="w-2 h-2 rounded-full shrink-0 transition-colors duration-[160ms] ease-[var(--ease-out)]"
            style={{ backgroundColor: statusDotColor }}
            aria-hidden="true"
          />
          <span className="text-[17px] font-semibold tracking-[-0.015em] text-[var(--text-primary)] leading-tight">
            {label}
          </span>
        </div>
        {sublabel && (
          <div className="text-[13px] text-[var(--text-secondary)] mt-1 tabular-nums leading-snug">
            {sublabel}
          </div>
        )}
      </div>
    </div>
  );
}
