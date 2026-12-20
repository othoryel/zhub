import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
} from 'react';
import { Activity, RefreshCw } from 'lucide-react';
import { t, type ResolvedLang } from '../i18n';
import { useZhubStore } from '../store';
import type { StabilitySample } from '../types';

type MetricMode = 'reachability' | 'latency';
type WindowMode = '24h' | 'all';

const CHART_HEIGHT = 220;
const PAD_TOP = 18;
const PAD_BOTTOM = 28;
const PAD_LEFT = 14;
const PAD_RIGHT = 52;
const PLOT_HEIGHT = CHART_HEIGHT - PAD_TOP - PAD_BOTTOM;

interface ChartPoint {
  x: number;
  y: number;
  pct: number;
  value: number;
  sample: StabilitySample;
}

function localeForLang(lang: ResolvedLang): string {
  switch (lang) {
    case 'ru':
      return 'ru-RU';
    default:
      return 'en-GB';
  }
}

function samplePct(s: StabilitySample): number {
  if (s.total <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((s.ok / s.total) * 100)));
}

function niceLatencyMax(maxVal: number): number {
  const padded = Math.max(80, Math.ceil(maxVal * 1.15));
  if (padded <= 100) return 100;
  if (padded <= 200) return Math.ceil(padded / 20) * 20;
  if (padded <= 500) return Math.ceil(padded / 50) * 50;
  if (padded <= 1200) return Math.ceil(padded / 100) * 100;
  return Math.ceil(padded / 200) * 200;
}

function buildMonotonePath(
  pts: Array<{ x: number; y: number }>,
  minY: number,
  maxY: number,
): string {
  const n = pts.length;
  if (n === 0) return '';
  if (n === 1) return `M ${pts[0].x.toFixed(2)} ${pts[0].y.toFixed(2)}`;
  if (n === 2) {
    return `M ${pts[0].x.toFixed(2)} ${pts[0].y.toFixed(2)} L ${pts[1].x.toFixed(2)} ${pts[1].y.toFixed(2)}`;
  }

  const dx: number[] = new Array(n - 1);
  const slopes: number[] = new Array(n - 1);
  for (let i = 0; i < n - 1; i++) {
    dx[i] = pts[i + 1].x - pts[i].x;
    slopes[i] = dx[i] > 0.0001 ? (pts[i + 1].y - pts[i].y) / dx[i] : 0;
  }

  const tangents: number[] = new Array(n);
  tangents[0] = slopes[0];
  tangents[n - 1] = slopes[n - 2];

  for (let i = 1; i < n - 1; i++) {
    const m0 = slopes[i - 1];
    const m1 = slopes[i];
    if (m0 * m1 <= 0) {
      tangents[i] = 0;
    } else {
      const w1 = 2 * dx[i] + dx[i - 1];
      const w2 = dx[i] + 2 * dx[i - 1];
      tangents[i] = (w1 + w2) / (w1 / m0 + w2 / m1);
    }
  }

  for (let i = 0; i < n - 1; i++) {
    const m = slopes[i];
    if (Math.abs(m) < 1e-6) {
      tangents[i] = 0;
      tangents[i + 1] = 0;
    } else {
      const a = tangents[i] / m;
      const b = tangents[i + 1] / m;
      const h = Math.hypot(a, b);
      if (h > 3) {
        const scale = 3 / h;
        tangents[i] = scale * a * m;
        tangents[i + 1] = scale * b * m;
      }
    }
  }

  const clampY = (y: number) => Math.max(minY, Math.min(maxY, y));
  let d = `M ${pts[0].x.toFixed(2)} ${pts[0].y.toFixed(2)}`;
  for (let i = 0; i < n - 1; i++) {
    const segDx = dx[i] / 3;
    const cx1 = pts[i].x + segDx;
    const cy1 = clampY(pts[i].y + tangents[i] * segDx);
    const cx2 = pts[i + 1].x - segDx;
    const cy2 = clampY(pts[i + 1].y - tangents[i + 1] * segDx);
    d += ` C ${cx1.toFixed(2)} ${cy1.toFixed(2)}, ${cx2.toFixed(2)} ${cy2.toFixed(2)}, ${pts[i + 1].x.toFixed(2)} ${pts[i + 1].y.toFixed(2)}`;
  }
  return d;
}

function formatModeName(lang: ResolvedLang, mode: string): string {
  const normalized = mode.toLowerCase();
  if (normalized === 'zapret') return t(lang, 'mode.zapret');
  if (normalized === 'combined') return t(lang, 'mode.combined');
  if (normalized === 'vpn') return t(lang, 'mode.vpn');
  if (normalized === 'off') return t(lang, 'mode.off');
  return mode || t(lang, 'common.unknown');
}

function formatReachableSummary(
  lang: ResolvedLang,
  ok: number,
  total: number,
): string {
  const translated = t(lang, 'stability.reachableOf', { ok, total });
  if (translated.includes(String(ok)) && translated.includes(String(total))) {
    return translated;
  }
  return `${translated}: ${ok}/${total}`;
}

function sampleDotColor(sample: StabilitySample): string {
  if (sample.total > 0 && sample.ok === 0) return 'var(--status-err)';
  if (sample.ok < sample.total) return 'var(--status-warn)';
  return 'var(--accent)';
}

export function StabilityChart() {
  const state = useZhubStore((s) => s.state);
  const lang = useZhubStore((s) => s.lang);
  const runCheck = useZhubStore((s) => s.runCheck);

  const [metric, setMetric] = useState<MetricMode>('reachability');
  const [windowMode, setWindowMode] = useState<WindowMode>('24h');
  const [activeIndex, setActiveIndex] = useState<number | null>(null);
  const [checking, setChecking] = useState(false);
  const [chartWidth, setChartWidth] = useState(640);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const gradId = useId().replace(/:/g, '');

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const updateWidth = () => {
      const next = Math.floor(el.clientWidth);
      if (next > 0) setChartWidth(next);
    };

    updateWidth();

    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(updateWidth);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const strategyNames = useMemo(() => {
    const map = new Map<string, string>();
    if (!state) return map;
    for (const s of state.strategies) {
      map.set(s.id, s.name);
    }
    return map;
  }, [state]);

  const samples = useMemo(() => {
    if (!state) return [] as StabilitySample[];
    const sorted = [...state.stability_history].sort((a, b) => a.ts - b.ts);
    if (windowMode === 'all') return sorted;
    const cutoff = Math.floor(Date.now() / 1000) - 86_400;
    return sorted.filter((s) => s.ts >= cutoff);
  }, [state, windowMode]);

  useEffect(() => {
    setActiveIndex(null);
  }, [metric, windowMode, samples.length]);

  const kpis = useMemo(() => {
    if (samples.length === 0) {
      return { avgStability: null as number | null, avgLatency: null as number | null, count: 0 };
    }
    let pctSum = 0;
    let msSum = 0;
    let msCount = 0;
    for (const s of samples) {
      pctSum += samplePct(s);
      if (s.avg_ms > 0) {
        msSum += s.avg_ms;
        msCount += 1;
      }
    }
    return {
      avgStability: Math.round(pctSum / samples.length),
      avgLatency: msCount > 0 ? Math.round(msSum / msCount) : 0,
      count: samples.length,
    };
  }, [samples]);

  const locale = localeForLang(lang);

  const timeAxisFormatter = useMemo(
    () =>
      new Intl.DateTimeFormat(locale, {
        hour: '2-digit',
        minute: '2-digit',
      }),
    [locale],
  );

  const dateTimeFormatter = useMemo(
    () =>
      new Intl.DateTimeFormat(locale, {
        day: '2-digit',
        month: 'short',
        hour: '2-digit',
        minute: '2-digit',
      }),
    [locale],
  );

  const chartData = useMemo(() => {
    const plotW = Math.max(120, chartWidth - PAD_LEFT - PAD_RIGHT);
    const msUnit = t(lang, 'common.ms');

    if (samples.length < 2) {
      return {
        plotW,
        yTicks: [] as Array<{ value: number; y: number; label: string }>,
        xTicks: [] as Array<{ x: number; label: string }>,
        points: [] as ChartPoint[],
        linePath: '',
        areaPath: '',
      };
    }

    const maxLatency = niceLatencyMax(
      Math.max(...samples.map((s) => Math.max(0, s.avg_ms))),
    );
    const yMax = metric === 'reachability' ? 100 : maxLatency;

    const yTicks =
      metric === 'reachability'
        ? [
            { value: 0, label: '0%' },
            { value: 50, label: '50%' },
            { value: 100, label: '100%' },
          ]
        : [
            { value: 0, label: '0' },
            { value: Math.round(yMax / 2), label: `${Math.round(yMax / 2)}` },
            { value: yMax, label: `${yMax} ${msUnit}` },
          ];

    const yTicksWithPos = yTicks.map((tick) => ({
      ...tick,
      y: PAD_TOP + PLOT_HEIGHT - (tick.value / yMax) * PLOT_HEIGHT,
    }));

    const minTs = samples[0].ts;
    const maxTs = samples[samples.length - 1].ts;
    const tsSpan = maxTs - minTs;

    const points: ChartPoint[] = samples.map((sample, idx) => {
      const ratio =
        tsSpan > 0
          ? (sample.ts - minTs) / tsSpan
          : samples.length > 1
            ? idx / (samples.length - 1)
            : 0;
      const pct = samplePct(sample);
      const value = metric === 'reachability' ? pct : Math.max(0, sample.avg_ms);
      const clampedVal = Math.max(0, Math.min(yMax, value));
      const x = PAD_LEFT + ratio * plotW;
      const y = PAD_TOP + PLOT_HEIGHT - (clampedVal / yMax) * PLOT_HEIGHT;
      return { x, y, pct, value, sample };
    });

    const linePath = buildMonotonePath(points, PAD_TOP, PAD_TOP + PLOT_HEIGHT);
    const baselineY = PAD_TOP + PLOT_HEIGHT;
    const areaPath =
      points.length >= 2
        ? `${linePath} L ${points[points.length - 1].x.toFixed(2)} ${baselineY.toFixed(2)} L ${points[0].x.toFixed(2)} ${baselineY.toFixed(2)} Z`
        : '';

    const desiredTicks = Math.max(2, Math.min(6, Math.floor(plotW / 110)));
    const xTicks: Array<{ x: number; label: string }> = [];
    let lastX = -Infinity;
    for (let i = 0; i < desiredTicks; i++) {
      const frac = desiredTicks === 1 ? 0 : i / (desiredTicks - 1);
      const x = PAD_LEFT + frac * plotW;
      if (x - lastX < 56) continue;
      const ts = tsSpan > 0 ? Math.round(minTs + frac * tsSpan) : minTs;
      xTicks.push({
        x,
        label: timeAxisFormatter.format(new Date(ts * 1000)),
      });
      lastX = x;
    }

    return {
      plotW,
      yTicks: yTicksWithPos,
      xTicks,
      points,
      linePath,
      areaPath,
    };
  }, [samples, chartWidth, metric, lang, timeAxisFormatter]);

  if (!state) return null;

  const handleCheckNow = async () => {
    if (checking || state.scan.running) return;
    setChecking(true);
    try {
      await runCheck(null, false);
    } finally {
      setChecking(false);
    }
  };

  const handlePointerMove = (e: PointerEvent<SVGSVGElement>) => {
    if (chartData.points.length === 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = e.clientX - rect.left;
    if (relX < PAD_LEFT - 12 || relX > chartWidth - PAD_RIGHT + 12) {
      setActiveIndex(null);
      return;
    }
    let nearest = 0;
    let bestDist = Infinity;
    for (let i = 0; i < chartData.points.length; i++) {
      const d = Math.abs(chartData.points[i].x - relX);
      if (d < bestDist) {
        bestDist = d;
        nearest = i;
      }
    }
    setActiveIndex(nearest);
  };

  const handleDotKeyDown = (idx: number, e: KeyboardEvent<SVGCircleElement>) => {
    if (e.key === 'ArrowRight' && idx < chartData.points.length - 1) {
      e.preventDefault();
      setActiveIndex(idx + 1);
    } else if (e.key === 'ArrowLeft' && idx > 0) {
      e.preventDefault();
      setActiveIndex(idx - 1);
    } else if (e.key === 'Escape') {
      setActiveIndex(null);
    }
  };

  const activePoint =
    activeIndex !== null && activeIndex >= 0 && activeIndex < chartData.points.length
      ? chartData.points[activeIndex]
      : null;

  const singleSample = samples.length === 1 ? samples[0] : null;
  const msUnit = t(lang, 'common.ms');

  const tooltipOnLeft = activePoint !== null && activePoint.x > chartWidth * 0.58;
  const tooltipLeft =
    activePoint !== null
      ? tooltipOnLeft
        ? Math.max(8, activePoint.x - 224)
        : Math.min(Math.max(8, chartWidth - 220), activePoint.x + 12)
      : 0;

  return (
    <section data-snow-surface="true" className="surface-card overflow-hidden">
      {/* Header Row: Title + Compact Mono KPIs + Two Recessed Segmented Controls */}
      <div className="px-4 py-3 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 min-w-0">
          <div className="flex items-center gap-2 min-w-0">
            <Activity
              className="w-[15px] h-[15px] text-[var(--text-tertiary)] shrink-0"
              strokeWidth={1.6}
            />
            <h2 className="text-[14px] font-medium text-[var(--text-primary)] truncate">
              {t(lang, 'stability.title')}
            </h2>
          </div>

          <span
            className="hidden sm:inline-block h-3.5 w-px bg-[var(--border-subtle)] shrink-0"
            aria-hidden="true"
          />

          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px]">
            <span className="inline-flex items-baseline gap-1.5">
              <span className="text-[var(--text-tertiary)]">
                {t(lang, 'stability.avgStability')}
              </span>
              <span className="font-mono tabular-nums font-medium text-[var(--text-primary)]">
                {kpis.avgStability !== null ? `${kpis.avgStability}%` : '—'}
              </span>
            </span>

            <span className="h-3 w-px bg-[var(--border-subtle)]" aria-hidden="true" />

            <span className="inline-flex items-baseline gap-1.5">
              <span className="text-[var(--text-tertiary)]">
                {t(lang, 'stability.avgLatency')}
              </span>
              <span className="font-mono tabular-nums font-medium text-[var(--text-primary)]">
                {kpis.avgLatency !== null ? `${kpis.avgLatency} ${msUnit}` : '—'}
              </span>
            </span>

            <span className="h-3 w-px bg-[var(--border-subtle)]" aria-hidden="true" />

            <span className="inline-flex items-baseline gap-1.5">
              <span className="text-[var(--text-tertiary)]">
                {t(lang, 'stability.samplesCount')}
              </span>
              <span className="font-mono tabular-nums font-medium text-[var(--text-primary)]">
                {kpis.count}
              </span>
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Metric Segmented Control */}
          <div
            role="tablist"
            aria-label={t(lang, 'stability.title')}
            className="inline-flex items-center p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5"
          >
            {(
              [
                { id: 'reachability', label: t(lang, 'stability.reachability') },
                { id: 'latency', label: t(lang, 'stability.latency') },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                role="tab"
                aria-selected={metric === opt.id}
                onClick={() => setMetric(opt.id)}
                className={`px-2.5 py-1 rounded-[7px] text-[12px] font-medium transition-colors ${
                  metric === opt.id
                    ? 'bg-[var(--bg-card)] dark:bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Time Window Segmented Control */}
          <div
            role="tablist"
            aria-label={t(lang, 'stability.window24h')}
            className="inline-flex items-center p-0.5 rounded-[9px] border border-[var(--border-subtle)] bg-[var(--bg-input)] gap-0.5"
          >
            {(
              [
                { id: '24h', label: t(lang, 'stability.window24h') },
                { id: 'all', label: t(lang, 'stability.windowAll') },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                role="tab"
                aria-selected={windowMode === opt.id}
                onClick={() => setWindowMode(opt.id)}
                className={`px-2.5 py-1 rounded-[7px] text-[12px] font-mono tabular-nums font-medium transition-colors ${
                  windowMode === opt.id
                    ? 'bg-[var(--bg-card)] dark:bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--specular-top)]'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Main Chart Body or Calm Empty State */}
      <div className="px-3 py-2">
        <div ref={containerRef} className="relative">
          {samples.length < 2 ? (
          <div className="py-8 px-4 flex flex-col items-center justify-center text-center">
            <div className="text-[13.5px] font-medium text-[var(--text-primary)]">
              {t(lang, 'stability.emptyTitle')}
            </div>
            <p className="mt-1 max-w-[440px] text-[12.5px] text-[var(--text-secondary)]">
              {t(lang, 'stability.emptyDesc')}
            </p>

            {singleSample && (
              <div className="mt-4 pt-3 border-t border-[var(--border-subtle)] flex flex-wrap items-center justify-center gap-x-3 gap-y-1 text-[12px] font-mono tabular-nums text-[var(--text-secondary)]">
                <span className="inline-flex items-center gap-1.5">
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{ backgroundColor: sampleDotColor(singleSample) }}
                  />
                  <span className="text-[var(--text-primary)]">
                    {singleSample.ok}/{singleSample.total} ({samplePct(singleSample)}%)
                  </span>
                </span>
                <span className="text-[var(--text-muted)]">·</span>
                <span>
                  {singleSample.avg_ms} {msUnit}
                </span>
                <span className="text-[var(--text-muted)]">·</span>
                <span>{formatModeName(lang, singleSample.mode)}</span>
                {singleSample.strategy && (
                  <>
                    <span className="text-[var(--text-muted)]">·</span>
                    <span className="text-[var(--text-tertiary)]">
                      {strategyNames.get(singleSample.strategy) ?? singleSample.strategy}
                    </span>
                  </>
                )}
                <span className="text-[var(--text-muted)]">·</span>
                <span className="text-[var(--text-tertiary)]">
                  {dateTimeFormatter.format(new Date(singleSample.ts * 1000))}
                </span>
              </div>
            )}

            <button
              type="button"
              disabled={checking || state.scan.running}
              onClick={handleCheckNow}
              className="btn-secondary mt-4 !min-h-[32px] !px-3 !text-[12.5px]"
            >
              <RefreshCw
                className={`w-[14px] h-[14px] ${checking ? 'animate-spin text-[var(--accent)]' : 'text-[var(--text-secondary)]'}`}
                strokeWidth={1.6}
              />
              <span>{t(lang, 'stability.runCheckNow')}</span>
            </button>
          </div>
        ) : (
          <>
            <svg
              width={chartWidth}
              height={CHART_HEIGHT}
              viewBox={`0 0 ${chartWidth} ${CHART_HEIGHT}`}
              role="img"
              aria-label={t(lang, 'stability.title')}
              onPointerMove={handlePointerMove}
              onPointerLeave={() => setActiveIndex(null)}
              className="block w-full h-[220px] select-none overflow-visible"
            >
              <defs>
                <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.14" />
                  <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
                </linearGradient>
              </defs>

              {/* Muted 1px Horizontal Hairline Grid + Right-Aligned Mono Y Labels */}
              {chartData.yTicks.map((tick) => {
                const crispY = Math.round(tick.y) + 0.5;
                return (
                  <g key={tick.value}>
                    <line
                      x1={PAD_LEFT}
                      y1={crispY}
                      x2={chartWidth - PAD_RIGHT}
                      y2={crispY}
                      stroke="var(--border-subtle)"
                      strokeWidth={1}
                      vectorEffect="non-scaling-stroke"
                    />
                    <text
                      x={chartWidth - 4}
                      y={tick.y}
                      textAnchor="end"
                      dominantBaseline="middle"
                      fill="var(--text-tertiary)"
                      fontSize={11}
                      fontFamily="var(--font-mono)"
                      style={{ fontVariantNumeric: 'tabular-nums' }}
                    >
                      {tick.label}
                    </text>
                  </g>
                );
              })}

              {/* Subtle Vertical Gradient Fill Under Series */}
              {chartData.areaPath && (
                <path d={chartData.areaPath} fill={`url(#${gradId})`} />
              )}

              {/* Primary Series Line */}
              {chartData.linePath && (
                <path
                  d={chartData.linePath}
                  fill="none"
                  stroke="var(--accent)"
                  strokeWidth={1.8}
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  vectorEffect="non-scaling-stroke"
                />
              )}

              {/* Active Vertical Hairline Crosshair */}
              {activePoint && (
                <line
                  x1={Math.round(activePoint.x) + 0.5}
                  y1={PAD_TOP}
                  x2={Math.round(activePoint.x) + 0.5}
                  y2={PAD_TOP + PLOT_HEIGHT}
                  stroke="var(--border-strong)"
                  strokeWidth={1}
                  strokeDasharray="2 3"
                  vectorEffect="non-scaling-stroke"
                />
              )}

              {/* Crisp Data Point Markers (Keyboard Focusable) */}
              {chartData.points.map((pt, idx) => {
                const isActive = activeIndex === idx;
                const isDegraded = pt.sample.ok < pt.sample.total;
                const fill = sampleDotColor(pt.sample);
                const radius = isActive ? 4.5 : isDegraded ? 3.2 : 2.5;
                const timeText = dateTimeFormatter.format(new Date(pt.sample.ts * 1000));
                const ariaLabel = `${timeText}: ${pt.sample.ok}/${pt.sample.total} (${pt.pct}%), ${pt.sample.avg_ms} ${msUnit}`;

                return (
                  <g key={`${pt.sample.ts}-${idx}`}>
                    {isActive && (
                      <circle
                        cx={pt.x}
                        cy={pt.y}
                        r={7.5}
                        fill="none"
                        stroke={fill}
                        strokeOpacity={0.35}
                        strokeWidth={1.5}
                      />
                    )}
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={radius}
                      fill={fill}
                      stroke="var(--bg-card)"
                      strokeWidth={isActive ? 2 : 1.5}
                      tabIndex={0}
                      role="button"
                      aria-label={ariaLabel}
                      onFocus={() => setActiveIndex(idx)}
                      onBlur={() => setActiveIndex((cur) => (cur === idx ? null : cur))}
                      onKeyDown={(e) => handleDotKeyDown(idx, e)}
                      className="outline-none cursor-pointer"
                    />
                  </g>
                );
              })}

              {/* Bottom X-Axis Mono Timestamps */}
              {chartData.xTicks.map((tick, idx) => {
                const anchor =
                  idx === 0
                    ? 'start'
                    : idx === chartData.xTicks.length - 1
                      ? 'end'
                      : 'middle';
                return (
                  <text
                    key={`${tick.x}-${idx}`}
                    x={tick.x}
                    y={CHART_HEIGHT - 8}
                    textAnchor={anchor}
                    fill="var(--text-tertiary)"
                    fontSize={11}
                    fontFamily="var(--font-mono)"
                    style={{ fontVariantNumeric: 'tabular-nums' }}
                  >
                    {tick.label}
                  </text>
                );
              })}
            </svg>

            {/* Elevated Interactive Tooltip */}
            {activePoint && (
              <div
                role="status"
                aria-live="polite"
                className="pointer-events-none absolute top-3 z-20 w-[212px] rounded-[8px] bg-[var(--bg-elevated)] px-3 py-2 text-[12px] shadow-[var(--popover-shadow)]"
                style={{ left: `${tooltipLeft}px` }}
              >
                <div className="font-mono text-[11px] tabular-nums text-[var(--text-tertiary)]">
                  {dateTimeFormatter.format(new Date(activePoint.sample.ts * 1000))}
                </div>

                <div className="mt-1.5 flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-[var(--text-primary)] font-medium">
                    <span
                      className="w-1.5 h-1.5 rounded-full shrink-0"
                      style={{ backgroundColor: sampleDotColor(activePoint.sample) }}
                    />
                    <span className="font-mono tabular-nums">
                      {activePoint.sample.ok}/{activePoint.sample.total} ({activePoint.pct}%)
                    </span>
                  </span>
                  <span className="font-mono tabular-nums text-[var(--text-secondary)]">
                    {activePoint.sample.avg_ms} {msUnit}
                  </span>
                </div>

                <div className="mt-1 text-[11.5px] text-[var(--text-tertiary)]">
                  {formatReachableSummary(
                    lang,
                    activePoint.sample.ok,
                    activePoint.sample.total,
                  )}
                </div>

                <div className="mt-1.5 pt-1.5 border-t border-[var(--border-subtle)] space-y-0.5 text-[11.5px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-tertiary)]">
                      {t(lang, 'stability.modeLabel')}
                    </span>
                    <span className="font-mono text-[var(--text-primary)] truncate">
                      {formatModeName(lang, activePoint.sample.mode)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--text-tertiary)]">
                      {t(lang, 'stability.strategyLabel')}
                    </span>
                    <span className="font-mono text-[var(--text-primary)] truncate max-w-[125px]">
                      {activePoint.sample.strategy
                        ? strategyNames.get(activePoint.sample.strategy) ??
                          activePoint.sample.strategy
                        : t(lang, 'common.none')}
                    </span>
                  </div>
                </div>
              </div>
            )}
          </>
        )}
        </div>
      </div>
    </section>
  );
}
