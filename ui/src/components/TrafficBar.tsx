import { useEffect, useState } from 'react';
import { ArrowDownLeft, ArrowUpRight, Timer } from 'lucide-react';
import { api } from '../api';
import { bytes, duration, speed } from '../utils/traffic';

type Sample = { at: number; totals: [number, number] };
export function TrafficBar({ start, ru, combined }: { start: number; ru: boolean; combined: boolean }) {
  const [seconds, setSeconds] = useState(() => Date.now() / 1000 - start);
  const [samples, setSamples] = useState<Sample[]>([]);
  useEffect(() => {
    let closed = false, busy = false;
    async function tick() {
      if (document.hidden) return;
      setSeconds(Date.now() / 1000 - start);
      if (busy) return;
      busy = true;
      const totals = await api.tunnelOctets().catch(() => null);
      busy = false;
      const at = performance.now();
      if (!closed) setSamples(old => totals ? [{ at, totals }, ...old.slice(0, 1)] : []);
    }
    void tick();
    const timer = window.setInterval(tick, 1000);
    document.addEventListener('visibilitychange', tick);
    return () => {
      closed = true;
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', tick);
    };
  }, [start]);
  const [cur, prev] = samples;
  const title = combined ? (ru ? 'Общий трафик' : 'Total traffic') : (ru ? 'Сеанс' : 'Session');
  return (
    <section className="grid grid-cols-[1fr_1.25fr_1.25fr] border-t border-[var(--border-subtle)] px-4 py-2.5 text-[12px] tabular-nums"
      aria-label={ru ? 'Трафик за сеанс' : 'Session traffic'}>
      <div className="flex items-center gap-2">
        <Timer size={16} className="text-[var(--text-secondary)]" />
        <div><div className="text-[var(--text-secondary)]">{title}</div>
          <strong className="font-mono text-[14px] font-medium">{duration(seconds)}</strong></div>
      </div>
      {[ArrowDownLeft, ArrowUpRight].map((Icon, i) => {
        const rate = cur && prev && cur.at - prev.at < 4000 ? speed(cur.totals[i], prev.totals[i], cur.at - prev.at) : null;
        return <div key={i} className="flex items-center gap-2 border-l border-[var(--border-subtle)] pl-4">
          <Icon size={17} className={i ? 'text-[var(--accent)]' : 'text-[var(--status-ok)]'} />
          <div>
            <div className="text-[var(--text-secondary)]">{(ru ? ['Принято', 'Отправлено'] : ['Received', 'Sent'])[i]}</div>
            <div className="flex flex-wrap items-baseline gap-x-2">
              <strong className="font-medium text-[14px]">{cur ? bytes(cur.totals[i], ru) : '—'}</strong>
              <span className="text-[var(--text-secondary)]">{rate == null ? '' : bytes(rate, ru) + (ru ? '/с' : '/s')}</span>
            </div>
          </div>
        </div>;
      })}
    </section>
  );
}
