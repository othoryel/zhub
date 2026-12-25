import { IpFlag } from '../components/IpFlag';
import { useState } from 'react';
import { Activity, Check, ChevronDown, Loader2, Star } from 'lucide-react';
import { create } from 'zustand';
import { useZhubStore } from '../store';
import type { VpnProfileSummary } from '../types';
import { Tooltip } from './ui';

type Progress = { key: string; done: number; total: number };
const useProgress = create<{ job: Progress | null }>(() => ({ job: null }));

async function measure(key: string, profiles: VpnProfileSummary[]) {
  if (useProgress.getState().job) return;
  const total = profiles.length;
  let done = 0;
  useProgress.setState({ job: { key, done, total } });
  try {
    for (let i = 0; i < total; i += 4) {
      const chunk = profiles.slice(i, i + 4);
      await useZhubStore.getState().pingVpn(chunk.map((p) => p.id));
      done += chunk.length;
      useProgress.setState({ job: { key, done, total } });
    }
  } finally {
    useProgress.setState({ job: null });
  }
}

export function VpnServerMenu({ profiles, selected, choose }: {
  profiles: VpnProfileSummary[];
  selected: string;
  choose: (id: string) => void;
}) {
  const ru = useZhubStore(s => s.lang === 'ru');
  const favoriteIds = useZhubStore(s => s.state?.favorite_profiles ?? []);
  const updateSettings = useZhubStore(s => s.updateSettings);
  const job = useProgress(s => s.job);
  const favSet = new Set(favoriteIds);

  const toggleFavorite = (id: string) => {
    const next = favSet.has(id)
      ? favoriteIds.filter((x) => x !== id)
      : [...favoriteIds, id];
    void updateSettings({ favorite_profiles: next });
  };

  const favRows = profiles.filter((p) => favSet.has(p.id));
  const groups = new Map<string, { title: string; isFavorites?: boolean; rows: VpnProfileSummary[] }>();
  if (favRows.length > 0) {
    groups.set('favorites', {
      title: ru ? 'Избранные' : 'Favorites',
      isFavorites: true,
      rows: favRows,
    });
  }
  for (const p of profiles) {
    const name = p.source_group?.trim();
    const key = p.subscription_id ? 'sub:' + p.subscription_id : name ? 'group:' + name : 'manual';
    const title = name || (p.subscription_id
      ? p.source_host?.trim() || (ru ? 'Подписка' : 'Subscription')
      : ru ? 'Добавленные вручную' : 'Manual profiles');
    if (!groups.has(key)) groups.set(key, { title, rows: [] });
    groups.get(key)!.rows.push(p);
  }
  const [expanded, setExpanded] = useState<string | null>(() => {
    if (favRows.length > 0) return 'favorites';
    return groups.size === 1 ? groups.keys().next().value ?? null : null;
  });
  const ping = ru ? 'Пинг' : 'Ping';
  const unit = ru ? ' мс' : ' ms';
  return <>{Array.from(groups, ([key, { title, isFavorites, rows }]) => {
    const open = expanded === key;
    const running = job?.key === key;
    const active = rows.some(p => p.id === selected);
    return (
      <section key={key} className="border-b last:border-0 border-[var(--border-subtle)]">
        <div
          className={`sticky top-0 z-10 flex items-center gap-1.5 px-2 py-1.5 bg-[color-mix(in_srgb,var(--bg-elevated)_94%,transparent)] backdrop-blur-md ${
            open ? 'border-b border-[var(--border-subtle)]' : ''
          }`}
        >
          <button type="button" aria-expanded={open}
            onClick={e => {
              setExpanded(open ? null : key);
              const section = e.currentTarget.closest('section'); requestAnimationFrame(() => section?.scrollIntoView({ block: 'start' }));
            }}
            className="min-w-0 flex-1 flex items-center justify-between gap-2 px-2 py-1.5 text-[13px] font-semibold rounded-md hover:bg-[var(--bg-hover)]">
            <span className="min-w-0 flex items-center gap-1.5">
              {isFavorites && <Star size={13} className="shrink-0 text-amber-400 fill-amber-400" />}
              <span className="truncate">{title}</span>
              <span className="text-[11px] text-[var(--text-tertiary)]">{rows.length}</span>
              {active && <Check size={14} className="shrink-0 text-[var(--accent)]" />}
            </span>
            <ChevronDown
              size={14}
              className={`shrink-0 text-[var(--text-tertiary)] transition-transform duration-[160ms] ${open ? 'rotate-180' : ''}`}
            />
          </button>
          <button type="button" aria-label={ping + ' · ' + title} disabled={!!job}
            className="btn-secondary !min-h-[30px] !px-2.5 shrink-0 text-xs" onClick={e => {
              setExpanded(key);
              const section = e.currentTarget.closest('section'); requestAnimationFrame(() => section?.scrollIntoView({ block: 'start' }));
              void measure(key, rows);
            }}>
            {running ? <Loader2 size={13} className="animate-spin" /> : <Activity size={13} />}
            {running ? job.done + '/' + job.total : ping}
          </button>
        </div>
        {open && (
          <div className="p-1.5 space-y-0.5">
            {rows.map(p => {
              const isFav = favSet.has(p.id);
              return (
                <div
                  key={p.id}
                  className={`flex items-center gap-1 rounded-md hover:bg-[var(--bg-hover)] ${
                    p.id === selected ? 'bg-[var(--accent-soft)]' : ''
                  }`}
                >
                  <button
                    type="button"
                    aria-label={
                      isFav
                        ? ru ? 'Убрать из избранного' : 'Remove from favorites'
                        : ru ? 'Добавить в избранное' : 'Add to favorites'
                    }
                    aria-pressed={isFav}
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleFavorite(p.id);
                    }}
                    className={`p-1.5 ml-1 rounded-md transition-colors shrink-0 ${
                      isFav
                        ? 'text-amber-400 hover:bg-[var(--bg-active)]'
                        : 'text-[var(--text-muted)] hover:text-amber-400 hover:bg-[var(--bg-active)]'
                    }`}
                  >
                    <Star size={13} className={isFav ? 'fill-amber-400' : ''} strokeWidth={1.7} />
                  </button>
                  <button type="button" aria-pressed={p.id === selected}
                    onClick={() => choose(p.id)}
                    className="min-w-0 flex-1 flex items-center gap-2 rounded-md px-1.5 py-2 text-left">
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13px] font-medium">{p.name}</span>
                      <span className="block truncate text-[12px] text-[var(--text-tertiary)]">{p.kind}{p.native_only === true ? (ru ? ' · только нативный VPN' : ' · Native VPN only') : ''}{p.server && <> · {p.server}<IpFlag ip={p.server}/></>}</span>
                    </span>
                    {p.ping && (
                      <Tooltip content={p.ping.error || ''}>
                        <span className={'text-xs tabular-nums shrink-0 ' + (p.ping.ok ? 'text-[var(--status-ok)]' : 'text-[var(--status-err)]')}>
                          {p.ping.ok && p.ping.ms != null ? (p.ping.method ?? 'ICMP') + ' ' + p.ping.ms + unit : ru ? 'Нет ответа' : 'No reply'}
                        </span>
                      </Tooltip>
                    )}
                    {p.id === selected && <Check size={14} className="text-[var(--accent)] shrink-0" />}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>
    );
  })}</>;
}
