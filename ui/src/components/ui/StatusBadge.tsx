import type { ReactNode } from 'react';

export type StatusTone = 'ok' | 'warn' | 'err' | 'accent' | 'muted';

const TONE_CLASSES: Record<StatusTone, string> = {
  ok: 'bg-[var(--status-ok-soft)] text-[var(--status-ok)]',
  warn: 'bg-[var(--status-warn-soft)] text-[var(--status-warn)]',
  err: 'bg-[var(--status-err-soft)] text-[var(--status-err)]',
  accent: 'bg-[var(--accent-soft)] text-[var(--accent)]',
  muted: 'bg-[var(--bg-active)] text-[var(--text-secondary)]',
};

const DOT_COLORS: Record<StatusTone, string> = {
  ok: 'var(--status-ok)',
  warn: 'var(--status-warn)',
  err: 'var(--status-err)',
  accent: 'var(--accent)',
  muted: 'var(--text-muted)',
};

export interface StatusBadgeProps {
  tone: StatusTone;
  label: ReactNode;
  dot?: boolean;
  className?: string;
}

export function StatusBadge({ tone, label, dot = false, className = '' }: StatusBadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[var(--tag-radius)] text-[11.5px] font-medium leading-snug whitespace-nowrap ${TONE_CLASSES[tone]} ${className}`.trim()}
    >
      {dot ? (
        <span
          className="w-1.5 h-1.5 rounded-full shrink-0"
          style={{ backgroundColor: DOT_COLORS[tone] }}
          aria-hidden="true"
        />
      ) : null}
      {label}
    </span>
  );
}
