import type { ReactNode } from 'react';

export interface SectionCardProps {
  title?: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  badge?: ReactNode;
  actions?: ReactNode;
  padding?: 'none' | 'sm' | 'md';
  snowSurface?: boolean;
  className?: string;
  children: ReactNode;
}

const PAD_CLASS = {
  none: '',
  sm: 'p-4',
  md: 'p-5',
};

export function SectionCard({
  title,
  subtitle,
  icon,
  badge,
  actions,
  padding = 'none',
  snowSurface = true,
  className = '',
  children,
}: SectionCardProps) {
  const hasHeader = Boolean(title || subtitle || actions || icon || badge);
  return (
    <section
      data-snow-surface={snowSurface ? 'true' : undefined}
      className={`surface-card overflow-hidden ${className}`.trim()}
    >
      {hasHeader ? (
        <div className="px-4 py-3 border-b border-[var(--border-subtle)] flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
          <div className="flex items-center gap-2.5 min-w-0">
            {icon ? <span className="shrink-0 text-[var(--text-tertiary)]">{icon}</span> : null}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                {title ? (
                  <h2 className="text-[14px] font-medium text-[var(--text-primary)] leading-snug">
                    {title}
                  </h2>
                ) : null}
                {badge}
              </div>
              {subtitle ? (
                <p className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                  {subtitle}
                </p>
              ) : null}
            </div>
          </div>
          {actions ? <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div> : null}
        </div>
      ) : null}
      <div className={PAD_CLASS[padding]}>{children}</div>
    </section>
  );
}
