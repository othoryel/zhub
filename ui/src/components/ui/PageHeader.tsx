import type { ReactNode } from 'react';

export interface PageHeaderProps {
  title: ReactNode;
  subtitle?: ReactNode;
  badge?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  className?: string;
}

export function PageHeader({
  title,
  subtitle,
  badge,
  meta,
  actions,
  className = '',
}: PageHeaderProps) {
  return (
    <header
      className={`flex flex-wrap items-start justify-between gap-x-4 gap-y-2.5 ${className}`.trim()}
    >
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-[20px] font-medium tracking-[-0.02em] text-[var(--text-primary)] leading-tight">
            {title}
          </h1>
          {badge}
        </div>
        {subtitle ? (
          <p className="text-[13px] text-[var(--text-secondary)] leading-snug max-w-[70ch]">
            {subtitle}
          </p>
        ) : null}
      </div>
      {meta || actions ? (
        <div className="flex flex-wrap items-center gap-2 shrink-0 pt-0.5">
          {meta}
          {actions}
        </div>
      ) : null}
    </header>
  );
}
