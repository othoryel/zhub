import { useId, useState, type ReactNode } from 'react';
import { ChevronDown } from 'lucide-react';

export interface DisclosureProps {
  title: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  status?: ReactNode;
  actions?: ReactNode;
  open?: boolean;
  defaultOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  controlsId?: string;
  variant?: 'card' | 'inline';
  snowSurface?: boolean;
  className?: string;
  contentClassName?: string;
  children: ReactNode;
}

export function Disclosure({
  title,
  subtitle,
  icon,
  status,
  actions,
  open: controlledOpen,
  defaultOpen = false,
  onOpenChange,
  controlsId,
  variant = 'card',
  snowSurface = false,
  className = '',
  contentClassName = '',
  children,
}: DisclosureProps) {
  const autoId = useId();
  const panelId = controlsId ?? autoId;
  const [internalOpen, setInternalOpen] = useState(defaultOpen);
  const isOpen = controlledOpen ?? internalOpen;

  const toggle = () => {
    const next = !isOpen;
    if (controlledOpen === undefined) {
      setInternalOpen(next);
    }
    onOpenChange?.(next);
  };

  if (variant === 'inline') {
    return (
      <div className={className}>
        <div className="flex items-center justify-between gap-2">
          <button
            type="button"
            aria-expanded={isOpen}
            aria-controls={panelId}
            onClick={toggle}
            className="inline-flex items-center gap-1.5 py-1 text-[12.5px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] transition-colors duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] rounded-[6px]"
          >
            {icon}
            <span>{title}</span>
            {status}
            <ChevronDown
              className={`w-3.5 h-3.5 shrink-0 text-[var(--text-tertiary)] transition-transform duration-[160ms] ease-[var(--ease-out)] ${
                isOpen ? 'rotate-180' : ''
              }`}
              strokeWidth={1.7}
              aria-hidden="true"
            />
          </button>
          {actions ? <div className="flex items-center gap-1.5 shrink-0">{actions}</div> : null}
        </div>
        {isOpen ? (
          <div id={panelId} className={`mt-2 ${contentClassName}`.trim()}>
            {children}
          </div>
        ) : null}
      </div>
    );
  }

  return (
    <section
      data-snow-surface={snowSurface ? 'true' : undefined}
      className={`surface-card overflow-hidden ${className}`.trim()}
    >
      <div className="flex items-center justify-between gap-3 px-4 py-3 hover:bg-[var(--bg-hover)] transition-colors duration-[140ms] ease-[var(--ease-out)]">
        <button
          type="button"
          aria-expanded={isOpen}
          aria-controls={panelId}
          onClick={toggle}
          className="flex-1 min-w-0 flex items-center justify-between gap-3 text-left focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] rounded-[6px]"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            {icon ? <span className="shrink-0 text-[var(--text-tertiary)]">{icon}</span> : null}
            <div className="min-w-0">
              <div className="text-[14px] font-medium text-[var(--text-primary)] leading-snug truncate">
                {title}
              </div>
              {subtitle ? (
                <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-snug">
                  {subtitle}
                </div>
              ) : null}
            </div>
          </div>
          <div className="flex items-center gap-2.5 shrink-0">
            {status}
            <ChevronDown
              className={`w-4 h-4 shrink-0 text-[var(--text-tertiary)] transition-transform duration-[160ms] ease-[var(--ease-out)] ${
                isOpen ? 'rotate-180' : ''
              }`}
              strokeWidth={1.7}
              aria-hidden="true"
            />
          </div>
        </button>
        {actions ? <div className="flex items-center gap-1.5 shrink-0">{actions}</div> : null}
      </div>
      {isOpen ? (
        <div
          id={panelId}
          className={`border-t border-[var(--border-subtle)] ${contentClassName}`.trim()}
        >
          {children}
        </div>
      ) : null}
    </section>
  );
}
