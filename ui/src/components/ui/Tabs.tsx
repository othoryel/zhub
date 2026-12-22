import { useRef, type ComponentType, type KeyboardEvent, type ReactNode } from 'react';

export interface TabItem<T extends string = string> {
  id: T;
  label: string;
  icon?: ComponentType<{ className?: string; strokeWidth?: number; 'aria-hidden'?: boolean | 'true' | 'false' }>;
  count?: number;
  badge?: ReactNode;
  disabled?: boolean;
}

export interface TabsProps<T extends string = string> {
  items: TabItem<T>[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel?: string;
  variant?: 'underline' | 'segmented';
  className?: string;
  size?: 'sm' | 'md';
}

export function Tabs<T extends string = string>({
  items,
  value,
  onChange,
  ariaLabel,
  variant = 'underline',
  size = 'md',
  className = '',
}: TabsProps<T>) {
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft' && e.key !== 'Home' && e.key !== 'End') {
      return;
    }
    e.preventDefault();
    const enabled = items
      .map((item, idx) => ({ item, idx }))
      .filter(({ item }) => !item.disabled);
    if (enabled.length === 0) return;
    let targetEntry = enabled[0];
    if (e.key === 'Home') {
      targetEntry = enabled[0];
    } else if (e.key === 'End') {
      targetEntry = enabled[enabled.length - 1];
    } else {
      if (enabled.length < 2) return;
      const curPos = enabled.findIndex(({ idx }) => idx === index);
      const nextPos =
        e.key === 'ArrowRight'
          ? (curPos + 1) % enabled.length
          : (curPos - 1 + enabled.length) % enabled.length;
      targetEntry = enabled[nextPos];
    }
    onChange(targetEntry.item.id);
    tabRefs.current[targetEntry.idx]?.focus();
  };

  if (variant === 'segmented') {
    return (
      <div
        role="tablist"
        aria-label={ariaLabel}
        className={`inline-flex flex-nowrap items-center gap-0.5 p-0.5 max-w-full overflow-x-auto custom-scrollbar rounded-[var(--control-radius)] border border-[var(--border-subtle)] bg-[var(--bg-input)] ${className}`.trim()}
      >
        {items.map((item, idx) => {
          const Icon = item.icon;
          const active = item.id === value;
          return (
            <button
              key={item.id}
              ref={(el) => {
                tabRefs.current[idx] = el;
              }}
              type="button"
              role="tab"
              tabIndex={active ? 0 : -1}
              disabled={item.disabled}
              aria-selected={active}
              onClick={() => onChange(item.id)}
              onKeyDown={(e) => handleKeyDown(e, idx)}
              className={`inline-flex shrink-0 items-center gap-1.5 rounded-[6px] font-medium whitespace-nowrap transition-[background-color,color,box-shadow] duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] ${
                size === 'sm' ? 'h-7 px-2.5 text-[12px]' : 'h-8 px-3 text-[12.5px]'
              } ${
                active
                  ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-[var(--btn-secondary-shadow)]'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              {Icon ? (
                <Icon
                  className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'}`}
                  strokeWidth={1.6}
                  aria-hidden="true"
                />
              ) : null}
              <span>{item.label}</span>
              {typeof item.count === 'number' ? (
                <span className="font-mono text-[11px] tabular-nums text-[var(--text-tertiary)]">
                  {item.count}
                </span>
              ) : null}
              {item.badge}
            </button>
          );
        })}
      </div>
    );
  }

  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={`flex items-center gap-5 border-b border-[var(--border-subtle)] overflow-x-auto custom-scrollbar ${className}`.trim()}
    >
      {items.map((item, idx) => {
        const Icon = item.icon;
        const active = item.id === value;
        return (
          <button
            key={item.id}
            ref={(el) => {
              tabRefs.current[idx] = el;
            }}
            type="button"
            role="tab"
            tabIndex={active ? 0 : -1}
            disabled={item.disabled}
            aria-selected={active}
            onClick={() => onChange(item.id)}
            onKeyDown={(e) => handleKeyDown(e, idx)}
            className={`relative inline-flex items-center gap-2 shrink-0 whitespace-nowrap font-medium transition-colors duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] ${
              size === 'sm' ? 'h-9 text-[13px]' : 'h-10 text-[13.5px]'
            } ${
              active
                ? 'text-[var(--text-primary)]'
                : 'text-[var(--text-tertiary)] hover:text-[var(--text-primary)]'
            }`}
          >
            {Icon ? (
              <Icon
                className={`w-4 h-4 shrink-0 ${active ? 'text-[var(--accent)]' : 'text-[var(--text-tertiary)]'}`}
                strokeWidth={1.6}
                aria-hidden="true"
              />
            ) : null}
            <span>{item.label}</span>
            {typeof item.count === 'number' ? (
              <span className="px-1.5 py-0.5 rounded-[var(--tag-radius)] bg-[var(--bg-active)] font-mono text-[11px] leading-none tabular-nums text-[var(--text-secondary)]">
                {item.count}
              </span>
            ) : null}
            {item.badge}
            {active ? (
              <span
                className="pointer-events-none absolute left-0 right-0 bottom-0 h-[2px] rounded-t-full bg-[var(--accent)]"
                aria-hidden="true"
              />
            ) : null}
          </button>
        );
      })}
    </div>
  );
}
