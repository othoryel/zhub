import type { ReactNode } from 'react';

export interface SwitchProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  ariaLabel: string;
  disabled?: boolean;
  label?: ReactNode;
  description?: ReactNode;
  className?: string;
}

export function Switch({
  checked,
  onChange,
  ariaLabel,
  disabled = false,
  label,
  description,
  className = '',
}: SwitchProps) {
  const control = (
    <button
      type="button"
      role="switch"
      disabled={disabled}
      aria-checked={checked}
      aria-label={ariaLabel}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-[background-color,border-color] duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] ${
        checked
          ? 'bg-[var(--accent)] border-transparent'
          : 'bg-[var(--bg-input)] border-[var(--border-strong)] hover:border-[var(--text-tertiary)]'
      }`}
    >
      <span
        className={`inline-block h-[16px] w-[16px] rounded-full transition-transform duration-[140ms] ease-[var(--ease-out)] ${
          checked
            ? 'translate-x-[18px] bg-[var(--accent-fg)]'
            : 'translate-x-[2px] bg-[var(--text-tertiary)]'
        }`}
      />
    </button>
  );

  if (!label && !description) {
    return control;
  }

  return (
    <div className={`flex items-center justify-between gap-4 ${className}`.trim()}>
      <div className="min-w-0">
        {label ? (
          <div className="text-[13.5px] font-medium text-[var(--text-primary)] leading-snug">
            {label}
          </div>
        ) : null}
        {description ? (
          <div className="text-[12px] text-[var(--text-tertiary)] mt-0.5 leading-relaxed">
            {description}
          </div>
        ) : null}
      </div>
      {control}
    </div>
  );
}
