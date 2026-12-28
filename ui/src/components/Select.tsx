import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown } from 'lucide-react';

export interface SelectOption {
  value: string;
  label: string;
  description?: string;
  disabled?: boolean;
}

export interface SelectProps {
  value: string;
  onChange: (value: string) => void;
  onOpen?: () => void | Promise<void>;
  options: SelectOption[];
  renderMenu?: (choose: (value: string) => void) => React.ReactNode;
  placeholder?: string;
  disabled?: boolean;
  className?: string;
  triggerClassName?: string;
  ariaLabel?: string;
  id?: string;
}

interface MenuPosition {
  top?: number;
  bottom?: number;
  left: number;
  width: number;
  maxHeight: number;
  flipped: boolean;
}

export function Select({
  value,
  onChange,
  onOpen,
  options,
  renderMenu,
  placeholder = 'Select…',
  disabled = false,
  className = '',
  triggerClassName = '',
  ariaLabel,
  id,
}: SelectProps) {
  const [open, setOpen] = useState(false);
  const [entered, setEntered] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);
  const [pos, setPos] = useState<MenuPosition | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const listboxId = useId();

  const openMenu = () => {
    if (disabled) return;
    setOpen(true);
    void onOpen?.();
  };

  const selected = useMemo(
    () => options.find((opt) => opt.value === value) ?? null,
    [options, value],
  );

  const updatePosition = useCallback(() => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const gap = 6;
    const pad = 12;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const maxCap = renderMenu ? 340 : 280;
    const estimatedHeight = Math.min(options.length * 40 + 12, maxCap);
    const spaceBelow = vh - rect.bottom - pad;
    const spaceAbove = rect.top - pad;
    const flip = spaceBelow < Math.min(estimatedHeight, 180) && spaceAbove > spaceBelow;
    const maxHeight = Math.max(140, Math.min(maxCap, (flip ? spaceAbove : spaceBelow) - gap));
    const width = Math.max(rect.width, 160);
    const left = Math.max(pad, Math.min(rect.left, vw - width - pad));

    setPos(
      flip
        ? { bottom: vh - rect.top + gap, left, width, maxHeight, flipped: true }
        : { top: rect.bottom + gap, left, width, maxHeight, flipped: false },
    );
  }, [options.length, renderMenu]);

  useLayoutEffect(() => {
    if (!open) {
      setEntered(false);
      setPos(null);
      return;
    }
    updatePosition();
    const idx = options.findIndex((o) => o.value === value && !o.disabled);
    setActiveIndex(idx >= 0 ? idx : options.findIndex((o) => !o.disabled));
  }, [open, options, value, updatePosition]);

  const hasPos = pos !== null;
  useEffect(() => {
    if (!open || !hasPos) return;
    const raf = window.requestAnimationFrame(() => setEntered(true));
    return () => window.cancelAnimationFrame(raf);
  }, [open, hasPos]);

  useEffect(() => {
    if (!open) return;
    const onResizeOrScroll = () => updatePosition();
    const onPointerDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (triggerRef.current?.contains(target) || menuRef.current?.contains(target)) {
        return;
      }
      setOpen(false);
    };
    window.addEventListener('resize', onResizeOrScroll);
    window.addEventListener('scroll', onResizeOrScroll, true);
    document.addEventListener('mousedown', onPointerDown);
    return () => {
      window.removeEventListener('resize', onResizeOrScroll);
      window.removeEventListener('scroll', onResizeOrScroll, true);
      document.removeEventListener('mousedown', onPointerDown);
    };
  }, [open, updatePosition]);

  useEffect(() => {
    if (renderMenu && open && hasPos) {
      menuRef.current?.querySelector('button')?.focus({ preventScroll: true });
    }
  }, [open, hasPos, !!renderMenu]);

  useEffect(() => {
    if (renderMenu || !open || activeIndex < 0) return;
    optionRefs.current[activeIndex]?.scrollIntoView({ block: 'nearest' });
  }, [open, activeIndex]);

  const moveActive = (delta: 1 | -1) => {
    if (options.length === 0) return;
    let next = activeIndex;
    for (let step = 0; step < options.length; step += 1) {
      next = (next + delta + options.length) % options.length;
      if (!options[next]?.disabled) {
        setActiveIndex(next);
        return;
      }
    }
  };

  const jumpEdge = (fromEnd: boolean) => {
    const start = fromEnd ? options.length - 1 : 0;
    const step = fromEnd ? -1 : 1;
    for (let i = start; i >= 0 && i < options.length; i += step) {
      if (!options[i]?.disabled) {
        setActiveIndex(i);
        return;
      }
    }
  };

  const commitIndex = (idx: number) => {
    const opt = options[idx];
    if (!opt || opt.disabled) return;
    onChange(opt.value);
    setOpen(false);
    triggerRef.current?.focus();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;
    if (!open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openMenu();
      }
      return;
    }
    if (renderMenu && e.key !== "Escape") return;
    switch (e.key) {
      case 'ArrowDown':
        e.preventDefault();
        moveActive(1);
        break;
      case 'ArrowUp':
        e.preventDefault();
        moveActive(-1);
        break;
      case 'Home':
        e.preventDefault();
        jumpEdge(false);
        break;
      case 'End':
        e.preventDefault();
        jumpEdge(true);
        break;
      case 'Enter':
      case ' ':
        e.preventDefault();
        if (activeIndex >= 0) commitIndex(activeIndex);
        break;
      case 'Escape':
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
        break;
      case 'Tab':
        setOpen(false);
        break;
      default:
        break;
    }
  };

  return (
    <div className={`relative inline-block w-full ${className}`}>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        disabled={disabled}
        aria-haspopup={renderMenu ? 'dialog' : 'listbox'}
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        aria-activedescendant={
          !renderMenu && open && activeIndex >= 0 ? `${listboxId}-opt-${activeIndex}` : undefined
        }
        aria-label={ariaLabel}
        onClick={() => {
          if (open) setOpen(false);
          else openMenu();
        }}
        onKeyDown={handleKeyDown}
        className={`w-full min-h-[38px] py-1.5 px-3 text-[13.5px] leading-[1.45] flex items-center justify-between gap-2 rounded-[var(--control-radius)] border bg-[var(--bg-input)] text-[var(--text-primary)] text-left transition-[border-color,box-shadow] duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] ${
          open
            ? 'border-[var(--accent)] shadow-[0_0_0_2px_var(--accent-soft)]'
            : 'border-[var(--border-subtle)] hover:border-[var(--border-strong)]'
        } ${triggerClassName}`}
      >
        <span
          className={`truncate py-[1px] ${
            selected ? 'text-[var(--text-primary)]' : 'text-[var(--text-muted)]'
          }`}
        >
          {selected ? selected.label : placeholder}
        </span>
        <ChevronDown
          className={`w-4 h-4 shrink-0 text-[var(--text-tertiary)] transition-transform duration-[160ms] ease-[var(--ease-out)] ${
            open ? 'rotate-180 text-[var(--accent)]' : ''
          }`}
          strokeWidth={1.6}
          aria-hidden="true"
        />
      </button>

      {open &&
        pos &&
        createPortal(
          <div
            ref={menuRef}
            id={listboxId}
            role={renderMenu ? 'dialog' : 'listbox'}
            aria-label={ariaLabel}
            onKeyDown={renderMenu ? e => {
              if (e.key === 'Escape') {
                setOpen(false);
                triggerRef.current?.focus();
              }
              if (['ArrowDown','ArrowUp'].includes(e.key)) {
                e.preventDefault();
                const buttons = Array.from(e.currentTarget.querySelectorAll<HTMLButtonElement>('button:not(:disabled)'));
                const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
                buttons[(i + buttons.length + (e.key === 'ArrowDown' ? 1 : -1)) % buttons.length]?.focus();
              }
            } : undefined}
            onBlur={renderMenu ? e => {
              if (e.relatedTarget && !e.currentTarget.contains(e.relatedTarget) && e.relatedTarget !== triggerRef.current) setOpen(false);
            } : undefined}
            className={`custom-scrollbar fixed z-[9999] overflow-y-auto rounded-[var(--card-radius)] bg-[color-mix(in_srgb,var(--bg-elevated)_84%,transparent)] backdrop-blur-xl ${renderMenu ? 'p-0' : 'p-1.5'}`}
            style={{
              top: pos.top,
              bottom: pos.bottom,
              left: pos.left,
              width: pos.width,
              maxHeight: pos.maxHeight,
              boxShadow: 'var(--popover-shadow)',
              transformOrigin: pos.flipped ? 'bottom center' : 'top center',
              opacity: entered ? 1 : 0,
              transform: entered
                ? 'translateY(0) scale(1)'
                : pos.flipped
                  ? 'translateY(4px) scale(0.985)'
                  : 'translateY(-4px) scale(0.985)',
              transition:
                'opacity 160ms var(--ease-out), transform 160ms var(--ease-out)',
            }}
          >
            {renderMenu ? renderMenu(id => commitIndex(options.findIndex(o => o.value === id))) : options.map((opt, idx) => {
              const isSelected = opt.value === value;
              const isActive = idx === activeIndex;
              return (
                <button
                  key={opt.value}
                  id={`${listboxId}-opt-${idx}`}
                  ref={(el) => {
                    optionRefs.current[idx] = el;
                  }}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  disabled={opt.disabled}
                  onMouseEnter={() => !opt.disabled && setActiveIndex(idx)}
                  onClick={() => commitIndex(idx)}
                  className={`w-full flex items-center justify-between gap-2.5 rounded-[6px] px-2.5 py-2 text-left text-[13.5px] leading-[1.4] transition-colors duration-[140ms] ease-[var(--ease-out)] focus-visible:outline-none ${
                    opt.disabled
                      ? 'opacity-45 cursor-not-allowed'
                      : isSelected
                        ? 'bg-[var(--accent-soft)] text-[var(--text-primary)]'
                        : isActive
                          ? 'bg-[var(--bg-hover)] text-[var(--text-primary)]'
                          : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-medium py-[1px]">{opt.label}</div>
                    {opt.description && (
                      <div className="truncate text-[12px] leading-[1.35] text-[var(--text-tertiary)] mt-0.5">
                        {opt.description}
                      </div>
                    )}
                  </div>
                  {isSelected && (
                    <Check
                      className="w-4 h-4 shrink-0 text-[var(--accent)]"
                      strokeWidth={1.6}
                      aria-hidden="true"
                    />
                  )}
                </button>
              );
            })}
          </div>,
          document.body,
        )}
    </div>
  );
}
