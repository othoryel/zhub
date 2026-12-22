import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from 'react';
import { createPortal } from 'react-dom';

let tooltipRoot: HTMLDivElement | null = null;

function getTooltipRoot(): HTMLElement | null {
  if (typeof document === 'undefined') return null;
  if (tooltipRoot && tooltipRoot.isConnected) return tooltipRoot;
  let existing = document.getElementById('zhub-tooltip-root') as HTMLDivElement | null;
  if (!existing) {
    existing = document.createElement('div');
    existing.id = 'zhub-tooltip-root';
    existing.style.position = 'fixed';
    existing.style.inset = '0';
    existing.style.pointerEvents = 'none';
    existing.style.zIndex = '10000';
    document.body.appendChild(existing);
  }
  tooltipRoot = existing;
  return existing;
}

export interface TooltipProps {
  content: ReactNode;
  children: ReactElement;
  side?: 'top' | 'bottom';
  maxWidth?: number;
  className?: string;
}

export function Tooltip({
  content,
  children,
  side = 'top',
  maxWidth = 280,
  className = '',
}: TooltipProps) {
  const id = useId();
  const [rect, setRect] = useState<DOMRect | null>(null);
  const [pending, setPending] = useState(false);
  const tipRef = useRef<HTMLSpanElement | null>(null);
  const timerRef = useRef<number | null>(null);
  const pendingElRef = useRef<HTMLElement | null>(null);

  const clearTimer = () => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    pendingElRef.current = null;
    setPending(false);
  };

  const close = () => {
    clearTimer();
    setRect(null);
  };

  const scheduleOpen = (el: HTMLElement) => {
    clearTimer();
    pendingElRef.current = el;
    setPending(true);
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      const target = pendingElRef.current;
      pendingElRef.current = null;
      setPending(false);
      if (target && target.isConnected) {
        setRect(target.getBoundingClientRect());
      }
    }, 120);
  };

  useEffect(() => {
    if (!rect && !pending) return;
    const onScrollOrResize = () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      pendingElRef.current = null;
      setPending(false);
      setRect(null);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onScrollOrResize();
    };
    window.addEventListener('scroll', onScrollOrResize, { capture: true, passive: true });
    window.addEventListener('resize', onScrollOrResize, { passive: true });
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('scroll', onScrollOrResize, { capture: true });
      window.removeEventListener('resize', onScrollOrResize);
      window.removeEventListener('keydown', onKey);
    };
  }, [rect, pending]);

  useEffect(() => () => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  useLayoutEffect(() => {
    const node = tipRef.current;
    if (!node || !rect) return;
    const h = node.offsetHeight;
    const w = node.offsetWidth;
    const margin = 8;
    const below = rect.bottom + 6;
    const above = rect.top - h - 6;
    const top =
      side === 'bottom'
        ? below + h <= window.innerHeight - margin
          ? below
          : Math.max(margin, above)
        : above >= margin
          ? above
          : Math.min(window.innerHeight - h - margin, below);
    const centerLeft = rect.left + rect.width / 2 - w / 2;
    const left = Math.max(margin, Math.min(window.innerWidth - w - margin, centerLeft));
    node.style.top = `${top}px`;
    node.style.left = `${left}px`;
    node.style.visibility = 'visible';
  }, [rect, content, side]);

  if (!content) {
    return children;
  }

  const root = rect ? getTooltipRoot() : null;

  return (
    <span
      className={`inline-flex max-w-full ${className}`}
      onMouseEnter={(e) => scheduleOpen(e.currentTarget)}
      onMouseLeave={close}
      onMouseDown={close}
      onFocus={(e) => setRect(e.currentTarget.getBoundingClientRect())}
      onBlur={close}
      onKeyDown={(e) => {
        if (e.key === 'Escape') close();
      }}
      aria-describedby={rect ? id : undefined}
    >
      {children}
      {rect && root
        ? createPortal(
            <span
              ref={tipRef}
              id={id}
              role="tooltip"
              className="fixed pointer-events-none px-2.5 py-1.5 rounded-[var(--control-radius)] border border-[var(--border-strong)] bg-[var(--bg-elevated)] text-[var(--text-primary)] text-[12px] leading-[1.4] font-normal"
              style={{
                maxWidth: `min(${maxWidth}px, calc(100vw - 16px))`,
                left: 8,
                top: 8,
                visibility: 'hidden',
                boxShadow: 'var(--popover-shadow)',
              }}
            >
              {content}
            </span>,
            root,
          )
        : null}
    </span>
  );
}
