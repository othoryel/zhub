import { useId, useState } from 'react';
import { createPortal } from 'react-dom';
import { Info } from 'lucide-react';

export function Hint({ text, steps }: { text: string; steps?: string[] }) {
  const id = useId();
  const [box, setBox] = useState<DOMRect | null>(null);
  return (
    <button
      type="button"
      className="inline-flex items-center justify-center w-6 h-6 rounded-full text-[var(--text-tertiary)] hover:text-[var(--accent)] hover:bg-[var(--bg-hover)] focus-visible:text-[var(--accent)] focus-visible:outline-none focus-visible:shadow-[var(--focus-ring)] transition-colors duration-[140ms] ease-[var(--ease-out)]"
      aria-label={text}
      aria-describedby={box ? id : undefined}
      onFocus={(e) => setBox(e.currentTarget.getBoundingClientRect())}
      onMouseEnter={(e) => setBox(e.currentTarget.getBoundingClientRect())}
      onMouseLeave={() => setBox(null)}
      onBlur={() => setBox(null)}
      onKeyDown={(e) => {
        if (e.key === 'Escape') setBox(null);
      }}
    >
      <Info size={14} strokeWidth={1.7} aria-hidden="true" />
      {box && typeof document !== 'undefined'
        ? createPortal(
            <span
              id={id}
              role="tooltip"
              ref={(node) => {
                if (!node) return;
                const height = node.offsetHeight;
                const below = box.bottom + 6;
                const above = box.top - height - 6;
                node.style.top = `${Math.max(
                  8,
                  below + height <= window.innerHeight - 8
                    ? below
                    : above >= 8
                      ? above
                      : window.innerHeight - height - 8,
                )}px`;
              }}
              className="fixed pointer-events-none z-[10000] p-3 rounded-[var(--control-radius)] border border-[var(--border-strong)] bg-[var(--bg-elevated)] text-[var(--text-primary)] text-[12.5px] leading-relaxed font-normal"
              style={{
                width: Math.min(steps ? 400 : 300, window.innerWidth - 24),
                left: Math.max(
                  12,
                  Math.min(window.innerWidth - (steps ? 412 : 312), box.left - 126),
                ),
                top: box.bottom + 6,
                boxShadow: 'var(--popover-shadow)',
              }}
            >
              {steps ? (
                <>
                  <strong className="block text-[13px] font-semibold mb-2">{text}</strong>
                  {steps.map((step, i) => (
                    <span className="flex items-start gap-2 mt-1.5" key={step}>
                      <span className="text-[var(--accent)] font-semibold tabular-nums">
                        {i + 1}.
                      </span>
                      <span>{step}</span>
                    </span>
                  ))}
                </>
              ) : (
                text
              )}
            </span>,
            document.body,
          )
        : null}
    </button>
  );
}
