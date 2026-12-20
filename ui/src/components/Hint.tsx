import { useId, useState } from 'react';
import { createPortal } from 'react-dom';
import { Info } from 'lucide-react';

export function Hint({ text }: { text: string }) {
  const id = useId();
  const [box, setBox] = useState<DOMRect | null>(null);
  return (
    <button
      type="button"
      className="inline-flex p-1 rounded-full text-[var(--text-tertiary)] hover:text-[var(--accent)] focus-visible:text-[var(--accent)]"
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
      <Info size={14} />
      {box &&
        createPortal(
          <span
            id={id}
            role="tooltip"
            className="fixed pointer-events-none z-[10000] p-3 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-lg text-[12.5px] leading-relaxed"
            style={{
              width: 300,
              left: Math.min(window.innerWidth - 312, Math.max(12, box.left - 126)),
              ...(box.bottom + 240 < window.innerHeight
                ? { top: box.bottom + 5 }
                : { bottom: window.innerHeight - box.top + 5 }),
            }}
          >
            {text}
          </span>,
          document.body,
        )}
    </button>
  );
}
