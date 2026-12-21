import { useId, useState } from 'react';
import { createPortal } from 'react-dom';
import { Info } from 'lucide-react';

export function Hint({ text, steps }: { text: string; steps?: string[] }) {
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
            ref={node => {
              if (!node) return;
              const height = node.offsetHeight;
              const below = box.bottom + 5;
              const above = box.top - height - 5;
              node.style.top = Math.max(8, below + height <= window.innerHeight - 8
                ? below : above >= 8 ? above : window.innerHeight - height - 8) + 'px';
            }}
            className="fixed pointer-events-none z-[10000] p-3 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-lg text-[12.5px] leading-relaxed"
            style={{
              width: Math.min(steps ? 410 : 300, window.innerWidth - 24),
              left: Math.max(12, Math.min(window.innerWidth - (steps ? 422 : 312), box.left - 126)),
              top: box.bottom + 5,
            }}
          >
            {steps ? <>
              <strong className="block text-[13px] font-semibold mb-2">{text}</strong>
              {steps.map((step,i) => <span className="flex items-start gap-2 mt-1.5" key={step}>
                <span className="text-[var(--accent)] font-semibold">{i+1}.</span>
                <span>{step}</span>
              </span>)}
            </> : text}
          </span>,
          document.body,
        )}
    </button>
  );
}
