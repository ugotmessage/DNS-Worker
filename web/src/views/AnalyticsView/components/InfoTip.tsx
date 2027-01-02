import React, { useCallback, useRef, useState } from "react";

/**
 * Hover / click / keyboard-focus explanation attached to a number.
 * The panel is fixed-positioned from the anchor rect so table overflow
 * containers cannot clip it. Click toggles for touch devices (no hover).
 */
export const InfoTip: React.FC<{
  content: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}> = ({ content, children, className }) => {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ left: number; top: number }>({ left: 0, top: 0 });
  const anchorRef = useRef<HTMLSpanElement>(null);

  const show = useCallback(() => {
    const rect = anchorRef.current?.getBoundingClientRect();
    if (rect) {
      const width = 288;
      setPos({
        left: Math.max(8, Math.min(rect.left, window.innerWidth - width - 8)),
        top: rect.bottom + 6,
      });
    }
    setOpen(true);
  }, []);
  const hide = useCallback(() => setOpen(false), []);

  return (
    <span
      ref={anchorRef}
      tabIndex={0}
      role="button"
      aria-expanded={open}
      className={`relative inline-block cursor-help outline-none focus-visible:ring-2 focus-visible:ring-blue-400 rounded ${className || ""}`}
      onMouseEnter={show}
      onMouseLeave={hide}
      onFocus={show}
      onBlur={hide}
      onClick={(e) => {
        e.stopPropagation();
        if (open) hide();
        else show();
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") hide();
      }}
    >
      {children}
      {open && (
        <span
          role="tooltip"
          className="fixed z-50 block w-72 max-w-[calc(100vw-16px)] rounded-lg border border-gray-200 dark:border-gray-700 bg-white dark:bg-gray-900 shadow-lg p-3 text-left text-xs leading-relaxed text-gray-600 dark:text-gray-300 whitespace-normal"
          style={{ left: pos.left, top: pos.top }}
          onClick={(e) => e.stopPropagation()}
        >
          {content}
        </span>
      )}
    </span>
  );
};
