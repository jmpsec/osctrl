/** Read when building an option, to set its `animation` flag. */
export function prefersReducedMotion(): boolean {
  return window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false;
}

/**
 * Creates a DOM node for a tooltip formatter. Text is set with textContent, so
 * untrusted values cannot become markup, as they could in an HTML string.
 */
export function element(tag: string, className: string, text?: string): HTMLElement {
  const node = document.createElement(tag);
  node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/** The shared tooltip panel. Spread into an option's `tooltip`. */
export const TOOLTIP_PANEL = {
  confine: true,
  padding: 0,
  borderWidth: 0,
  extraCssText: [
    'background:var(--chart-tooltip-background)',
    'border:1px solid var(--chart-tooltip-border)',
    'border-radius:8px',
    'box-shadow:var(--chart-tooltip-shadow)',
    'backdrop-filter:blur(18px) saturate(1.2)',
  ].join(';'),
};
