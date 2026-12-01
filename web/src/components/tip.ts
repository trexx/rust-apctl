/**
 * Puts a chart's floating tip beside the pointer at (x, y), in CSS pixels
 * from the top left of the tip's positioned parent: below and right of it,
 * or on the other side where that would run past the parent's edge.
 * Set straight on the element, so following the pointer re-renders nothing.
 */
export function placeTip(tip: HTMLElement | null, x: number, y: number) {
  const box = tip?.offsetParent;
  if (!tip || !box) return;
  const gap = 14;
  const w = tip.offsetWidth;
  const h = tip.offsetHeight;
  const left = x + gap + w > box.clientWidth ? Math.max(0, x - gap - w) : x + gap;
  const top = y + gap + h > box.clientHeight ? Math.max(0, y - gap - h) : y + gap;
  tip.style.transform = `translate(${left}px, ${top}px)`;
}
