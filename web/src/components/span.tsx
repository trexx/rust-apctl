import { createContext } from "react";
import type { ReactNode } from "react";
import type { TimeSpan } from "../api";

// Apart from Chart.tsx, which loads Plot.tsx (and uPlot) on demand: Plot.tsx
// reads these, and importing them from Chart.tsx would be a cycle.

/** The page's time span: charts show exactly this window, gaps included. */
export const SpanContext = createContext<TimeSpan | null>(null);

/** When provided, dragging across a chart selects that time window for the whole page. */
export const ZoomContext = createContext<
  ((from: number, to: number) => void) | null
>(null);

/** How far before now, by the browser's clock, a window may end and still mean "now". */
export const NOW_SLACK = 60;

/**
 * The window dragged across on a chart, or the range from its start until now
 * where it ends at about now (`NOW_SLACK`): so the server, whose clock decides
 * where a live range ends, has it end now, and a browser clock a few seconds
 * behind doesn't leave out what came in since. Its start stays where it was picked.
 */
const zoomed = (from: number, to: number): TimeSpan =>
  to >= Date.now() / 1000 - NOW_SLACK ? { since: from } : { from, to };

/** Charts inside show `span`, and dragging across one sets it (`onSpan`, `zoomed`). */
export function SpanScope({
  span,
  onSpan,
  children,
}: {
  span: TimeSpan;
  onSpan: (s: TimeSpan) => void;
  children: ReactNode;
}) {
  return (
    <ZoomContext.Provider value={(from, to) => onSpan(zoomed(from, to))}>
      <SpanContext.Provider value={span}>{children}</SpanContext.Provider>
    </ZoomContext.Provider>
  );
}
