import { useSyncExternalStore } from "react";

/** The colour scheme asked for in this browser: the system's (the default), or always light or dark. */
export type ThemeChoice = "system" | "light" | "dark";

/** Where the choice is kept; `index.html` reads it too, to set the scheme before the first paint. */
const KEY = "apctl-theme";

const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

function stored(): ThemeChoice {
  try {
    const v = localStorage.getItem(KEY);
    return v === "light" || v === "dark" ? v : "system";
  } catch {
    // Storage refused (a private window, say): the system's.
    return "system";
  }
}

let choice = stored();
const listeners = new Set<() => void>();

const isDark = () => (choice === "system" ? systemDark.matches : choice === "dark");

/** Sets the page's scheme (`data-theme` on <html>, which the stylesheet's palettes key on) and tells those following it. */
function apply() {
  document.documentElement.dataset.theme = isDark() ? "dark" : "light";
  listeners.forEach((l) => l());
}

// The system's scheme can change while the page is open (at dusk, say): followed only while the choice is the system's.
systemDark.addEventListener("change", () => {
  if (choice === "system") apply();
});
apply();

export function setTheme(next: ThemeChoice) {
  choice = next;
  try {
    if (next === "system") localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, next);
  } catch {
    // Kept for this page only.
  }
  apply();
}

const subscribe = (onChange: () => void) => {
  listeners.add(onChange);
  return () => listeners.delete(onChange);
};

/** Whether the page shows its dark palette now, following changes (the charts redraw with it). */
export const useDarkMode = () => useSyncExternalStore(subscribe, isDark);

/** The choice made in this browser, following changes. */
export const useThemeChoice = () => useSyncExternalStore(subscribe, () => choice);
