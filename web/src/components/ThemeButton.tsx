import { setTheme, useDarkMode, useThemeChoice } from "../theme";
import type { ThemeChoice } from "../theme";

/** Each choice, and the one a click moves to. */
const NEXT: Record<ThemeChoice, ThemeChoice> = { system: "light", light: "dark", dark: "system" };

const ICONS: Record<ThemeChoice, string> = {
  // A screen: as the system has it.
  system: "M4 5h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1h-6v2h3v2H7v-2h3v-2H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1zm1 2v8h14V7z",
  // A sun.
  light:
    "M12 7a5 5 0 1 1 0 10 5 5 0 0 1 0-10zm0-5 1.5 3h-3zm0 20-1.5-3h3zM2 12l3-1.5v3zm20 0-3 1.5v-3zM4.9 4.9l3.2 1.1-2.1 2.1zm14.2 14.2-3.2-1.1 2.1-2.1zM4.9 19.1 6 15.9l2.1 2.1zM19.1 4.9 18 8.1 15.9 6z",
  // A moon.
  dark: "M14.5 3a9 9 0 1 0 6.5 15.2A8 8 0 0 1 14.5 3z",
};

/** The header's colour scheme switch for this browser: the system's, light or dark, in turn. */
export function ThemeButton() {
  const choice = useThemeChoice();
  const dark = useDarkMode();
  const now = choice === "system" ? `the system's (${dark ? "dark" : "light"} now)` : choice;
  const label = `Colours: ${now}. Click for ${NEXT[choice] === "system" ? "the system's" : NEXT[choice]}.`;
  return (
    <button className="theme-btn" aria-label={label} title={label} onClick={() => setTheme(NEXT[choice])}>
      <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
        <path d={ICONS[choice]} fill="currentColor" fillRule="evenodd" />
      </svg>
    </button>
  );
}
