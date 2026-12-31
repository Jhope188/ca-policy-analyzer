// Browser storage keys, shared so the code that writes a key and the code that reads it can't drift.
export const THEME_KEY = "caTheme";
export const MODE_KEY = "caAnalyzerMode";
/** Fired on window when the app mode changes, so the header can follow without a reload. */
export const MODE_EVENT = "ca-analyzer-mode";
export const PLAN_PREFIX_KEY = "caPlanPrefix";
export const CONFIRMED_PROTECTIONS_KEY = "caConfirmedProtections";
