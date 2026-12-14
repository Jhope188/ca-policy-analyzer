// The engine's summary strings carry decorative emoji ("✅ Require MFA", "📊 Report-only").
// The UI shows them without; the engine and its exports keep them unchanged.
// ©, ® and ™ are Extended_Pictographic too, but belong to names ("Adobe® Acrobat Sign").
const PICTOGRAPH = /(?![©®™])\p{Extended_Pictographic}️?\s*/gu;

export const plain = (s: string): string => s.replace(PICTOGRAPH, "").trim();

/** plain() applied to every string in a summary object (arrays and plain objects only). */
export function plainAll<T>(value: T): T {
  if (typeof value === "string") return plain(value) as T;
  if (Array.isArray(value)) return value.map(plainAll) as T;
  if (value && typeof value === "object" && Object.getPrototypeOf(value) === Object.prototype) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, plainAll(v)])) as T;
  }
  return value;
}
