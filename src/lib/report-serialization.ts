/**
 * JSON for the offline HTML report. The analysis holds Maps and Sets, which plain
 * JSON drops, so they are tagged on the way out and rebuilt on the way in.
 */

const MAP_TAG = "__caMap";
const SET_TAG = "__caSet";

export function serializeReportData(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) => {
    if (v instanceof Map) return { [MAP_TAG]: [...v.entries()] };
    if (v instanceof Set) return { [SET_TAG]: [...v.values()] };
    return v;
  });
}

export function deserializeReportData<T>(text: string): T {
  return JSON.parse(text, (_key, v: unknown) => {
    if (v && typeof v === "object" && !Array.isArray(v)) {
      const keys = Object.keys(v);
      if (keys.length === 1 && keys[0] === MAP_TAG) return new Map((v as Record<string, [unknown, unknown][]>)[MAP_TAG]);
      if (keys.length === 1 && keys[0] === SET_TAG) return new Set((v as Record<string, unknown[]>)[SET_TAG]);
    }
    return v;
  }) as T;
}

/** Makes JSON safe inside an inline <script>: no `</script>`, `<!--` or JS line separators. */
export function escapeForInlineScript(json: string): string {
  return json
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}
