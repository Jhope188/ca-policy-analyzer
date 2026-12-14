/**
 * The run-progress panel, rendered.
 * Run: npx tsx scripts/check-run-progress.tsx
 */

import assert from "node:assert/strict";
import React from "react";
import { renderToString } from "react-dom/server";
import { RunProgress } from "../src/components/run-progress";
import { liveStepList } from "../src/lib/run-steps";

/** renderToString splits adjacent nodes with `<!-- -->`. */
function text(node: React.ReactElement): string {
  return renderToString(node)
    .replace(/<!--\s*-->/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;|&apos;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
}

const checks: Array<[string, () => void]> = [
  [
    "the progress list annotates no individual step",
    () => {
      const steps = liveStepList(true);
      const out = text(<RunProgress steps={steps} current={steps[5]} />);
      assert.ok(!/slowest/i.test(out));
      assert.ok(!/heaviest/i.test(out));
    },
  ],
  [
    "progress counts the current step, and reports a skip in the footnote",
    () => {
      const steps = liveStepList(false);
      const out = text(
        <RunProgress steps={steps} current={steps[2]} note="sign-in log scan skipped" />
      );
      assert.match(out, new RegExp(`Step 3 of ${steps.length}`));
      assert.match(out, /sign-in log scan skipped/);
    },
  ],
  [
    "an unlisted label still renders as the running step",
    () => {
      const steps = liveStepList(true);
      const out = text(<RunProgress steps={steps} current="Something unexpected" />);
      assert.match(out, /Something unexpected/);
      assert.match(out, new RegExp(`Step 1 of ${steps.length}`));
    },
  ],
];

let failed = 0;
for (const [name, fn] of checks) {
  try {
    fn();
    console.log(`  ok   ${name}`);
  } catch (e) {
    failed += 1;
    console.error(`  FAIL ${name}`);
    console.error(`       ${e instanceof Error ? e.message : String(e)}`);
  }
}

console.log(`\n${checks.length - failed}/${checks.length} checks passed`);
if (failed > 0) process.exit(1);
