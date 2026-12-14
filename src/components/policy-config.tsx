"use client";

import { useState, type ReactNode } from "react";
import { ChevronRight, Clock, Cloud, Filter, ShieldCheck, Users } from "lucide-react";
import type { ConditionalAccessConditionSet } from "@/lib/graph-client";
import { buildUserConditionRows } from "@/lib/policy-plan-visualizer";
import { resolveGuid, resolveRoleName, type GuidResolverMaps } from "@/lib/role-names";
import { cn } from "@/lib/utils";

type Json = Record<string, unknown>;
type UserSet = ConditionalAccessConditionSet["users"];

// Session controls the shared summaries already describe. Anything else that is set is
// listed by name, so the readable view never hides a control the JSON contains.
const SUMMARIZED_SESSION_KEYS = new Set([
  "signInFrequency",
  "persistentBrowser",
  "cloudAppSecurity",
  "globalSecureAccessFilteringProfile",
  "continuousAccessEvaluation",
  "disableResilienceDefaults",
]);
const SESSION_LABELS: Record<string, string> = {
  applicationEnforcedRestrictions: "App enforced restrictions",
  secureSignInSession: "Secure sign-in session (token protection)",
};

/**
 * The shared summaries print sign-in frequency as value + type, which reads "null null"
 * for "every time", and drop the Cloud App Security mode. This fills both in.
 */
export function sessionLines(input: unknown, summarized: string[], listUnsummarized = true): string[] {
  // Custom-repo templates are user JSON: ignore anything that isn't a plain object.
  if (!input || typeof input !== "object" || Array.isArray(input)) return summarized;
  const session = input as Json;
  const lines = summarized.filter((l) => !l.startsWith("Sign-in frequency:"));
  const sif = session.signInFrequency as Json | undefined;
  if (sif?.isEnabled) {
    lines.unshift(
      sif.frequencyInterval === "everyTime" || sif.value == null
        ? "Sign-in frequency: every time"
        : `Sign-in frequency: ${String(sif.value)} ${String(sif.type)}`
    );
  }
  const cas = session.cloudAppSecurity as Json | undefined;
  const casAt = lines.indexOf("Cloud App Security");
  if (cas?.isEnabled && cas.cloudAppSecurityType && casAt >= 0) lines[casAt] = `Cloud App Security: ${String(cas.cloudAppSecurityType)}`;
  if (listUnsummarized)
    for (const [key, value] of Object.entries(session)) {
      if (SUMMARIZED_SESSION_KEYS.has(key) || key === "additionalProperties" || value == null) continue;
      const enabled = typeof value === "object" ? (value as Json).isEnabled === true : value === true;
      if (enabled) lines.push(SESSION_LABELS[key] ?? key);
    }
  return lines;
}

// Which ids each buildUserConditionRows row was built from, so a long row can list them one by one.
const ROW_IDS: Record<string, [(u: NonNullable<UserSet>) => string[] | undefined, boolean]> = {
  "Include Users": [(u) => u.includeUsers?.filter((id) => !["All", "None", "GuestsOrExternalUsers"].includes(id)), false],
  "Exclude Users": [(u) => u.excludeUsers, false],
  "Include Groups": [(u) => u.includeGroups, false],
  "Exclude Groups": [(u) => u.excludeGroups, false],
  "Include Roles": [(u) => u.includeRoles, true],
  "Exclude Roles": [(u) => u.excludeRoles, true],
};

type UserRow = { label: string; items: string[] };

/** User include/exclude rows with names resolved, minus the one the summary already says. */
export function userRows(users: UserSet | undefined, maps: GuidResolverMaps | undefined, summary: string | null): UserRow[] {
  if (!users) return [];
  return buildUserConditionRows(users, maps)
    .filter(([k, v]) => !(k === "Include Users" && v === "All users" && summary?.startsWith("All users")))
    .map(([label, value]) => {
      const spec = ROW_IDS[label];
      const ids = spec?.[0](users) ?? [];
      const items = ids.map((id) => (spec[1] ? resolveRoleName(id, maps) : resolveGuid(id, maps)));
      // Only list one by one when the names rebuild the exact row text.
      return { label, items: items.length > 1 && items.join(", ") === value ? items : [value] };
    });
}

const LONG = 3;

function Column({ icon: Icon, label, items, empty, children }: { icon: typeof Users; label: string; items: string[]; empty: string; children?: ReactNode }) {
  return (
    <div className="flex min-w-0 items-start gap-2">
      <Icon aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-muted" />
      <div className="min-w-0 flex-1">
        <p className="text-xs font-medium text-muted">{label}</p>
        {items.length ? (
          <ul className="mt-0.5 space-y-0.5">
            {items.map((item, i) => (
              <li key={i} className="text-sm text-ink2">
                {item}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-muted">{empty}</p>
        )}
        {children}
      </div>
    </div>
  );
}

/**
 * One policy's configuration in five columns. User include/exclude details sit under
 * Users; a list longer than three names opens full width below the columns.
 */
export function PolicyConfigGrid({
  users,
  rows,
  apps,
  conditions,
  grant,
  session,
}: {
  users: string | null;
  rows: UserRow[];
  apps: string | null;
  conditions: string[];
  grant: string[];
  session: string[];
}) {
  const [openRows, setOpenRows] = useState<Set<string>>(new Set());
  const toggle = (label: string) =>
    setOpenRows((prev) => {
      const next = new Set(prev);
      if (!next.delete(label)) next.add(label);
      return next;
    });
  return (
    <div className="grid grid-cols-[repeat(auto-fit,minmax(11rem,1fr))] gap-x-4 gap-y-3">
      <Column icon={Users} label="Users" items={users ? [users] : []} empty="None">
        {rows.length > 0 && (
          <dl className="mt-1.5 space-y-1 text-xs">
            {rows.map((r) => (
              <div key={r.label}>
                <dt className="text-muted">{r.label}</dt>
                <dd className="text-ink2">
                  {r.items.length > LONG ? (
                    <button
                      type="button"
                      aria-expanded={openRows.has(r.label)}
                      onClick={() => toggle(r.label)}
                      className="-ml-1 inline-flex min-h-11 items-center gap-1 rounded-md px-1 font-medium text-acc hover:bg-raised"
                    >
                      <ChevronRight aria-hidden="true" className={cn("h-3.5 w-3.5 transition-transform", openRows.has(r.label) && "rotate-90")} />
                      <span data-added="list-count">{r.items.length} names</span>
                    </button>
                  ) : (
                    r.items.map((item, i) => <span key={i} className="block">{item}</span>)
                  )}
                </dd>
              </div>
            ))}
          </dl>
        )}
      </Column>
      <Column icon={Cloud} label="Target resources" items={apps ? [apps] : []} empty="None" />
      <Column icon={Filter} label="Conditions" items={conditions} empty="No conditions" />
      <Column icon={ShieldCheck} label="Grant controls" items={grant} empty="No grant controls" />
      <Column icon={Clock} label="Session controls" items={session} empty="No session controls" />
      {rows
        .filter((r) => r.items.length > LONG && openRows.has(r.label))
        .map((r) => (
          <div key={r.label} className="col-span-full rounded-lg bg-raised p-3">
            <p data-added="list-heading" className="mb-2 text-xs font-medium text-muted">{r.label}</p>
            <ul className="flex flex-wrap gap-1">
              {r.items.map((item, i) => (
                <li key={i} className="rounded-md border border-line bg-panel px-2 py-0.5 text-xs text-ink2">
                  {item}
                </li>
              ))}
            </ul>
          </div>
        ))}
    </div>
  );
}
