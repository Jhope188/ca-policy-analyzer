import { cn } from "@/lib/utils";

// The matcher writes "template targets All Users, policy does not": say what the policy does not do.
const spell = (v: string) => v.replace(/^template targets (.+), policy does not$/, "template targets $1, this policy does not target $1");

/**
 * Engine difference lines ("Label: value") as a two-column list, so a list of
 * differences reads like a diff. Lines without a short label span both columns.
 */
export function DiffList({ items, className }: { items: string[]; className?: string }) {
  return (
    <ul className={cn("grid gap-x-3 gap-y-1 rounded-md bg-gray-900 px-3 py-2 text-xs sm:grid-cols-[auto_minmax(0,1fr)]", className)}>
      {items.map((d, i) => {
        const at = d.indexOf(": ");
        return (
          <li key={i} className="sm:col-span-2 sm:grid sm:grid-cols-subgrid">
            {at > 0 && at < 40 ? (
              <>
                <span className="block text-gray-500">{d.slice(0, at)}</span>
                <span className="block min-w-0 text-gray-200">{spell(d.slice(at + 2))}</span>
              </>
            ) : (
              <span className="text-gray-200 sm:col-span-2">{d}</span>
            )}
          </li>
        );
      })}
    </ul>
  );
}
