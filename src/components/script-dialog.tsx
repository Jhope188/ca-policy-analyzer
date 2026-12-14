"use client";

import { useRef, useState } from "react";
import Link from "next/link";
import { Download, FileCode, X } from "lucide-react";
import { highlightPowerShell, type PsToken } from "./highlight-ps";
import { cn } from "@/lib/utils";

const SCRIPT_URL = `${process.env.NEXT_PUBLIC_BASE_PATH ?? ""}/ca-offline-export.ps1`;

const TOKEN_CLASS: Record<NonNullable<PsToken["kind"]>, string> = {
  comment: "italic text-muted",
  string: "text-(--green)",
  variable: "text-(--violet)",
  cmdlet: "text-acc",
  keyword: "text-(--red)",
  parameter: "text-(--amber)",
  type: "text-(--info)",
  number: "text-(--orange)",
};

// "Show the script" opens the export script in a popup, loaded from the same URL the
// Download button serves, so people can read exactly what they will run first.
export function ScriptDialog({ className }: { className?: string }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const pressedOnBackdrop = useRef(false);
  const [script, setScript] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  const open = () => {
    dialog.current?.showModal();
    if (script !== null) return;
    setFailed(false);
    fetch(SCRIPT_URL)
      .then((r) => (r.ok ? r.text() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then(setScript, () => setFailed(true));
  };

  return (
    <>
      <button type="button" onClick={open} className={className}>
        <FileCode className="h-4 w-4" aria-hidden="true" />
        Show the script
      </button>
      <dialog
        ref={dialog}
        aria-labelledby="script-dialog-title"
        // A click on the backdrop lands on the dialog itself; close on it, like Esc. A text selection
        // dragged out of the code also ends on the dialog, so the press must start there too.
        onPointerDown={(e) => (pressedOnBackdrop.current = e.target === e.currentTarget)}
        onClick={(e) => pressedOnBackdrop.current && e.target === e.currentTarget && dialog.current?.close()}
        className="m-auto max-h-[85dvh] w-[min(56rem,calc(100vw-2rem))] flex-col overflow-hidden rounded-2xl border border-line bg-panel p-0 text-ink backdrop:bg-black/50 open:flex"
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-line px-5 py-3">
          <div className="mr-auto">
            <h2 id="script-dialog-title" className="font-mono text-sm font-semibold">ca-offline-export.ps1</h2>
            <p className="text-[13px] text-muted">
              {script !== null && `${script.trimEnd().split("\n").length} lines, read-only. `}
              Needs PowerShell 7.{" "}
              <Link href="/offline-export" className="font-semibold text-acc underline underline-offset-2 hover:text-acc2">
                How to run it
              </Link>
            </p>
          </div>
          <a
            href={SCRIPT_URL}
            download
            className="inline-flex min-h-11 items-center gap-2 rounded-full bg-acc px-5 text-[13px] font-semibold text-onacc hover:bg-acc2"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            Download
          </a>
          <button
            type="button"
            onClick={() => dialog.current?.close()}
            aria-label="Close"
            className="inline-flex h-11 w-11 items-center justify-center rounded-full text-muted hover:bg-raised hover:text-ink"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>
        <pre className={cn("min-h-0 flex-1 overflow-auto bg-bg px-5 py-4 font-mono text-[12px] leading-relaxed text-ink2", failed && "whitespace-normal font-sans text-sm")}>
          {failed ? (
            "The script could not be loaded here. Use Download to get it."
          ) : script === null ? (
            "Loading…"
          ) : (
            <code>
              {highlightPowerShell(script).map((t, i) =>
                t.kind ? <span key={i} className={TOKEN_CLASS[t.kind]}>{t.text}</span> : t.text
              )}
            </code>
          )}
        </pre>
      </dialog>
    </>
  );
}
