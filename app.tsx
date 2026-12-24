// The Security Audit page: projects and servers, the stage of each, and one main button per row.
import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { definePluginApp, useBbNavigate, useRealtime, useRpc } from "@get-bb/plugin-sdk/app";
import { toast } from "sonner";
import type { Row, rpcContract } from "./server";
import { STAGE_LABEL, STATUS_LABEL, type Finding, type Severity, type Stage } from "./state";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { AuditOverlay, closeOverlay, mountOpener, TITLE } from "./overlay";

const CHANGED = "security-audit-changed";
const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

const stageColor: Record<Stage, string> = {
  none: "bg-muted-foreground/40",
  auditing: "bg-sky-500 animate-pulse",
  broken: "bg-destructive",
  review: "bg-amber-500",
  ready: "bg-amber-500",
  fixing: "bg-sky-500",
  recheck: "bg-amber-500",
  clean: "bg-emerald-500",
};
const severityColor: Record<Severity, string> = {
  critical: "text-destructive",
  important: "text-amber-600 dark:text-amber-400",
  minor: "text-muted-foreground",
};
const ORDER: Severity[] = ["critical", "important", "minor"];
// What waits for the owner comes first, untouched projects last.
const STAGES: Stage[] = ["review", "ready", "recheck", "broken", "fixing", "auditing", "clean", "none"];
const isOpen = (f: Finding) => f.status === "new" || f.status === "taken" || f.status === "fixed";

function useOverview() {
  const rpc = useRpc<typeof rpcContract>();
  const [rows, setRows] = useState<Row[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const refetch = useCallback(() => {
    rpc.call("overview", null).then(
      (r) => {
        setRows(r.rows);
        setError(null);
      },
      (e: unknown) => setError(errorText(e)),
    );
  }, [rpc]);
  useEffect(refetch, [refetch]);
  useRealtime(CHANGED, refetch);
  return { rows, error };
}

/** The overlay lies above the panes: a new thread opens next to them and replaces none. */
const InOverlay = createContext(false);
function useOpenThread() {
  const beside = useContext(InOverlay);
  const navigate = useBbNavigate();
  const toThread = (id: string) => {
    closeOverlay();
    if (beside) navigate.toThread(id, { split: true });
    else navigate.toThread(id);
  };
  return { toThread, beside };
}

function Counts({ findings }: { findings: Finding[] }) {
  const open = findings.filter(isOpen);
  return (
    <>
      {ORDER.map((sev) => {
        const n = open.filter((f) => f.severity === sev).length;
        return n === 0 ? null : (
          <span key={sev} className={cn("tabular-nums", severityColor[sev])}>
            {n} {sev}
          </span>
        );
      })}
    </>
  );
}

function Details({ row }: { row: Row }) {
  const list = [...row.findings].sort(
    (a, b) => Number(isOpen(b)) - Number(isOpen(a)) || ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.id - b.id,
  );
  return (
    <div className="space-y-3 border-t border-border bg-muted/30 px-4 py-3 text-sm">
      {list.length > 0 ? (
        <ul className="space-y-1.5">
          {list.map((f) => (
            <li key={f.id} className={cn("flex gap-3", !isOpen(f) && "text-muted-foreground")}>
              <span className="w-8 shrink-0 tabular-nums text-muted-foreground">#{f.id}</span>
              <span className="min-w-0 flex-1">
                {f.title}
                {f.back || f.reason ? <span className="block text-xs text-muted-foreground">{f.back || f.reason}</span> : null}
              </span>
              <span className={cn("shrink-0 text-xs", isOpen(f) && severityColor[f.severity])}>{f.severity}</span>
              <span className="w-32 shrink-0 text-right text-xs text-muted-foreground">{STATUS_LABEL[f.status]}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-muted-foreground">{row.lastAt === null ? "No finished audit yet." : "No findings."}</p>
      )}
      {row.decisions.length > 0 ? (
        <div className="text-xs text-muted-foreground">
          <p>Earlier decisions, not raised again:</p>
          <ul className="mt-1 list-disc space-y-1 pl-5">
            {row.decisions.map((d) => (
              <li key={d}>{d}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

function RowView({ row }: { row: Row }) {
  const rpc = useRpc<typeof rpcContract>();
  const { toThread, beside } = useOpenThread();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(false);

  const run = (method: "start_audit" | "start_work" | "open_report") => {
    setBusy(true);
    setAsking(false);
    const call = method === "open_report" ? rpc.call(method, { id: row.id, beside }) : rpc.call(method, { id: row.id });
    call
      .then(
        // bb opens the report itself: the thread with the file next to it.
        ({ threadId }) => (method === "open_report" ? closeOverlay() : toThread(threadId)),
        (e: unknown) => toast.error(errorText(e)),
      )
      .finally(() => setBusy(false));
  };

  const canAudit = row.stage !== "auditing" && row.stage !== "fixing";
  const auditFirst = row.stage === "none" || row.stage === "broken" || row.stage === "recheck";
  const thread = row.stage === "fixing" ? row.workThread : row.stage === "auditing" ? row.auditThread : null;
  return (
    <div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2.5">
        <button
          type="button"
          onClick={() => setOpen(!open)}
          aria-expanded={open}
          className="flex min-w-0 flex-1 basis-56 flex-col items-start gap-0.5 text-left"
        >
          <span className="flex min-w-0 items-center gap-2 text-sm">
            <span className={cn("size-2 shrink-0 rounded-full", stageColor[row.stage])} />
            <span className="truncate font-medium">{row.title}</span>
          </span>
          <span className="flex flex-wrap items-center gap-x-3 pl-4 text-xs text-muted-foreground">
            {STAGE_LABEL[row.stage]}
            {row.lastAt !== null ? <span>audited {new Date(row.lastAt).toLocaleDateString()}</span> : null}
            <Counts findings={row.findings} />
          </span>
        </button>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          {asking ? (
            <>
              <span className="text-xs text-muted-foreground">Start an audit of {row.title}?</span>
              <Button size="sm" disabled={busy} onClick={() => run("start_audit")}>Start</Button>
              <Button size="sm" variant="ghost" onClick={() => setAsking(false)}>Cancel</Button>
            </>
          ) : (
            <>
              {row.hasReport ? (
                <Button size="sm" variant={row.stage === "review" ? "default" : "outline"} disabled={busy} onClick={() => run("open_report")}>
                  Report
                </Button>
              ) : null}
              {row.stage === "ready" ? <Button size="sm" disabled={busy} onClick={() => run("start_work")}>Fix</Button> : null}
              {thread !== null ? <Button size="sm" variant="outline" onClick={() => toThread(thread)}>Open thread</Button> : null}
              {canAudit ? (
                <Button size="sm" variant={auditFirst ? "outline" : "ghost"} disabled={busy} onClick={() => setAsking(true)}>
                  {busy ? "Starting…" : row.lastAt !== null ? "Audit again" : "Audit"}
                </Button>
              ) : null}
            </>
          )}
        </div>
      </div>
      {open ? <Details row={row} /> : null}
    </div>
  );
}

function Group({ title, rows }: { title: string; rows: Row[] }) {
  if (rows.length === 0) return null;
  const sorted = [...rows].sort((a, b) => STAGES.indexOf(a.stage) - STAGES.indexOf(b.stage) || a.title.localeCompare(b.title));
  return (
    <section className="mt-5 first:mt-0">
      <h2 className="mb-2 text-sm font-semibold">{title}</h2>
      <div className="divide-y divide-border overflow-hidden rounded-lg border border-border bg-card">
        {sorted.map((r) => (
          <RowView key={r.id} row={r} />
        ))}
      </div>
    </section>
  );
}

function AuditPage() {
  const { rows, error } = useOverview();
  return (
    <div className="h-full min-h-0 flex-1 overflow-y-auto">
      <div className="mx-auto box-border w-full max-w-4xl px-4 pb-8 pt-3 md:px-5 md:pt-4">
        {error ? <p className="mb-3 text-sm text-destructive">{error}</p> : null}
        {rows === null && !error ? <p className="mt-6 text-center text-sm text-muted-foreground">Loading…</p> : null}
        {rows?.length === 0 ? <p className="mt-6 text-center text-sm text-muted-foreground">Add a project to bb and it appears here.</p> : null}
        <Group title="Projects" rows={rows?.filter((r) => r.kind === "project") ?? []} />
        <Group title="Servers" rows={rows?.filter((r) => r.kind === "server") ?? []} />
      </div>
    </div>
  );
}

function useWaitingBadge() {
  const rpc = useRpc<typeof rpcContract>();
  const [count, setCount] = useState(0);
  const refetch = useCallback(() => {
    rpc.call("waiting", null).then((r) => setCount(r.count), () => undefined);
  }, [rpc]);
  useEffect(refetch, [refetch]);
  useRealtime(CHANGED, refetch);
  return count === 0 ? null : { count, label: `${count} waiting for your decision` };
}

const OverlayPage = () => (
  <InOverlay.Provider value={true}>
    <AuditPage />
  </InOverlay.Provider>
);

export default definePluginApp((app) => {
  // A click in the sidebar opens the page above the thread panes, so the layout stays as it was.
  app.contentScripts.register({ id: "audit-opener", mount: mountOpener });
  app.slots.experimental_appOverlay({ id: "audit", component: () => <AuditOverlay render={() => <OverlayPage />} /> });
  app.slots.navPanel({
    id: "audit",
    title: TITLE,
    icon: "security-audit/shield",
    path: "audit",
    component: AuditPage,
    experimental_useBadge: useWaitingBadge,
  });
});
