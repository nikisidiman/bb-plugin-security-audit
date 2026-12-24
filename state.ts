// Memory of one audited target: findings, audit rounds, and owner decisions. Pure rules, no bb.
import { z } from "zod";

export const severity = z.enum(["critical", "important", "minor"]);
export type Severity = z.infer<typeof severity>;

const status = z.enum(["new", "taken", "skipped", "fixed", "verified"]);
export type FindingStatus = z.infer<typeof status>;
export const STATUS_LABEL: Record<FindingStatus, string> = {
  new: "needs a decision",
  taken: "to fix",
  skipped: "skipped",
  fixed: "fixed, not verified",
  verified: "fixed",
};

export const findingSchema = z.object({
  id: z.number().int(),
  title: z.string(),
  severity,
  where: z.string(),
  fix: z.string(),
  status,
  /** Why the owner skipped it. */
  reason: z.string().default(""),
  /** Why it was raised again: the risk grew or the hole came back. */
  back: z.string().default(""),
  round: z.number().int(),
});
export type Finding = z.infer<typeof findingSchema>;

const roundSchema = z.object({
  n: z.number().int(),
  threadId: z.string(),
  startedAt: z.number(),
  finishedAt: z.number().nullable(),
  report: z.string(),
});
const workSchema = z.object({ threadId: z.string(), startedAt: z.number(), doneAt: z.number().nullable() });

export const stateSchema = z.object({
  nextId: z.number().int().default(1),
  findings: z.array(findingSchema).default([]),
  rounds: z.array(roundSchema).default([]),
  work: workSchema.nullable().default(null),
  /** Owner decisions that are not tied to a finding. */
  decisions: z.array(z.string()).default([]),
});
export type AuditState = z.infer<typeof stateSchema>;
export const emptyState = (): AuditState => stateSchema.parse({});

const submittedFinding = z.strictObject({
  /** Number of an earlier finding, when this is the same one. */
  id: z.number().int().positive().optional(),
  title: z.string().trim().min(3).max(200),
  severity,
  where: z.string().trim().min(1).max(500),
  fix: z.string().trim().min(1).max(1000),
  /** Only for skipped findings: how the risk grew. */
  grew: z.string().trim().max(500).optional(),
});
export const submissionSchema = z.strictObject({
  findings: z.array(submittedFinding).max(200),
  /** Numbers of earlier findings that are gone. */
  resolved: z.array(z.number().int().positive()).default([]),
});
export type Submission = z.infer<typeof submissionSchema>;

export const lastRound = (s: AuditState) => s.rounds.at(-1);
export const nums = (list: number[]) => list.map((n) => `#${n}`).join(", ");

/** Accept a report: earlier findings are reconciled, new ones get numbers. */
export function applyAudit(s: AuditState, sub: Submission, report: string, at: number): AuditState {
  const round = lastRound(s);
  if (round === undefined || round.finishedAt !== null) throw new Error("No audit is waiting for a report");
  const known = new Set(s.findings.map((f) => f.id));
  const named = [...sub.findings.flatMap((f) => (f.id === undefined ? [] : [f.id])), ...sub.resolved];
  const twice = [...new Set(named.filter((id, i) => named.indexOf(id) !== i))];
  if (twice.length > 0) throw new Error(`Findings named twice: ${nums(twice)}`);
  const alien = named.filter((id) => !known.has(id));
  if (alien.length > 0) throw new Error(`Unknown numbers: ${nums(alien)}. Do not set an id on a new finding`);
  // An earlier hole must never disappear silently: every open one needs an answer.
  const silent = s.findings.filter((f) => ["new", "taken", "fixed"].includes(f.status) && !named.includes(f.id));
  if (silent.length > 0) {
    throw new Error(
      `Nothing said about earlier findings ${nums(silent.map((f) => f.id))}: if still there, list it in findings with its id; if gone, put the number in resolved`,
    );
  }
  const seen = new Map(sub.findings.flatMap((f) => (f.id === undefined ? [] : [[f.id, f] as const])));
  const findings = s.findings.map((f): Finding => {
    if (sub.resolved.includes(f.id)) return { ...f, status: "verified", back: "" };
    const found = seen.get(f.id);
    // What the owner skipped stays down until the risk grows.
    if (found === undefined || (f.status === "skipped" && !found.grew)) return f;
    const next = { ...f, title: found.title, severity: found.severity, where: found.where, fix: found.fix };
    if (f.status === "skipped") return { ...next, status: "new", back: found.grew ?? "" };
    if (f.status === "verified") return { ...next, status: "new", back: "Was fixed, but came back" };
    // Marked fixed but still there: the owner has already decided to fix it.
    if (f.status === "fixed") return { ...next, status: "taken", back: "The fix did not work" };
    return next;
  });
  let nextId = s.nextId;
  for (const f of sub.findings) {
    if (f.id !== undefined) continue;
    findings.push({
      id: nextId++, title: f.title, severity: f.severity, where: f.where, fix: f.fix,
      status: "new", reason: "", back: "", round: round.n,
    });
  }
  return { ...s, nextId, findings, rounds: [...s.rounds.slice(0, -1), { ...round, finishedAt: at, report }] };
}

function requireStatus(s: AuditState, ids: number[], allowed: FindingStatus[], what: string) {
  const known = new Map(s.findings.map((f) => [f.id, f.status]));
  const bad = ids.filter((id) => {
    const st = known.get(id);
    return st === undefined || !allowed.includes(st);
  });
  if (bad.length > 0) throw new Error(`${what}: ${nums(bad)} — no such number, or the finding is in another state`);
}

export function decide(s: AuditState, take: number[], skip: number[], reason: string): AuditState {
  const both = take.filter((id) => skip.includes(id));
  if (both.length > 0) throw new Error(`Cannot both take and skip: ${nums(both)}`);
  requireStatus(s, [...take, ...skip], ["new", "taken", "skipped"], "Decision not recorded");
  return {
    ...s,
    findings: s.findings.map((f) => {
      if (take.includes(f.id)) return { ...f, status: "taken", reason: "" };
      if (skip.includes(f.id)) return { ...f, status: "skipped", reason, back: "" };
      return f;
    }),
  };
}

export function markFixed(s: AuditState, ids: number[]): AuditState {
  requireStatus(s, ids, ["taken", "fixed"], "Not marked");
  return { ...s, findings: s.findings.map((f) => (ids.includes(f.id) ? { ...f, status: "fixed" } : f)) };
}

export function finishWork(s: AuditState, at: number): AuditState {
  if (s.work === null || s.work.doneAt !== null) throw new Error("No fixes are in progress");
  const left = s.findings.filter((f) => f.status === "taken").map((f) => f.id);
  if (left.length > 0) throw new Error(`Not fixed yet: ${nums(left)}. Fix them, or ask the owner whether to skip`);
  return { ...s, work: { ...s.work, doneAt: at } };
}

export const stage = z.enum(["none", "auditing", "broken", "review", "ready", "fixing", "recheck", "clean"]);
export type Stage = z.infer<typeof stage>;
export const STAGE_LABEL: Record<Stage, string> = {
  none: "not audited",
  auditing: "audit running",
  broken: "audit interrupted",
  review: "needs your decisions",
  ready: "ready to fix",
  fixing: "fixing",
  recheck: "needs a re-audit",
  clean: "clean",
};

/** alive: whether the thread that runs the audit or the fixes still exists. */
export function stageOf(s: AuditState, alive: boolean): Stage {
  const round = lastRound(s);
  if (round !== undefined && round.finishedAt === null) return alive ? "auditing" : "broken";
  if (s.work !== null && s.work.doneAt === null && alive) return "fixing";
  if (round === undefined) return "none";
  // Undecided minor findings do not keep a target from being clean.
  if (s.findings.some((f) => f.status === "new" && f.severity !== "minor")) return "review";
  if (s.findings.some((f) => f.status === "taken")) return "ready";
  if (s.findings.some((f) => f.status === "fixed")) return "recheck";
  return "clean";
}

/** The thread the current stage depends on. */
export function currentThread(s: AuditState): string | null {
  const round = lastRound(s);
  if (round !== undefined && round.finishedAt === null) return round.threadId;
  return s.work !== null && s.work.doneAt === null ? s.work.threadId : null;
}

function findingText(f: Finding): string {
  const lines = [`#${f.id} [${f.severity}, ${STATUS_LABEL[f.status]}] ${f.title}`, `   where: ${f.where}`, `   fix: ${f.fix}`];
  if (f.reason) lines.push(`   skipped because: ${f.reason}`);
  if (f.back) lines.push(`   raised again: ${f.back}`);
  return lines.join("\n");
}

export function listText(s: AuditState, withClosed: boolean): string {
  const shown = s.findings.filter((f) => withClosed || f.status !== "verified");
  const parts = [shown.length > 0 ? shown.map(findingText).join("\n") : "No findings."];
  if (s.decisions.length > 0) {
    parts.push(`Earlier owner decisions, do not raise again:\n${s.decisions.map((d) => `- ${d}`).join("\n")}`);
  }
  return parts.join("\n\n");
}

/** "3, 7" or "3-5" to numbers. */
export function parseIds(raw: string): number[] {
  const out = raw.split(/[\s,#]+/).filter(Boolean).flatMap((part) => {
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part);
    if (m === null) throw new Error(`Not a finding number: "${part}". Example: 3,7 or 3-5`);
    const from = Number(m[1]);
    const to = Number(m[2] ?? m[1]);
    if (to < from || to - from > 500) throw new Error(`Not a valid range: "${part}"`);
    return Array.from({ length: to - from + 1 }, (_, i) => from + i);
  });
  return [...new Set(out)];
}
