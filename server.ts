// Security Audit.
//
// Every bb project, and every server named in settings, has its own memory (state.ts) in plugin storage.
// The loop: audit thread -> owner decisions -> lead thread for fixes -> new audit thread.
// Agents move it with `bb security-audit`; the owner uses the page or plain words in chat.
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { cliCommand, defineCli, defineRpcContract, PluginCliError, type BbPluginApi } from "@get-bb/plugin-sdk";
import { z } from "zod";
import { auditPrompt, moreWorkPrompt, workPrompt, type Target } from "./prompts";
import {
  applyAudit,
  currentThread,
  decide,
  emptyState,
  findingSchema,
  finishWork,
  lastRound,
  listText,
  markFixed,
  nums,
  parseIds,
  stage,
  stageOf,
  STAGE_LABEL,
  stateSchema,
  submissionSchema,
  type AuditState,
} from "./state";

const CHANGED = "security-audit-changed";
const REPORT_MAX = 2_000_000;
/** An ssh alias goes into prompts as a command, so only plain names are allowed. */
const HOST = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

const row = z.object({
  id: z.string(),
  title: z.string(),
  kind: z.enum(["server", "project"]),
  stage,
  findings: z.array(findingSchema),
  decisions: z.array(z.string()),
  rounds: z.number(),
  lastAt: z.number().nullable(),
  auditThread: z.string().nullable(),
  workThread: z.string().nullable(),
  hasReport: z.boolean(),
});
export type Row = z.infer<typeof row>;
const byId = z.object({ id: z.string().min(1).max(100) });
const threadRef = z.object({ threadId: z.string() });

export const rpcContract = defineRpcContract({
  overview: { input: z.null(), output: z.object({ rows: z.array(row) }) },
  start_audit: { input: byId, output: threadRef },
  start_work: { input: byId, output: threadRef },
  open_report: { input: byId.extend({ beside: z.boolean() }), output: threadRef },
  waiting: { input: z.null(), output: z.object({ count: z.number() }) },
});

const today = () => new Date().toLocaleDateString("en-US", { day: "numeric", month: "long", year: "numeric" });
const isoDay = () => new Date().toLocaleDateString("sv-SE");
const plainName = (s: string) => s.replace(/[^\p{L}\p{N}\s-]/gu, "").replace(/\s+/g, " ").trim().toLowerCase();
const slug = (s: string) => s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-|-$/g, "").slice(0, 50) || "project";

export default async function plugin(bb: BbPluginApi) {
  const settings = bb.settings.define({
    servers: {
      type: "string",
      label: "Servers",
      description: "Optional. Host names from your ssh config, separated by commas. Each one gets its own audit of system settings.",
      default: "",
    },
    section: {
      type: "string",
      label: "Sidebar section",
      description: "Optional. Name of an existing sidebar section for new threads.",
      default: "",
    },
    reports: {
      type: "string",
      label: "Reports folder",
      description: "Absolute path. Empty: security-audits in your home folder.",
      default: "",
    },
    instructions: {
      type: "string",
      label: "Your instructions",
      description: "Added to every audit and fix thread: report language, how you approve a merge or a deploy, what is out of scope.",
      experimental_multiline: true,
      experimental_schema: z.string().max(8000, "At most 8000 characters"),
      default: "",
    },
  });
  const publish = () => bb.realtime.publish(CHANGED, { at: Date.now() });

  // ───────── memory ─────────
  const keyOf = (id: string) => `state:${id}`;
  async function read(id: string): Promise<AuditState> {
    const raw = await bb.storage.kv.get<unknown>(keyOf(id));
    // Never replace damaged memory with an empty one: the next write would erase it.
    return raw === undefined ? emptyState() : stateSchema.parse(raw);
  }
  // One change at a time: two quick clicks must not create two threads.
  let queue: Promise<unknown> = Promise.resolve();
  function inQueue<T>(work: () => Promise<T>): Promise<T> {
    const next = queue.then(work);
    queue = next.catch(() => undefined);
    return next;
  }
  async function write(id: string, next: AuditState) {
    await bb.storage.kv.set(keyOf(id), next);
    publish();
  }
  const change = (id: string, edit: (s: AuditState) => AuditState | Promise<AuditState>) =>
    inQueue(async () => {
      const next = await edit(await read(id));
      await write(id, next);
      return next;
    });

  // ───────── targets ─────────
  async function targets(): Promise<Target[]> {
    const [projects, { primaryHostId }, { servers }] = await Promise.all([
      bb.sdk.projects.list({ includePersonal: true }),
      bb.sdk.system.config(),
      settings.get(),
    ]);
    const list = projects.flatMap((p): Target[] => {
      const source = p.sources.find((s) => s.isDefault) ?? p.sources[0];
      if (p.kind === "personal" || source === undefined) return [];
      // Without git there is no worktree: such a project is audited in its own folder.
      const git = p.gitRemoteUrl !== null || (source.hostId === primaryHostId && existsSync(join(source.path, ".git")));
      return [{ id: p.id, title: p.name, kind: "project", projectId: p.id, hostId: source.hostId, git }];
    });
    const personal = projects.find((p) => p.kind === "personal");
    const hosts = [...new Set(servers.split(/[\s,]+/).filter((s) => HOST.test(s)))];
    if (personal !== undefined && primaryHostId !== null) {
      for (const h of hosts) {
        list.push({ id: `server-${h}`, title: h, kind: "server", projectId: personal.id, hostId: primaryHostId, git: false });
      }
    }
    return list;
  }
  /** By id, or by name when only one target has it. */
  async function targetBy(key: string): Promise<Target> {
    const all = await targets();
    const exact = all.find((t) => t.id === key);
    if (exact !== undefined) return exact;
    const named = all.filter((t) => t.title.toLowerCase() === key.toLowerCase());
    if (named.length === 1 && named[0] !== undefined) return named[0];
    throw new Error(named.length > 1 ? `Several targets are named ${key}, use an id: ${named.map((t) => t.id).join(", ")}` : `No such project or server: ${key}`);
  }

  // ───────── threads ─────────
  async function isAlive(threadId: string | null): Promise<boolean> {
    if (threadId === null) return false;
    const list = await bb.sdk.threads.list({ threadIds: [threadId], archived: false, includeHidden: true, limit: 1 });
    return list.length > 0;
  }
  async function sectionId(): Promise<string | null> {
    const name = (await settings.get()).section.trim();
    if (name === "") return null;
    const found = (await bb.sdk.threadSections.list()).find((s) => plainName(s.name) === plainName(name));
    if (found === undefined) throw new Error(`There is no sidebar section "${name}". Fix it in the plugin settings`);
    return found.id;
  }
  async function spawn(t: Target, title: string, prompt: string): Promise<string> {
    const section = await sectionId();
    const thread = await bb.sdk.threads.spawn({
      projectId: t.projectId,
      ...(section === null ? {} : { sectionId: section }),
      title,
      prompt,
      environment:
        t.kind === "server"
          ? { type: "host", hostId: t.hostId, workspace: { type: "personal" } }
          : t.git
            ? { type: "host", hostId: t.hostId, workspace: { type: "managed-worktree", baseBranch: { kind: "default" } } }
            : { type: "project-default" },
    });
    return thread.id;
  }

  // ───────── the loop ─────────
  const startAudit = (key: string) =>
    inQueue(async () => {
      const t = await targetBy(key);
      let s = await read(t.id);
      const now = stageOf(s, await isAlive(currentThread(s)));
      if (now === "auditing") throw new Error("An audit is already running");
      if (now === "fixing") throw new Error("Finish the fixes first: there is nothing to verify yet");
      // An interrupted round does not count; abandoned fixes are closed, the audit shows what is left.
      if (now === "broken") s = { ...s, rounds: s.rounds.slice(0, -1) };
      const at = Date.now();
      if (s.work !== null && s.work.doneAt === null) s = { ...s, work: { ...s.work, doneAt: at } };
      const n = (lastRound(s)?.n ?? 0) + 1;
      const { instructions } = await settings.get();
      const threadId = await spawn(t, `${n > 1 ? "Repeat security audit" : "Security audit"}: ${t.title}`, auditPrompt(t, n, today(), instructions));
      await write(t.id, { ...s, rounds: [...s.rounds, { n, threadId, startedAt: at, finishedAt: null, report: "" }] });
      return threadId;
    });

  const startWork = (key: string) =>
    inQueue(async () => {
      const t = await targetBy(key);
      const s = await read(t.id);
      const now = stageOf(s, await isAlive(currentThread(s)));
      if (now === "auditing" || now === "broken") throw new Error("The audit is not finished yet");
      if (now === "fixing") throw new Error("Fixes are already in progress");
      if (!s.findings.some((f) => f.status === "taken")) {
        throw new Error("Nothing to fix yet: say in the audit thread which findings to fix");
      }
      const report = lastRound(s)?.report ?? "";
      const list = listText(s, false);
      const before = s.work?.threadId ?? null;
      let threadId: string;
      // One lead thread per target: while it is open, the next round continues in it.
      if (before !== null && (await isAlive(before))) {
        await bb.sdk.threads.send({
          threadId: before,
          mode: "auto",
          input: [{ type: "text", text: moreWorkPrompt(list, report), mentions: [] }],
        });
        threadId = before;
      } else {
        const { instructions } = await settings.get();
        threadId = await spawn(t, `Security fixes: ${t.title}`, workPrompt(t, list, report, instructions));
      }
      await write(t.id, { ...s, work: { threadId, startedAt: Date.now(), doneAt: null } });
      return threadId;
    });

  /** A file from an agent: absolute path only, so there is no guessing about the folder. */
  async function readFile(path: string, ext: string): Promise<string> {
    if (!isAbsolute(path) || !path.endsWith(ext)) throw new Error(`Need an absolute path to a ${ext} file: ${path}`);
    const file = await bb.sdk.files.read({ path });
    if (file.contentEncoding !== "utf8") throw new Error(`Not a text file: ${path}`);
    if (file.content.trim() === "" || file.content.length > REPORT_MAX) throw new Error(`The file is empty or too large: ${path}`);
    return file.content;
  }
  async function saveReport(t: Target, n: number, content: string, previous: string): Promise<string> {
    const custom = (await settings.get()).reports.trim();
    if (custom !== "" && !isAbsolute(custom)) throw new Error("The reports folder in the plugin settings must be an absolute path");
    const dir = join(custom || join(homedir(), "security-audits"), `${slug(t.title)}-${t.kind === "server" ? "server" : t.id.slice(-4)}`);
    const path = previous || join(dir, `${isoDay()}-round-${n}.md`);
    if (previous === "") await bb.sdk.files.mkdir({ path: dir, recursive: true });
    await bb.sdk.files.write({ path, content, mode: 0o600 });
    return path;
  }

  // ───────── who is calling ─────────
  type Role = "audit" | "work";
  async function whose(threadId: string | undefined): Promise<{ target: Target; role: Role } | null> {
    if (threadId === undefined) return null;
    const tree = await bb.sdk.threads.experimental_listAncestors({ threadIds: [threadId] });
    const line = [threadId, ...(tree.threads[0]?.ancestorIds ?? [])];
    for (const target of await targets()) {
      const s = await read(target.id);
      // An old audit thread must not change a new round: only the latest one counts.
      if (lastRound(s)?.threadId === threadId) return { target, role: "audit" };
      if (s.work !== null && line.includes(s.work.threadId)) return { target, role: "work" };
    }
    return null;
  }
  async function mine(threadId: string | undefined, roles: Role[]) {
    const own = await whose(threadId);
    if (own === null || !roles.includes(own.role)) {
      throw new PluginCliError(
        `This command is for ${roles.map((r) => (r === "audit" ? "the latest audit thread" : "the fixes thread")).join(" or ")}`,
        { code: "wrong_thread", hint: "All targets: bb security-audit status" },
      );
    }
    return own;
  }

  // ───────── overview ─────────
  async function overview(): Promise<{ rows: Row[] }> {
    const all = await targets();
    const states = await Promise.all(all.map((t) => read(t.id)));
    const current = [...new Set(states.flatMap((s) => currentThread(s) ?? []))];
    const alive = new Set(
      current.length === 0
        ? []
        : (await bb.sdk.threads.list({ threadIds: current, archived: false, includeHidden: true, limit: 200 })).map((t) => t.id),
    );
    return {
      rows: all.map((t, i): Row => {
        const s = states[i] ?? emptyState();
        return {
          id: t.id,
          title: t.title,
          kind: t.kind,
          stage: stageOf(s, alive.has(currentThread(s) ?? "")),
          findings: s.findings,
          decisions: s.decisions,
          rounds: s.rounds.length,
          lastAt: s.rounds.findLast((r) => r.finishedAt !== null)?.finishedAt ?? null,
          auditThread: lastRound(s)?.threadId ?? null,
          workThread: s.work?.threadId ?? null,
          hasReport: s.rounds.some((r) => r.report !== ""),
        };
      }),
    };
  }

  bb.rpc.register(rpcContract, {
    overview,
    start_audit: async ({ id }) => ({ threadId: await startAudit(id) }),
    start_work: async ({ id }) => ({ threadId: await startWork(id) }),
    open_report: async ({ id, beside }) => {
      const round = (await read((await targetBy(id)).id)).rounds.findLast((r) => r.report !== "");
      if (round === undefined) throw new Error("There is no report yet");
      await bb.sdk.threads.open({
        threadId: round.threadId,
        // Next to the open panes, not instead of them.
        ...(beside ? { split: "right" as const } : {}),
        file: { source: "host", path: round.report, lineNumber: null },
      });
      return { threadId: round.threadId };
    },
    waiting: async () => ({ count: (await overview()).rows.filter((r) => r.stage === "review" || r.stage === "ready").length }),
  });

  // ───────── command for agents ─────────
  const ok = (stdout: string) => ({ exitCode: 0, stdout: `${stdout}\n` });
  const target = { name: "target", description: "Project name or id, or server-<host>", required: true } as const;

  bb.cli.register(
    defineCli({
      name: "security-audit",
      summary: "Security audits: findings, owner decisions, fixes, repeat audits",
      commands: {
        status: cliCommand({
          summary: "Every project and server: stage and open findings",
          async run() {
            const { rows } = await overview();
            const text = rows.map((r) => {
              const open = r.findings.filter((f) => ["new", "taken", "fixed"].includes(f.status)).length;
              return `${r.title} (${r.id}): ${STAGE_LABEL[r.stage]}${open > 0 ? `, open findings: ${open}` : ""}`;
            });
            return ok(text.length > 0 ? text.join("\n") : "No projects in bb yet");
          },
        }),
        list: cliCommand({
          summary: "Findings and owner decisions for this thread's project",
          positionals: [{ ...target, required: false }],
          options: { all: { type: "boolean", description: "Include closed findings" } },
          async run({ positionals, options }, ctx) {
            const t = positionals.target === undefined ? (await mine(ctx.threadId, ["audit", "work"])).target : await targetBy(positionals.target);
            return ok(listText(await read(t.id), options.all));
          },
        }),
        audit: cliCommand({
          summary: "Start an audit (only when the owner asks)",
          positionals: [target],
          async run({ positionals }) {
            return ok(`Audit started: @thread:${await startAudit(positionals.target)}`);
          },
        }),
        submit: cliCommand({
          summary: "Submit the audit report and findings",
          options: {
            report: { type: "string", required: true, description: "Absolute path to the .md report" },
            findings: { type: "string", required: true, description: "Absolute path to the .json findings file" },
          },
          async run({ options }, ctx) {
            const { target: t } = await mine(ctx.threadId, ["audit"]);
            const [report, raw] = await Promise.all([readFile(options.report, ".md"), readFile(options.findings, ".json")]);
            const parsed = submissionSchema.safeParse(JSON.parse(raw));
            if (!parsed.success) throw new Error(`The findings file does not fit:\n${z.prettifyError(parsed.error)}`);
            const next = await change(t.id, async (s) => {
              // Rules first: a bad submission never reaches the disk.
              const done = applyAudit(s, parsed.data, "", Date.now());
              const n = lastRound(done)?.n ?? 1;
              const path = await saveReport(t, n, report, "");
              return { ...done, rounds: done.rounds.map((r) => (r.n === n ? { ...r, report: path } : r)) };
            });
            return ok(`Report accepted: [Audit report](<${lastRound(next)?.report ?? ""}>)\n\n${listText(next, false)}`);
          },
        }),
        report: cliCommand({
          summary: "Replace the text of a submitted report (for example, to add numbers)",
          options: { report: { type: "string", required: true, description: "Absolute path to the .md report" } },
          async run({ options }, ctx) {
            const { target: t } = await mine(ctx.threadId, ["audit"]);
            const content = await readFile(options.report, ".md");
            const round = lastRound(await read(t.id));
            if (round === undefined || round.report === "") throw new Error("Submit the audit first: bb security-audit submit");
            return ok(`Report updated: [Audit report](<${await saveReport(t, round.n, content, round.report)}>)`);
          },
        }),
        decide: cliCommand({
          summary: "Record the owner's decision: what to fix, what to skip",
          options: {
            take: { type: "string", default: "", description: "Numbers to fix: 1,2 or 1-4" },
            skip: { type: "string", default: "", description: "Numbers to skip" },
            reason: { type: "string", default: "", description: "Why they are skipped, in the owner's words" },
          },
          async run({ options }, ctx) {
            const { target: t } = await mine(ctx.threadId, ["audit", "work"]);
            const [take, skip] = [parseIds(options.take), parseIds(options.skip)];
            if (take.length + skip.length === 0) throw new Error("Pass --take and/or --skip with numbers");
            const next = await change(t.id, (s) => decide(s, take, skip, options.reason.trim().slice(0, 500)));
            const wait = next.findings.filter((f) => f.status === "new").map((f) => f.id);
            return ok(`Recorded. ${wait.length > 0 ? `Still undecided: ${nums(wait)}` : "Every finding has a decision."}`);
          },
        }),
        work: cliCommand({
          summary: "Create the lead thread for fixes (only when the owner says so)",
          async run(_input, ctx) {
            const { target: t } = await mine(ctx.threadId, ["audit"]);
            return ok(`Fixes are led by @thread:${await startWork(t.id)}`);
          },
        }),
        fixed: cliCommand({
          summary: "Mark findings as fixed: live and checked",
          positionals: [{ name: "ids", description: "Numbers: 1,2 or 1-4", required: true, variadic: true }],
          async run({ positionals }, ctx) {
            const { target: t } = await mine(ctx.threadId, ["work"]);
            const ids = parseIds([positionals.ids].flat().join(","));
            const next = await change(t.id, (s) => markFixed(s, ids));
            const left = next.findings.filter((f) => f.status === "taken").map((f) => f.id);
            return ok(left.length > 0 ? `Marked. Left: ${nums(left)}` : "Marked. Everything is fixed, finish with: bb security-audit done");
          },
        }),
        done: cliCommand({
          summary: "Finish the fixes and start a repeat audit",
          async run(_input, ctx) {
            const { target: t } = await mine(ctx.threadId, ["work"]);
            await change(t.id, (s) => finishWork(s, Date.now()));
            return ok(`Fixes closed. Repeat audit: @thread:${await startAudit(t.id)}`);
          },
        }),
        remember: cliCommand({
          summary: "Record an owner decision that is not among the findings",
          positionals: [target, { name: "text", description: "What was decided", required: true }],
          async run({ positionals }) {
            const { id } = await targetBy(positionals.target);
            const text = positionals.text.trim().slice(0, 1000);
            if (text === "") throw new Error("The decision is empty");
            await change(id, (s) => (s.decisions.includes(text) ? s : { ...s, decisions: [...s.decisions, text] }));
            return ok("Recorded: the next audit will not raise this");
          },
        }),
      },
    }),
  );

  // The stage depends on whether the thread is still there.
  bb.events.on("thread.archived", publish);
  bb.events.on("thread.unarchived", publish);
  bb.events.on("thread.deleted", publish);
}
