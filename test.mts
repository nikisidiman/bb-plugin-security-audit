// npm test: builds the plugin and runs the whole loop on a fake bb. No network, no real threads.
import assert from "node:assert/strict";
import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import plugin from "./server";
import { applyAudit, decide, emptyState, parseIds, stageOf, type AuditState } from "./state.ts";

// ── pure rules ──
assert.deepEqual(parseIds("#3, 5-7 5"), [3, 5, 6, 7]);
assert.throws(() => parseIds("all"), /Not a finding number/);
assert.throws(() => parseIds("7-3"), /range/);

const f = (title: string, severity = "important", more = {}) => ({ title, severity, where: "file", fix: "close it", ...more }) as never;
const opened = (s: AuditState, n: number): AuditState => ({ ...s, rounds: [...s.rounds, { n, threadId: `t${n}`, startedAt: 1, finishedAt: null, report: "" }] });
assert.equal(stageOf(emptyState(), false), "none");
assert.equal(stageOf(opened(emptyState(), 1), true), "auditing");
assert.equal(stageOf(opened(emptyState(), 1), false), "broken");
let s = applyAudit(opened(emptyState(), 1), { findings: [f("Hole one"), f("Hole two"), f("Hole three"), f("Detail", "minor")], resolved: [] }, "r", 2);
assert.deepEqual(s.findings.map((x) => x.id), [1, 2, 3, 4]);
assert.equal(stageOf(s, false), "review");
s = decide(s, [1, 3], [2], "does not matter");
assert.equal(stageOf(s, false), "ready");
assert.throws(() => decide(s, [1], [1], ""), /both take and skip/);
assert.throws(() => decide(s, [99], [], ""), /#99/);
s = { ...s, findings: s.findings.map((x) => (x.id === 1 || x.id === 3 ? { ...x, status: "fixed" as const } : x)) };
assert.equal(stageOf(s, false), "recheck");
// An earlier finding cannot vanish silently; a skipped one needs no answer.
assert.throws(() => applyAudit(opened(s, 2), { findings: [], resolved: [1] }, "r", 3), /#3, #4/);
assert.throws(() => applyAudit(opened(s, 2), { findings: [f("x x x", "minor", { id: 77 })], resolved: [1, 3, 4] }, "r", 3), /#77/);
let again = applyAudit(opened(s, 2), { findings: [f("Hole two", "important", { id: 2 }), f("Hole three", "critical", { id: 3 })], resolved: [1, 4] }, "r", 3);
assert.deepEqual(again.findings.map((x) => x.status), ["verified", "skipped", "taken", "verified"]);
again = applyAudit(opened(s, 2), { findings: [f("Hole two", "critical", { id: 2, grew: "exploit is public" })], resolved: [1, 3, 4] }, "r", 3);
assert.equal(again.findings[1]?.status, "new");
assert.equal(again.findings[1]?.back, "exploit is public");
again = applyAudit(opened(s, 2), { findings: [], resolved: [1, 3, 4] }, "r", 3);
assert.equal(stageOf(again, false), "clean");

// ── the whole loop on a fake bb ──
const files = new Map<string, string>();
type Spawned = { title?: string; prompt?: string; projectId?: string; environment?: unknown; sectionId?: string };
const spawned: Spawned[] = [];
const sent: string[] = [];
const archived = new Set<string>();
const parents: Record<string, string[]> = { child: ["th_2"] };
const project = (id: string, name: string, gitRemoteUrl: string | null, kind = "standard") => ({
  id, name, kind, gitRemoteUrl, sources: [{ hostId: "h", path: `/nowhere/${id}`, isDefault: true }],
});
const { bb, harness } = createFakePluginHost({
  pluginId: "security-audit",
  settings: { servers: "web-1, bad;name, web-1", section: "security", reports: "/reports", instructions: "Say ship it to merge." },
  sdk: {
    system: { config: async () => ({ primaryHostId: "h" }) },
    projects: {
      list: async () => [
        project("p_shop", "Shop", "https://example.com/shop.git"),
        project("p_notes", "Notes", null),
        project("p_me", "Personal", null, "personal"),
        project("p_a", "Twin", null),
        project("p_b", "Twin", null),
      ],
    },
    threadSections: { list: async () => [{ id: "sec", name: "🔒 Security" }] },
    threads: {
      spawn: async (a: Spawned) => ({ id: `th_${spawned.push(a)}` }),
      send: async (a: { threadId: string }) => void sent.push(a.threadId),
      list: async ({ threadIds }: { threadIds: string[] }) => threadIds.filter((id) => !archived.has(id)).map((id) => ({ id })),
      open: async () => ({ delivered: 1 }),
      experimental_listAncestors: async ({ threadIds }: { threadIds: string[] }) => ({
        threads: threadIds.map((threadId) => ({ threadId, ancestorIds: parents[threadId] ?? [] })),
      }),
    },
    files: {
      read: async ({ path }: { path: string }) => ({ content: files.get(path) ?? "", contentEncoding: "utf8" }),
      write: async ({ path, content }: { path: string; content: string }) => void files.set(path, content),
      mkdir: async () => ({}),
    },
  } as never,
});
await plugin(bb);
const cli = async (argv: string[], threadId?: string) => harness.behavior.runCli(argv, { threadId } as never);
const good = async (argv: string[], threadId?: string) => {
  const r = await cli(argv, threadId);
  assert.equal(r.exitCode, 0, `${argv.join(" ")}: ${r.stderr}`);
  return r.stdout ?? "";
};
const bad = async (argv: string[], pattern: RegExp, threadId?: string) => {
  const r = await cli(argv, threadId);
  assert.notEqual(r.exitCode, 0);
  assert.match(`${r.stderr}${r.stdout}`, pattern);
};
const audit = (id: string) => harness.behavior.callRpc("start_audit", { id });

// Personal is not a target; a bad host name never reaches a prompt; duplicates collapse.
const rows = ((await harness.behavior.callRpc("overview", null)) as { rows: { id: string }[] }).rows.map((r) => r.id);
assert.deepEqual(rows, ["p_shop", "p_notes", "p_a", "p_b", "server-web-1"]);
await good(["remember", "shop", "no login code needed"]);
await bad(["audit", "Twin"], /use an id: p_a, p_b/);

// Two clicks at once make one thread.
const both = await Promise.allSettled([1, 2].map(() => audit("p_shop")));
assert.deepEqual(both.map((r) => r.status).sort(), ["fulfilled", "rejected"]);
assert.equal(spawned.length, 1);
assert.equal(spawned[0]?.title, "Security audit: Shop");
assert.equal(spawned[0]?.sectionId, "sec");
assert.match(spawned[0]?.prompt ?? "", /Say ship it to merge/);
assert.deepEqual(spawned[0]?.environment, { type: "host", hostId: "h", workspace: { type: "managed-worktree", baseBranch: { kind: "default" } } });

files.set("/r.md", "# Report");
files.set("/f.json", JSON.stringify({ findings: [f("Hole one"), f("Hole two", "critical")] }));
files.set("/junk.json", JSON.stringify({ findings: [{ title: "Nothing else" }] }));
await bad(["submit", "--report", "/r.md", "--findings", "/f.json"], /latest audit thread/, "stranger");
await bad(["submit", "--report", "/r.md", "--findings", "/junk.json"], /does not fit/, "th_1");
assert.equal([...files.keys()].filter((k) => k.startsWith("/reports")).length, 0);
assert.match(await good(["submit", "--report", "/r.md", "--findings", "/f.json"], "th_1"), /no login code needed/);
files.set("/r.md", "# Report with numbers");
await good(["report", "--report", "/r.md"], "th_1");
const saved = [...files.entries()].filter(([k]) => k.startsWith("/reports/shop-shop/"));
assert.deepEqual(saved.map(([, v]) => v), ["# Report with numbers"]);

await bad(["work"], /Nothing to fix yet/, "th_1");
assert.match(await good(["decide", "--take", "1"], "th_1"), /#2/);
await good(["decide", "--skip", "2", "--reason", "not relevant"], "th_1");
await good(["work"], "th_1");
assert.equal(spawned[1]?.title, "Security fixes: Shop");
assert.match(spawned[1]?.prompt ?? "", /#1[^\n]*to fix/);
await assert.rejects(audit("p_shop"), /Finish the fixes/);
await bad(["done"], /#1/, "th_2");
await bad(["fixed", "2"], /#2/, "th_2");
await good(["fixed", "1"], "child"); // a child of the lead thread
assert.match(await good(["done"], "th_2"), /th_3/);
assert.equal(spawned[2]?.title, "Repeat security audit: Shop");

// The fix did not work: back to the same lead thread.
files.set("/f2.json", JSON.stringify({ findings: [f("Hole one", "important", { id: 1 })] }));
await bad(["submit", "--report", "/r.md", "--findings", "/f2.json"], /latest audit thread/, "th_1");
await good(["submit", "--report", "/r.md", "--findings", "/f2.json"], "th_3");
await good(["work"], "th_3");
assert.deepEqual(sent, ["th_2"]);
assert.equal(spawned.length, 3);
// The lead thread was archived: the project is not stuck in "fixing".
archived.add("th_2");
assert.match(await good(["status"]), /Shop \(p_shop\): ready to fix/);
assert.equal(((await harness.behavior.callRpc("waiting", null)) as { count: number }).count, 1);

// No git: the project's own folder. A server: a personal workspace.
await audit("p_notes");
assert.deepEqual(spawned[3]?.environment, { type: "project-default" });
await audit("server-web-1");
assert.equal(spawned[4]?.projectId, "p_me");
assert.deepEqual(spawned[4]?.environment, { type: "host", hostId: "h", workspace: { type: "personal" } });
assert.match(spawned[4]?.prompt ?? "", /ssh web-1/);
await harness.lifecycle.dispose();
console.log("ok");
