---
name: security_audit
description: Security audits of bb projects and servers through the Security Audit plugin. Start an audit, list numbered findings, record what the owner wants fixed or skipped, run the fixes, and verify them with a repeat audit. Use when the user asks for a security audit or a vulnerability check of a project or server, asks what security findings are open, or decides on findings ("fix 1 and 2, skip 3").
---

# Security Audit

The **Security Audit** page in the sidebar and the `bb security-audit` command share one list of findings per project and per server. Finding numbers are permanent.

## The loop

1. **Audit**: a new thread that only reads. It submits a report and findings with `submit`.
2. **Decisions**: the owner says in that thread what to fix and what to skip; record it with `decide`.
3. **Fixes**: `work` creates the lead thread, which gives groups of findings to child threads.
4. **Repeat audit**: `done` starts it in a new thread. The loop ends when no critical or important finding is open.

## Commands

```bash
bb security-audit status                     # every target: stage and open findings
bb security-audit list [target] [--all]      # findings and owner decisions
bb security-audit audit <target>             # start an audit, only when the owner asks
bb security-audit remember <target> "..."    # an owner decision that is not among the findings
```

A target is a project name, a project id, or `server-<host>`.

From the audit thread: `submit --report <.md> --findings <.json>`, `report --report <.md>`,
`decide --take 1,2 --skip 3 --reason "..."`, `work`. From the fixes thread and its children: `decide`,
`fixed 1,2` (only when live and checked), `done`.

## Rules

- Only the owner decides what to fix and what to skip. Do not raise a skipped finding unless the risk grew.
- Reports stay on this machine. Do not put details of holes in pull requests, commits, issues, or online services.
- A server audit covers the server's settings only. Project code has its own audit.
