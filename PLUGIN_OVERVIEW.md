One audit finds holes. The next one often raises the same things you already decided to ignore. Security Audit keeps a numbered list per project, remembers your decisions, and checks every fix in a fresh thread.

## What you get

- A **Security Audit** page in the sidebar with every bb project, its stage, and its open findings.
- **Audit** starts a thread that only reads. It checks the code, searches the web for recent vulnerabilities in your stack, and writes a Markdown report.
- **Report** opens that thread with the report next to it. Say in chat what to fix and what to skip.
- **Fix** starts a lead thread that groups the findings and hands them to child threads. It is told to merge and deploy only when you say so.
- When the fixes are done, a repeat audit starts by itself. It sorts findings into fixed, not fixed, new, and skipped. Skipped ones stay down unless the risk grew.
- Threads open next to your current panes.

## Settings

- **Servers**: host names from your ssh config. Each gets its own audit of system settings: updates, access, ports, containers, backups.
- **Your instructions**: added to every thread, for example the report language or how you approve a deploy.
- **Sidebar section** and **Reports folder**.

## Good to know

- Audits run on your own agent and use its limits. A full audit is a long thread.
- "Read only" is an instruction to the agent, not a sandbox. Keep your usual permission mode.
- Reports are files on your machine, in `security-audits` in your home folder. The plugin itself sends nothing anywhere; the agent sends what it reads to your model provider, as in any thread.
- An AI audit does not replace a professional penetration test.
