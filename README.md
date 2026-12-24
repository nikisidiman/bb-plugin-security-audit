# Security Audit for bb

Audit every [bb](https://getbb.app) project, decide what to fix, and have each fix verified by a new audit.

![The Security Audit page](./screenshots/overview.png)

What it does and its limits: [PLUGIN_OVERVIEW.md](./PLUGIN_OVERVIEW.md).

## Install

```sh
bb plugin install github:nikisidiman/bb-plugin-security-audit
```

## The loop

1. **Audit**: a read-only thread writes a report and submits numbered findings.
2. **Decide**: tell that thread what to fix and what to skip.
3. **Fix**: a lead thread splits the work between child threads.
4. **Audit again**: starts by itself when the fixes are done. A project is clean when no critical or important finding is open.

Agents move the loop with `bb security-audit`; run `bb security-audit --help` to see the commands.

## Development

```sh
npm ci
npx tsc -p .
npm test
bb plugin build .
```

- `state.ts`: rules of the loop, no bb inside
- `prompts.ts`: instructions for the threads
- `server.ts`: threads, reports, the `bb security-audit` command
- `app.tsx`, `overlay.tsx`: the page

MIT license.
