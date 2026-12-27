# PRODUCT.md — Graph Agent (`agentloop`)

## Product Identity
- **Name**: `agentloop` (Graph Agent workbench).
- **What it is**: A blackboard/graph-native recursive security audit workbench where agents coordinate through a shared, evidence-bearing semantic graph rather than a central dispatcher queue.
- **Primary Users**: Security researchers, vulnerability auditors, and engineers running authorized source-code audits and inspecting evidence chains.
- **Core Job**: Let a Lead agent explore and delegate, let subagents gather code-cited facts, guarantee review gates by code-enforced obligations, and — for Python candidates — verify exploitability in an attested offline Docker sandbox using execution trace + non-crashing negative-control differential, without losing provenance.

## Surface Mode & UX Principles
- **Surface Mode**: **Operate** — scanning speed, calm hierarchy, keyboard predictability and honest state separation beat decorative noise.
- **Interface Language**: Simplified Chinese (`zh-CN`) for navigation, controls, status pills and drawers; project titles, source paths, model findings and exported reports stay in their original language.
- **Visual Direction**: ARTEX-inspired information architecture with Cairn's forest-green/paper palette (`--bg #f2f5ee`, `--surface #fff`, `--ink #1b2a20`, `--brand #2e6b47`, `--brand-dark #1d4a31`, `--brand-soft #e7f1e4`, `--line #e2e9dc`); white cards + soft shadows, pill badges, no CDN or frontend build pipeline. The radial process graph (`audit-radial.js`) keeps its own paper/marker tokens (see DESIGN.md §1–§5).

## Core Surfaces (`agentloop/agentloop/static/index.html` + `shell.css` + `app.js` + `views/*.js`)
- **Shell**: collapsible grouped sidebar (审计 / 运行时 / 系统) + topbar breadcrumb, global search (Enter → findings), refresh, account chip; hash routes with auth-aware 401 redirect.
1. **运行总览 (`#/runs`)**: stats cards (projects/runs/confirmed/needs_validation/unverified/tokens), project table, runs table with quick links to session and findings; `#/runs/:id` opens run detail.
2. **运行详情 (`#/runs/:id?tab=…`)**: run hero (status, backend, agents/facts, created time, stop button for live runs) + 6 tabs:
   - `overview` — 6 stat cards, 8-stage pipeline grid, run info, candidate bucket shortcuts.
   - `session` — ARTEX sessions-style two-pane: left live agent list (role, status dot, steps, tokens; `?agent=<id>` preselect), right read-only transcript built from paged `agent.step` events (tool calls + captured previews + closing summaries), 4s polling.
   - `findings` — the findings explorer scoped to this run.
   - `graph` — native radial process graph via `views/radial.js` (`LinenAuditRadial`), no iframe; fact/agent drawers with verdict chain, runtime validation artifacts, verbatim citations.
   - `events` — raw event table with type filter (latest 250).
   - `report` — full markdown report + download.
3. **项目工作台 (`#/workbench`)**: 项目管理 tab (project cards, new/edit project modal with local directory browser `/api/fs/list` or GitHub URL, goal, default backend/model/base_url, depth, dual-gate, archive/restore/delete) and 径向过程图谱 tab (project/run picker, start audit modal, stop, edit, project/run links, native radial graph + evidence drawers). Starting an audit jumps to `?tab=graph&run=<id>`.
4. **候选发现 (`#/findings`)**: aggregated report buckets across runs; severity pills, status chips, run/severity/search filters, grouping (all / by run / by status), CSV export, detail drawer with citations, gate verdicts and artifact links.
5. **系统设置 (`#/settings/…`)**:
   - `providers` — backend/model presets; `agents` — read-only role table + system prompt; `sandbox` — doctor check; `logs` — recent events; `account` — auth status, change password, logout.
   - `tools` (`#/settings/tools`) — 14-tool catalog derived from runtime, role matrix read-only, editable description + scalar parameter defaults (SQLite overlay + append-only audit), reset to code defaults.
   - `skills` (`#/settings/skills`) — `agentloop/skills/<name>/` SKILL.md library: list, meta editor, confined file tree + monospace editor, create/delete. Reference playbooks; not yet wired into the runtime as a Skill meta-tool.
6. **认证 (`#/login`)**: optional single-admin auth (`--auth` / `AGENTLOOP_AUTH=1`): first-run setup token, login, logout; default off for loopback use.

## Technical Constraints
- Python 3.11+ stdlib `ThreadingHTTPServer` backend (`agentloop/server.py`), SQLite WAL with append-only event triggers, zero third-party Python packages.
- Frontend: vanilla JS + vendored `audit-radial.js`, no CDN, no Node build step (`package.json` only wraps `python3 -m agentloop ...` for `npm run dev` convenience).
- Local loopback tool: binds `127.0.0.1` by default; with auth disabled the HTTP API has no login (do not expose to public networks), state-changing endpoints reject cross-origin `Origin` mismatches (403) and non-`application/json` bodies (415). With `--auth` enabled, all `/api/*` except health/auth endpoints require a session.
- Capability boundaries: tool `key`/handler/role matrix/schema structure are code-owned in `runtime.py`; console overrides only change model-facing descriptions and scalar defaults. Every override/reset/skill mutation is audited under `runs_root/_settings/capabilities.sqlite3`.
- Key hygiene: `api_key` lives in memory only and is never persisted to `projects.json`, SQLite, events, artifacts or reports.
