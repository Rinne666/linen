# PRODUCT.md — Graph Agent (`agentloop`)

## Product Identity
- **Name**: `agentloop` (Graph Agent workbench).
- **What it is**: A blackboard/graph-native recursive security audit workbench where agents coordinate through a shared, evidence-bearing semantic graph rather than a central dispatcher queue.
- **Primary Users**: Security researchers, vulnerability auditors, and engineers running authorized source-code audits and inspecting evidence chains.
- **Core Job**: Let a Lead agent explore and delegate, let subagents gather code-cited facts, guarantee review gates by code-enforced obligations, and — for Python candidates — verify exploitability in an attested offline Docker sandbox using execution trace + non-crashing negative-control differential, without losing provenance.

## Surface Mode & UX Principles
- **Surface Mode**: **Operate** — scanning speed, calm hierarchy, keyboard predictability and honest state separation beat decorative noise.
- **Interface Language**: Simplified Chinese (`zh-CN`) for navigation, controls, status pills and drawers; project titles, source paths, model findings and exported reports stay in their original language.
- **Visual Direction**: Warm-paper marker-on-canvas identity (`--paper: #e6ebda`, `--paper-card: #f4f7ef`, `--ink: #245c3c`, `--ink-deep: #173f29`, `--ink-soft: #4f715b`, `--line: #b9cdb0`), rounded hand-drawn-style forest-green strokes, no CDN or frontend build pipeline.

## Core Surfaces (`agentloop/agentloop/static/index.html` + `audit-radial.js`)
1. **项目管理 (`view === 'projects'`)**: Clean landing page — title + `＋ 新建项目`, search, status filter (`全部 / 运行中 / 已完成 / 未运行 / 已归档`). Project cards show name, source label (folder name or `github.com/owner/repo`, never raw absolute paths), `确认 N · 候选 M · 覆盖 P%`, and `审计过程` / `发起审计` / `设置`. Empty lists do **not** auto-launch scripted runs.
2. **新建 / 设置 / 发起审计弹窗**:
   - Source toggle `本地目录` / `GitHub` (`https://github.com/owner/repo`, shallow clone on server, strict URL validation).
   - Default model `kimi/k3.2-flash` via local magpie `http://127.0.0.1:3425/v1`, with `scripted` offline preset; advanced settings collapsed by default.
   - `api_key` stays in tab memory only; never persisted to `projects.json`, SQLite, events, artifacts or reports.
3. **审计过程页**:
   - Top bar `← 项目` + project switcher + run selector + status badge + `过程网图` / `代理拓扑` tabs + `发起审计` / `停止` / `报告`.
   - **8 阶段过程网**: `snapshot → recon → coverage → hunt → critic → candidate_review（菱形门①） → record_review（菱形门②） → report`; stages not actually recorded stay unlit.
   - **子代理卫星**: real subagent instances on stage orbits (running first + role diversity, max 2 visible per orbit with `+N代理` overflow; all instances accessible in `代理拓扑`).
   - **三出口诚实分离**: `confirmed` (driven by `finding_verified` record-gate facts, never duplicated by runtime facts) / `rejected` / `unresolved`; runtime verification facts render as `reproduction` facts inside `record_review` with their own `runtime_validated` badge and artifact links in the drawer.
   - **三种数据来源物理隔离**: `LIVE` (real ledger), `REPLAY` (event-log fold frames that cannot leak future verdicts), `SIMULATION · A/B/C` (explicit demo fixtures).
4. **Fact Drawer**: Verbatim verified code citations, derived candidate status, gate-specific verdict chain, runtime verification chain (latest attempt authoritative) and one-click links to content-addressed sandbox artifacts (`/api/runs/{id}/artifact/{sha256}`).
5. **Report Drawer**: Markdown + structured report separating static `confirmed` from dynamic `runtime_validated=true`.

## Technical Constraints
- Python 3.11+ stdlib `ThreadingHTTPServer` backend (`agentloop/server.py`), SQLite WAL with append-only event triggers, zero third-party Python packages.
- Frontend: vanilla JS + vendored `audit-radial.js`, no CDN, no Node build step (`package.json` only wraps `python3 -m agentloop ...` for `npm run dev` convenience).
- Local loopback tool: binds `127.0.0.1` by default; HTTP API has **no login authentication** (do not expose to public networks), but state-changing endpoints reject cross-origin `Origin` mismatches (403) and non-`application/json` bodies (415).
