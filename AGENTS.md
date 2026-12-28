# Repository Guidelines — Graph Agent (`agentloop`)

## Project Structure & Module Organization

The repository has converged on **one trunk**: `agentloop/`, a Python 3.11+ pure-stdlib Graph Agent runtime (package name `agentloop`). There is **no Dispatcher process, no intent claim/lease queue, and no third-party runtime dependency**.

- `agentloop/agentloop/graph.py`: SQLite event-sourced store (`events` append-only with UPDATE/DELETE-blocking triggers; `nodes`/`edges` projections) and bounded `subgraph()` traversal.
- `agentloop/agentloop/gates.py`: pure review-gate projections (`evaluate_candidate`, `review_obligations`, `obligations_brief`). Never derive review state from model prose.
- `agentloop/agentloop/runtime.py` (compat facade) + `agentloop/agentloop/harness/loop.py`: recursive `AgentLoopRunner` loops, role tool schemas, tool permission gates, `spawn_reviewers` obligation dispatch, `verify_runtime` role wrapper, budgets and cancellation, skill/MCP extension hooks.
- `agentloop/agentloop/sandbox/`: fail-closed Docker sandbox (`policy.py`, `docker.py` create→inspect attestation→start→logs→finally rm -f, `receipt.py`, `probe.py`) plus `verify.py` (non-self-proving trace + fixed negative-control differential) and `artifacts.py` (content-addressed SHA-256 store per run).
- `agentloop/agentloop/backends.py`: `scripted` (offline deterministic scenario), `openai` and `anthropic` tool-use backends.
- `agentloop/agentloop/harness/` (`__init__.py`, `loop.py`): nonce-tagged untrusted tool-output frames + capture-once truncation with artifact spill (never touches facts/gates).
- `agentloop/agentloop/capabilities.py`: read-only tool catalog derived from `runtime.build_tool_schemas` (roles/handlers/schema fixed in code) + SQLite overlay for model-facing description/scalar defaults applied at runner assembly for new runs; `SkillStore` confined `agentloop/skills/<name>/` SKILL.md library with CRUD + append-only audit; `GET/PUT/POST /api/tools[...]`, `GET/POST/PUT/DELETE /api/skills[...]`, `GET /api/capabilities/audit`; runtime skill/MCP/plugin overview via `GET /api/extensions` (sanitised: no env values/tokens/URL query).
- `agentloop/skills/`: agentskills-style SKILL.md playbooks (`codeaudit`, `evidence-gates`, `sandbox-runtime-verification`); editable from console and wired into the runtime via `skills_runtime.py` (progressive disclosure: `name`+`description` catalog in the system prompt, bodies/attachments read on demand through `read_skill` / `read_skill_file`).
- `agentloop/agentloop/skills_runtime.py`: read-only validated skill catalog + path-confined attachment reader (name regex, frontmatter `name`/`description` required, no symlinks/`..`/absolute paths, 64 KiB attachment cap).
- `agentloop/agentloop/mcp_client.py`: stdlib MCP client (JSON-RPC 2.0; stdio + streamable HTTP/SSE; `initialize` → `tools/list` → `tools/call`); local `mcp_servers.json` only (no HTTP write API); `trust='read-only'` default exposes only `readOnlyHint` tools; tools named `mcp__<server>__<tool>` and restricted to `lead/recon/hunter/trace`; per-server/global tool caps; results flow through the existing untrusted-output envelope.
- `agentloop/agentloop/plugins.py` + `extensions.py`: plugin bundles (`plugins/<name>/plugin.json` + optional `skills/` + `mcp.json`) with content-hash trust stored in `runs_root/_settings/plugins.json` (untrusted/changed → zero components loaded; plugin skills `plugin:skill`, plugin servers `plugin-<plugin>-<server>`), plus the per-run `ExtensionRuntime`, the stateless `GET /api/extensions` overview, and the console write services: T1 `McpOverlayStore` (`runs_root/_settings/mcp_overlay.json`, 0600, non-executable fields only) and T2 plugin trust (sha-echo gate `AGENTLOOP_ALLOW_EXTENSION_WRITE`/`--auth`).
- `agentloop/agentloop/process_view.py`, `report.py`, `server.py`, `static/`: radial process/replay projection, immutable report projection, local HTTP API; unified console `static/index.html`+`shell.css`+`app.js`+`views/` (grouped sidebar, global search, overview, merged project workbench `#/workbench` with CRUD/start audit/native radial graph, `/runs/:id` detail tabs overview/session/findings/graph/events/report, findings explorer, settings). `views/radial.js` mounts `LinenAuditRadial` natively and renders fact/agent drawers; legacy `/workbench[?run=|?project=]` 302-redirects into console routes (`workbench.html` retired; old copies only reachable via git history). Forward event pager: `GET /api/runs/{id}/events?since_seq=&limit=`.
- `agentloop/agentloop/auth.py`: optional single-admin auth (`--auth` or `AGENTLOOP_AUTH=1`, off by default); scrypt password, HS256 JWT, setup token, per-IP rate limit; `runs_root/_auth/` (jwt.key, auth.sqlite3, setup-token.txt) is 0600 and never served; gated endpoints return 401 `{"detail":"authentication required"}`.
- `agentloop/tests/`: `unittest` suite. `test_runtime_docker_e2e.py` is opt-in real Docker E2E; `fake_docker.py` tests the real Docker CLI runner without a daemon.
- `agentloop/examples/sample_target/`, `agentloop/examples/sandbox_jobs/sqli_diff.json`: benchmark target and shipped differential job.

## Commands (from repository root)

Always unset WorkBuddy's injected `PYTHONPATH` when running locally:

- Offline unit & contract tests: `make test` (193 tests: 190 pass + 3 real-Docker tests skipped by default).
- Real Docker tests (Docker daemon + local `python:3.12-slim-bookworm` required): `make test-docker`.
- Sandbox doctor + active isolation probe: `make sandbox-doctor`.
- Standalone differential PoC verification: `make demo-sandbox` (exit 0 only when `runtime_validated=true`).
- Offline scripted demo: `make demo` (exits 0 with `completed_with_residuals` when the target's unproven-HMAC candidate stays in `needs_validation`; that is honest residual reporting, not a test failure).
- Web UI: `make serve` or `(cd agentloop && python3 -m agentloop serve --port 8790)`.

CI (`.github/workflows/ci.yml`) runs the same unittest commands directly on Python 3.12 with Node 22 installed for radial-model tests; do not reintroduce `linen`/`uv`/`pytest`/`dispatch.yaml` assumptions.

## Coding & Architecture Rules

- Python stdlib only for runtime and tests. Four-space indentation, snake_case functions/modules, PascalCase classes, UPPER_SNAKE_CASE constants, type annotations on new interfaces.
- **Events are the truth**: never UPDATE/DELETE `events`. New fact types must be added to `FACT_TYPES` and mapped in `process_view.py` (`radial_fact_type`, `STAGE_FACT_TYPES`).
- **Models never assert their own clearance**: `verdict` is restricted to `verifier`/`record_verifier`; only Lead can spawn review gates or `reproducer`; `reproducer` cannot call `report_fact`; `runtime_verification` facts are written only by code in `_tool_verify_runtime`. `runtime_validated` in reports must stay derived from the latest code-written `runtime_verification` fact (never model `meta_extra`, never hardcoded to pass).
- **Non-self-proving sandbox rule**: `runtime_validated=true` requires all of container attestation, cleanup, non-timeout/OOM, non-truncated output, expected exit+marker on vulnerable, trace hit on EVERY .py candidate citation range on vulnerable (non-.py doc citations are verbatim-verified and snapshot-checked but are not trace targets), and a non-empty AST-valid `fixed_files` negative control that does not reproduce, has no `Traceback`, exits 0..125 and still executes the cited neighborhoods (±15 lines). Never add a host-execution fallback. Never relax `pull_policy='never'`, `network='none'`, read-only root/snapshot, non-root UID, or `cap-drop=ALL`.
- **Key hygiene**: `api_key` only lives in memory on backend instances; never write it into `projects.json`, SQLite, events, artifacts or reports. Env keys must never be attached to an unrelated explicit `base_url` origin.
- **Capability overlay boundaries**: tool `key`/handler/role matrix/schema structure (`type`, `required`, names) stay code-owned in `runtime.py`; console overrides may only change model-facing description and scalar parameter defaults, never grant a role a new tool or change a handler. Skill files stay confined under the skills root (validated names, no `..`/absolute/symlink paths, SKILL.md cannot be deleted alone). Every override/reset/skill mutation appends to `runs_root/_settings/capabilities.sqlite3` audit.
- **Extension boundaries**: skills are method guidance only — never evidence, never a permission grant; MCP tool output is untrusted data (wrapped like any tool result). MCP definitions come only from local files (`mcp_servers.json` / trusted plugin `mcp.json`) and tool names must be `mcp__<server>__<tool>`; MCP tools are hard-restricted to `lead/recon/hunter/trace` (verifier/record_verifier/critic/reproducer must never receive them). Default MCP trust is `read-only` (only `annotations.readOnlyHint` tools); `full` must be explicit. Stdio children get only `PATH` + declared `env_vars`; tokens are read from env vars only and never surfaced in status/reports. Plugin trust is SHA-256 over the whole component tree (manifest + `mcp.json` + `skills/`); any edit invalidates it. Console writes are split by risk: T1 overlay edits may only change `enabled/trust/roles/enabled_tools/disabled_tools/max_tools` for servers already defined in `mcp_servers.json` or a trusted plugin `mcp.json` (never command/args/env/url, never create a server), and apply to NEW runs only; T2 plugin trust/untrust over HTTP requires `--auth` or `AGENTLOOP_ALLOW_EXTENSION_WRITE=1` and must echo the reviewed `sha256` (mismatch → 409). Every T1/T2 write appends to `runs_root/_settings/capabilities.sqlite3` audit.

## Testing Guidelines

Use stdlib `unittest` with `test_*.py` / `test_<behavior>`. Offline tests must never call real LLM endpoints and must not require Docker (use deterministic `runner` stubs or `tests/fake_docker.py`). Real Docker tests must clean up their containers and be guarded by `AGENTLOOP_DOCKER_TESTS=1`. Always run tests with `PYTHONDONTWRITEBYTECODE=1` and `env -u PYTHONPATH` so WorkBuddy shims do not pollute filesystem semantics. Run with `-W error::ResourceWarning` (`make test` does this).

## Configuration Hygiene & Git

- `api_key` and `.env` stay out of git; `agentloop/.runs/` and `.sandbox-artifacts/` are ignored.
- Historical `linen/`, `agentcore/`, `app/`, `dispatch*.yaml`, `deploy.sh` and old benchmark scripts are retired; do not reintroduce cross-imports from them into `agentloop`.
