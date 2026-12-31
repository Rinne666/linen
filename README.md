# Graph Agent（`agentloop`）

**基于共享语义证据图的递归子代理安全审计运行时** — 事件溯源证据图 + 递归子代理 + 代码强制门禁，Python 标准库实现，零第三方运行时依赖。

Agent 围绕同一张事件溯源证据图行动：Lead 通过工具发放一次性子代理探索代码，事实与裁决带逐字核验的源码引用和语义边落图；**复核义务由图状态确定性产生、由代码派发**，而不是靠模型自觉记起来；阶段义务（侦察、覆盖复盘、独立终验）与覆盖账本校验同样由代码确定性推导；对 Python 候选还可由独立 `reproducer` 角色在**加固 Docker 沙箱**中做 **执行 trace + 非崩溃修复负对照差分**验证，只有全部代码门禁通过才由代码写下 `runtime_validated=true`。

## 架构一图

```text
Browser Console（总览 · 项目工作台 · 候选发现 · 跨运行对照 · 运行详情 · 过程图谱 · 引擎配置）
        │  HTTP JSON (loopback, Origin/Content-Type CSRF 防护)
stdlib HTTP Server (server.py)
        │
AgentLoopRunner (Lead 主循环)
  ├─ query_subgraph / query_graph / get_fact      ← 读共享证据图
  ├─ spawn_subagent(s) → recon / hunter / trace
  ├─ spawn_reviewers   → 代码按图上义务派发 verifier → record_verifier → final_verifier
  ├─ phase_obligations → 侦察 / 覆盖复盘 / 独立终验（finish 门禁）
  ├─ coverage ledger   → coverage_ledger.json 确定性校验
  └─ spawn reproducer  → verify_runtime → 加固 Docker 沙箱（attestation + trace + fixed 差分）
        │                              │
        ▼                              ▼
graph.sqlite3 (append-only events     Content-addressed artifacts
 + nodes/edges 语义图投影)             (PoC / 补丁 / stdout / stderr / receipt / trace)
```

## 快速开始

要求：Python 3.11+（推荐 3.12），macOS 或 Linux。运行 Web/CLI 本身不需要任何第三方 pip 包；动态沙箱验证另需本机 Docker daemon 和本地 `python:3.12-slim-bookworm` 镜像。

```bash
cd /path/to/repo

# 1) 跑离线测试（224 项通过 + 3 项真实 Docker 测试默认跳过，共 227 项，约 25s）
make test

# 2) 启动 Web 控制台（默认 127.0.0.1:8790）
cd agentloop && python3 -m agentloop serve --host 127.0.0.1 --port 8790
# 浏览器打开 http://127.0.0.1:8790/
# 可选登录：加 --auth（或 AGENTLOOP_AUTH=1），首启 setup token 打印在 stderr 并写入 runs_root/_auth/setup-token.txt
```

也可以用 npm 包装命令（在 `agentloop/` 下）：

```bash
cd agentloop
npm run dev                     # python3 -m agentloop serve（默认 8790，或 PORT 环境变量）
npm test                        # 离线测试
```

### 控制台演示数据（独立副本，不动真实运行目录）

```bash
# 把现有 runs_root 复制为新目录，添加 3 个具名项目、若干人工复核样例，并标记 1 次失败运行
python3 scripts/seed_demo_console.py --source agentloop/.runs --dest demo-runs
cd agentloop && python3 -m agentloop serve --runs-root ../demo-runs --port 8792
```

脚本只改副本：不改写真实 `.runs`、报告或候选桶，也不伪造 `runtime_validated`（运行时验证必须由真实 Docker 沙箱运行产生）。

### 动态沙箱体检与 1 分钟真实 PoC 差分演示

```bash
# 只读体检 + 在一次性容器内主动验证 uid/断网/只读/可写挂载/无 docker.sock
make sandbox-doctor

# 真实 Docker 差分：漏洞版 SQLi 复现 + trace 命中引用行，修复版参数化后不复现且无异常栈
# 成功时退出码为 0 且输出 runtime_validated: true
make demo-sandbox

# 运行全部真实 Docker E2E 测试（约 5s）
make test-docker
```

`demo-sandbox` 默认读取 `agentloop/examples/sandbox_jobs/sqli_diff.json`，把证据产物（含完整 PoC 与补丁文本）写入 `/tmp/agentloop-sandbox-artifacts/`（也可在 CLI 用 `--artifacts-dir` 指定）。

## 使用真实模型审计

默认 OpenAI 兼容模型为 `kimi/k3.2-flash`，默认网关为本机 magpie `http://127.0.0.1:3425/v1`（本机地址在无显式/环境 Key 时回退 Bearer `magpie`；非本机地址绝不回退该默认 Key）。

```bash
export OPENAI_API_KEY="..." OPENAI_BASE_URL="http://127.0.0.1:3425/v1" OPENAI_MODEL="kimi/k3.2-flash"
cd agentloop
python3 -m agentloop run --backend openai --target /path/to/authorized/repo --format markdown \
  --config '{"timeout_seconds":1500,"max_agents":40,"max_runtime_verifications":4}'
```

也可以在 Web「新建项目 → 高级设置」里选 OpenAI 兼容 API 直接填 Base URL / API Key / Model。**API Key 只存在内存中**：即使传入项目接口也不会写入 `projects.json`、SQLite、事件、artifact 或报告；且当调用方显式传入的 `base_url` 与配置 origin 不同时，后端不会附带环境变量里的 Key，防止密钥被外泄到第三方地址。

支持的 `--backend`（运行时仅接入真实模型后端）：
- `openai`（默认）：OpenAI 兼容 `/chat/completions` tool-calling。
- `anthropic`：Anthropic Messages 原生 tool-use（代码与超时预算已实现，未在本机做真实端点冒烟）。

## 评测与微基准

```bash
# 真实模型微基准（需要本地 OpenAI 兼容网关；默认模型 kimi/k3.2-flash）
make bench
# 等价于：PYTHONPATH=agentloop python3 -m agentloop benchmark \
#   --suite agentloop/benchmarks/micro.json --out evaluations/$(date +%F)

# 对任意已有 report.json 按 truth.json 评分（引用行区间重叠 → 用例置信）
PYTHONPATH=agentloop python3 -m agentloop score \
  --report evaluations/2026-12-27/micro/capabilities/report.json \
  --truth examples/benchmark-capabilities/evaluator/truth.json
```

评测器 `agentloop/evaluation.py` 输出 candidate 级与 case 级 `TP/FP/FN/TN`、`negative_fp_rate`、`duplicate_candidates`、out-of-scope 候选（不计入 TP/FP，供人工裁决）与 tokens/墙钟。已入库基准资产：`agentloop/benchmarks/micro.json`、两份 `examples/benchmark-*/evaluator/truth.json`（含 `line_ranges`）、基线 `evaluations/2026-12-27/micro/`（5/5 正例、0/5 负例误报），结果解读见 [docs/BENCHMARK-RESULTS.md](docs/BENCHMARK-RESULTS.md)。

## 核心机制速览

### 0. 工程化护栏

- **上下文预算（CC1）**：`RunConfig.agent_context_token_budget`（默认 80k token 估算）与 `context_keep_recent_tool_turns`（默认 3）。每次模型调用前超预算则把最早 tool 结果正文归档到 `run_dir/artifacts/<sha256>` 并以短占位符替换；仍超则截断较早 assistant 长文本、最后整组丢弃最早的 assistant+tool 轮次（绝不解开 `tool_calls` 与 tool 回复的配对）。`agentloop/context.py` 纯函数，触发时记 `context_compacted` 步骤。
- **候选去重（MA1）**：`GraphStore.add_fact` 对 `candidate` 做引用行覆盖率指纹（同一文件引用行集合交集 / 较短一侧 ≥ 0.75，且满足以下之一：CWE 兼容、标题字符二元组 Jaccard ≥ 0.25、或覆盖率 ≥ 0.65 且标题相似 ≥ 0.25；锚定第一引用位点（主引用）相同且 CWE 兼容的候选也归并——允许同一缺陷被标成相邻 CWE 或带不同补充引用时仍归并，但不会归并同位置的无关漏洞类）→ 命中既有候选则返回其 fact_id、`created=false` 并记 `candidate.deduplicated` 事件，不再重复入图。
- **复核保留槽位（OR1）**：`review_reserve_agents`（默认 4，实际取 `min(cfg, max_agents // 4)`）保证 hunt/recon 不能吃光复核槽位，非复核派发被拒时返回 `review_slots_reserved` + 开放义务摘要。
- **循环/重复护栏（LP2）与派发去重（OR3）**：同一 `(tool, canonical args)` 在第 3 个不同回合再次出现会被拒绝（`repeated_tool_call`, `retryable=false`）；相同 `(role, 规范化 mission, context_fact_ids)` 的子任务不会重复派发（`deduplicated=true` 返回既有 agent）。
- **调用背压（OR5）**：`max_concurrent_api_calls`（默认 6）信号量限制全局 in-flight 模型调用数。
- **终局语义（LP5）**：token/步数触顶记 `state=budget_exhausted`，run 状态为 `incomplete` 且 `stop_reason=token_budget_reached|step_budget_exhausted`；未完成审计不会被标成 `completed`。
- **版本指纹（HR6）**：每个 run 在 `runs.harness_json`、`run.created` 事件与报告的 `harness` 字段记录 `harness_version` / `prompt_sha` / `tool_schema_sha` / `config_sha` / `tool_overrides_sha`；打开已有运行账本时自动补齐缺失列。
- **HTTP 面硬化（SEC4）**：校验 `Host` 仅允许 `127.0.0.1/localhost/::1`（可用 `AGENTLOOP_ALLOWED_HOSTS` 或 `create_server(allowed_hosts=...)` 扩展）；>1,000,000 字节请求体返回 413；所有响应带 `X-Content-Type-Options/nosniff`、`Referrer-Policy: no-referrer`、`X-Frame-Options: DENY` 与 CSP（`script-src 'self'` 等，`index.html` 无内联脚本，启动脚本外置 `boot.js`）。
- **后端出站安全（SEC2）**：模型后端拒绝任何 3xx 重定向（`BackendError.kind=redirect` 且不重试），不会把 `Authorization`/`x-api-key` 转发到新地址。

### 1. 语义证据图与有界子图查询
- 事实类型：`source_snapshot` / `observation` / `candidate` / `verdict` / `coverage` / `coverage_unit` / `note` / `summary` / `runtime_verification` / `phase_obligation`（代码写入的阶段义务节点）。
- 语义边：`supports`、`refutes`、`derived_from`、`traces_to`、`covers`，加上结构边 `spawned`、`produced`、`assesses`、`references`。
- `query_subgraph(root_fact_ids=[...], depth=2, max_nodes=40)` 做双向 BFS 有界遍历，返回紧凑节点（候选附实时派生 `status`）与内部边，防上下文爆炸。
- 模型通过 `report_fact(..., links=[{target_fact_id, relation}])` 声明语义关系；代码还会自动补 `verdict` 的 `supports/refutes` 边、`coverage_unit` 的 `covers` 边和子代理产出的 `derived_from` 上下文边。

### 2. 代码守住的权限边界
- `verdict` 只能由 `verifier`（初核 `candidate_review`）、`record_verifier`（终核 `record_review`）或 `final_verifier`（独立终验 `final_review`，仅对已 `confirmed` 候选签发且不改写双门状态）签发；候选须两门连续 `supported` 才成为静态 `confirmed`。
- 复核门和 `reproducer` **只能由 Lead 发放**。hunter 即使开启嵌套发放也只能发 `trace`/`hunter`。
- `reproducer` 不能调用 `report_fact`、不能签发 `verdict`，只能通过 `verify_runtime` 让代码写入 `runtime_verification` 事实。任何模型在 `meta_extra` 里写 `runtime_validated=true` 都会被剥掉。

### 3. `spawn_reviewers`：图变化产生义务，代码派发义务
- 每个 `unverified` 候选产生初核义务，每个 `pending_record` 候选产生终核义务；同门相反裁决产生仲裁义务；每条 `confirmed` 候选产生独立终验义务。`needs_validation` 是已裁决的残余（如实披露，不无限重试）。
- `spawn_reviewers(gate="auto")` 按 `candidate_review → record_review → tiebreak → final_review` 自动补派，自动补 `context_fact_ids` 和初核裁决上下文，默认每个复核员只负责 **1 个候选**（参数硬上限 2），防止一次塞太多候选导致超时或漏交部分裁决。
- 每波结束和常规工具返回中都会回传最新的 `open_review_obligations`。若某个复核员只完成一部分提前退出，剩余候选仍在义务列表里，下一次调用自动补派。
- `finish` 在未复核义务未清零时拒绝收口（除非显式 `residual_risk=true` 披露残余）。

### 4. 非自证的 `runtime_validated=true`
模型自写脚本 + 自己指定 marker 再检查 stdout 包含该 marker，**永远不算证明**。本运行时的动态确认必须同时满足：
1. 容器启动前 `inspect` 证明全过（`network=none`、只读根、`/repo` 只读快照、`/work` 独立可写、UID 65532 非 root、`cap-drop=ALL`、`no-new-privileges`、PID/内存/CPU/nofile 限额、无 `docker.sock`、本地镜像 digest），结束后清理成功、输出未截断；`pull_policy=never`。
2. 漏洞版满足 `expected_exit_code` 和 `expected_stdout_contains`。
3. 容器内 `sys.settrace` 执行 trace 证明**候选的每一条 `.py` 代码引用区间都有行真实执行到**（只 print marker 的脚本直接判 `not_reproduced`；README/契约等非 `.py` 文档引用继续逐字核验并校验快照存在性，但不参与 trace、不阻塞；至少需要一条 `.py` 代码引用）。
4. 必填非空 `fixed_files` 修复负对照（快照中 `.py` 文件、AST 可解析、有改动）：跑**完全相同的 PoC** 后不触发成功预期，**stderr 无 `Traceback`**，退出码 `0..125`，无超时/OOM，并且 trace **仍执行到引用邻域（±15 行）**（防止靠把模块改崩或跳过目标函数伪装成修复）。违反判 `invalid_negative_control`；两版都触发判 `not_discriminative`。
5. 报告对每个候选取**最新一次**代码写入的 `runtime_verification` 事实（`latest attempt wins`，不能挑选此前碰巧成功的一次），且校验作者为独立 `reproducer` 代理。全部证据（PoC 与补丁全文、stdout/stderr、receipt、trace、result）按 SHA-256 存于 `run_dir/artifacts/`，可通过 `GET /api/runs/{id}/artifact/{sha256}` 下载复核。

### 5. 覆盖账本校验（六阶段审计基础）
- 每次运行由 `agentloop/coverage_ledger.py` 从**运行证据**确定性生成 `coverage_ledger.json`（不是模型自述）：冻结快照清单 × 实际工具访问日志（`read_code_slice` / `grep_source`）× 猎查 `coverage_unit` 声明 × 候选引用。
- 每个代码文件是一条账本单元，状态为 `read` / `grep_only` / `unread`，并记录读过它的代理、命中候选与引用计数；未读或仅检索的文件进入 `gaps`。
- 校验器（`validate_coverage_ledger` / `validate_ledger_against_run`）检查：清单完整性（缺文件/未知文件/重复）、工具账本与单元状态/归属是否一致、猎查声明是否超出该代理真实读过的路径、候选引用是否在清单内且行号合法、汇总数字是否与单元重算一致；结构化/证据不一致记为 `errors`（账本无效），"引用指向未读文件"记为 `warnings`。
- `coverage_status` 工具同时返回账本校验结果；`finish` 在账本存在 `errors` 时拒绝干净收尾（`coverage_ledger_invalid`），可用 `residual_risk=true` 显式披露残余；未覆盖缺口作为残余如实披露，不等于“审计完整”。
- 报告 JSON（`coverage_ledger` / `metrics.coverage_ledger` / `metrics.coverage.ledger_valid`）与 Markdown「覆盖账本校验」行、控制台运行详情「覆盖账本与文件清单」都会展示校验状态、缺口与错误；运行结束后账本落盘到 `<run_dir>/coverage_ledger.json`。
- 接口与命令：`GET /api/runs/{id}/coverage-ledger`（同时校验落盘账本与实时证据是否一致）；`python3 -m agentloop coverage-ledger --run-id <id> [--runs-root .runs] [--json] [--out path]`；`python3 -m agentloop coverage-ledger --ledger <coverage_ledger.json> [--run-id <id>]`（校验已有账本，失败退出码 1）。

### 6. 阶段义务 `phase_obligations`（侦察 / 覆盖复盘 / 独立终验）
- `gates.phase_obligations` 从图事实确定性推导三项阶段义务：**侦察**（至少 1 条 `role='recon'` 产出的带逐字引用 `observation` 事实）、**覆盖复盘**（至少 1 条 `role='critic'` 产出的 `coverage` 事实）、**独立终验**（每条通过双门 `confirmed` 的候选都必须有一条 `role='final_verifier'` 在 `gate=final_review` 签发的终验裁决；没有 confirmed 候选时视为无需终验/vacuous met）。
- 终验是**第三道门**（不是初核/终核）：`final_verifier` 只能对已 `confirmed` 候选签发 `final_review` verdict，终验裁决不会改写双门静态状态；`spawn_reviewers(gate='auto')` 按 `candidate_review → record_review → tiebreak → final_review` 顺序自动补派，`open_review_obligations` 含 `final_review_count`。
- `finish(residual_risk=false)` 在已有检查（双门/计划/覆盖账本）之后继续校验阶段义务，任一未完成返回 `error=phase_obligations_open`（含 `missing_phases` 与 `phase_obligations` 摘要）；`residual_risk=true` 或 `RunConfig.require_phase_obligations=false` 可显式披露/关闭。`_has_open_residuals` 同步计入未满足阶段义务。
- 图节点与展示：`prepare()` / `_exec_finish()` 由代码写入 3 个 `fact_type='phase_obligation'` 节点（`阶段义务 · 侦察/覆盖复盘/独立终验`，模型不可通过 `report_fact` 写入）；`process_view` 将其映射为径向类型 `phase_recon` / `phase_critic` / `phase_final_verify` 并归入对应阶段（侦察 / 覆盖复盘 / 记录复核），`final_review` verdict 映射为 `final_verification`。节点 `verdict_label`/`description` 实时显示 `待完成 / 已完成 / 无需终验`，`auditProcess.phase_obligations`、`report.json` 顶层与 Markdown 报告、回放帧同步携带状态。

## HTTP API 摘要

- `GET /api/health`、`GET /api/config`、`GET /api/providers/health`、`GET /api/sandbox/doctor`（只读体检，不执行容器作业）
- `GET /api/compare?run_a=&run_b=`（跨运行启发式对照）
- `GET /api/projects`、`POST /api/projects`、`GET/PATCH/DELETE /api/projects/{pid}`（或 `POST .../update`、`POST .../delete`）
- `POST /api/projects/{pid}/runs`：在该项目下发起一轮审计，继承项目默认配置（`config` 请求字段优先级最高）
- `GET /api/runs`、`POST /api/runs`（未显式传 `backend` 时默认 `openai`；必须配置真实模型凭据）
- `GET /api/runs/{id}`（运行详情）、`POST /api/runs/{id}/stop|resume|rerun|assign`、`DELETE /api/runs/{id}`（移入 `_trash`）
- `GET /api/runs/{id}/coverage-ledger`（确定性覆盖账本 + 校验结果；若已落盘则同时报告落盘账本是否与证据一致）
- `GET /api/runs/{id}/graph?since_seq=`、`/process`、`/replay`、`/report`、`/source?file=&line=&end=`、`/reviews`
- `PUT/DELETE /api/runs/{id}/reviews/{fact_id}`（人工复核判定，独立保存于 `.human_reviews.json`）
- `GET /api/runs/{id}/events?since_seq=&limit=`：前向分页原始事件账本（会话记录 / 事件视图）
- `GET /api/agents`：只读角色与系统提示基座
- `GET /api/runs/{id}/artifact/{sha256}`：读取内容寻址证据产物（服务端重新校验 SHA-256）
- `GET/POST /api/fs/list|pick-dir`：本地目录浏览与系统选择
- `GET /api/memory`、`POST /api/memory/{id}/retire`：跨运行记忆（只作提示，不作证据）
- 认证（`--auth`/`AGENTLOOP_AUTH=1` 时生效）：`GET /api/auth/status|sessions`、`POST /api/auth/init|login|logout|change-password|revoke-all`
- 能力目录：`GET /api/tools`、`PUT /api/tools/{key}`（仅 description + 标量默认值）、`POST /api/tools/{key}/reset`；`GET/POST /api/skills`、`GET/PUT/DELETE /api/skills/{name}/files/{path}`、`PUT /api/skills/{name}/meta`、`DELETE /api/skills/{name}`；`GET /api/capabilities/audit`
- 扩展概览：`GET /api/extensions`（技能目录、**脱敏**的 MCP server 定义概要、插件信任状态、写入策略 `writes`；不启动任何进程，不含 env 值/token/URL query）
- 扩展写入口（T1/T2）：`PUT /api/extensions/mcp/{name}`（只写非执行字段 `enabled/trust/roles/enabled_tools/disabled_tools/max_tools` 到 `runs_root/_settings/mcp_overlay.json`，0600；命令/参数/URL 等定义字段一律 400）、`POST /api/extensions/mcp/{name}/reset`（删除覆盖恢复文件/插件定义）；`GET /api/extensions/plugins/{name}`（信任前审阅：文件清单 + `mcp.json` 概要 + sha256）、`POST /api/extensions/plugins/{name}/trust`（须回传审阅时的 `sha256`，内容变化返回 409）与 `POST /api/extensions/plugins/{name}/untrust`——插件信任写入仅在 `--auth` 启用或 `AGENTLOOP_ALLOW_EXTENSION_WRITE=1` 时开放（否则 403），CLI `plugins trust/untrust` 等价

## 扩展：Skill 运行时 / MCP / Plugin

- **Skill 运行时（渐进披露）**：每个 agent 的 system prompt 只注入 `SKILLS_AVAILABLE` 目录（每技能一行 `name: description`，≤1800 字符）；`read_skill(name)` 才返回 SKILL.md 正文，`read_skill_file(name, path)` 按需读附件（限 skill 目录内、禁 `..`/绝对路径/symlink、≤64 KiB 文本）。技能只给方法：不授予工具权限、不能作为 citation/verdict/runtime_verification 依据。
- **角色派发模板**：`agentloop/skills/role-templates/templates/*.md` 存侦察/猎查/追踪/初核/终核/仲裁/终验/复盘/复现的提示词模板（可在技能库编辑）；派发子代理时由运行时按角色渲染 `{{mission}}`/`{{goal}}`/`{{target}}`/`{{context}}`/`{{gate}}`，原任务文本仍留在图上用于去重与审计，模板缺失、角色不匹配或含未知槽位时自动回退原始任务，不影响门禁与工具权限。
- **MCP 工具适配**：本地 `agentloop/mcp_servers.json`（示例见 `agentloop/mcp_servers.example.json`；也可用 `AGENTLOOP_MCP_CONFIG` 指定）声明 server；控制台不能新增命令/参数/URL/环境变量（只能经 overlay 写非执行字段，见下方写入口）。支持 `stdio`（`command`/`args`/`env_vars`，子进程只拿到 `PATH` + 声明的环境变量）与 `http`（Streamable HTTP，JSON 或 SSE 回复，`Mcp-Session-Id` 复用，Bearer 仅从 `bearer_token_env_var` 读，远程强制 https）。工具暴露为 `mcp__<server>__<tool>`，默认 `trust: "read-only"` 只暴露 `annotations.readOnlyHint=true` 的工具（要写工具须显式 `trust: "full"`）；可用 `enabled_tools`/`disabled_tools`/`max_tools` 裁剪（每 server ≤12、全局 ≤32）；工具仅对 `lead/recon/hunter/trace` 可见，复核与验证角色硬性禁止。工具输出走既有 untrusted 包络与截断落盘。
- **Plugin 打包**：`agentloop/plugins/<name>/plugin.json`（`name`/`version`/`description`）+ 可选 `skills/`（SKILL.md 目录）+ `mcp.json`（与 `mcp_servers.json` 同 schema）。**信任按内容哈希**：`AgentLoopRunner`/`plugins trust` 把 `plugin.json`+`mcp.json`+`skills/` 全树 SHA-256 记入 `<runs_root>/_settings/plugins.json`（0600）；未信任、被改动或无效的插件一个组件也不加载。已信任插件产出技能名 `<plugin>:<skill>`、server 名 `plugin-<plugin>-<server>`。
- **指纹与诊断**：`harness.skills_sha` / `harness.mcp_sha` 随报告与 `run.created` 记录（技能目录与暴露工具面变化会影响指纹）；`python -m agentloop plugins list|trust <name>|untrust <name>` 管理插件信任（trust/untrust 写审计），`python -m agentloop mcp-probe` 只读连接并按 server 打印状态（隐藏配置错误也可见）。控制台侧边栏「引擎配置 → 技能与扩展」（`#/settings/skills`，扩展能力折叠在同一页内展开；`#/settings/extensions` 也可直达）展示技能目录（含目录字符预算）、MCP server 概要（传输/信任/可见角色/凭据环境变量名/命令或 URL）与插件信任状态（`trusted`/`untrusted`/`changed`/`invalid` + sha256 前 12 位），并提供 T1 编辑抽屉（写 overlay，可恢复默认）与 T2 插件审阅/信任抽屉（sha256 回传确认）以及扩展变更审计列表；页面不启动任何进程，也不显示任何密钥值。

## 测试

```bash
make test          # 离线：227 项测试（224 通过 + 3 Docker 默认跳过），不调用模型；-W error::ResourceWarning
make test-docker   # 真实 Docker：3 项差分 E2E 集成测试（需本地镜像与 daemon）
```

## 边界与限制（请认真读）

- **本地回环开发工具**：HTTP 服务无登录认证，默认绑 `127.0.0.1` 时适用于可信单机开发环境；虽有 Origin/Content-Type CSRF 防护，仍**不要直接暴露到公网或共享局域网**（如绑定 `0.0.0.0` 须自行加反向代理认证）。任何能调用 API 的本机进程都可指定本地 `target_dir` 让系统读取快照，仅对获得授权的代码使用。
- **`confirmed` 是静态结论，`runtime_validated` 是另一条轴**：`confirmed` 表示双门静态复核 supported，同一模型换上下文仍可能共同漏判；`runtime_validated=true` 表示上述差分+trace 代码门全过，但也不等于证明在生产网络/鉴权配置下端到端可利用。
- **差分的残余假设**：`in-process` trace 防“不碰目标代码的假 PoC”有效，但不是沙箱外防篡改测量；`fixed_files` 补丁由提交者给出（系统强制非空、可解析、目标邻域仍执行、无异常崩溃并公开全文与哈希），最高保证等级仍需人工审定补丁或独立外部 oracle。当前 trace 差分仅支持 `.py` 代码引用（候选可同时引用 README/契约等文档，这些文档引用逐字核验但不参与 trace，至少需一条 `.py` 引用）。
- **`runc` 共享内核风险**：默认沙箱是 Docker `runc` 容器，不抗内核逃逸。高威胁目标请在 daemon 安装 `runsc`（gVisor）等运行时并在 `RunConfig.sandbox_runtime` 指定（attestation 会校验实际生效 runtime）。
- **预算与成本**：真实模型的递归子代理消耗 token 可观（完整审计单次运行可达数百万 token 量级）。`max_agents`、`max_depth`、`timeout_seconds`、`max_runtime_verifications` 都是硬顶；触顶未闭环会如实输出 `incomplete` / `completed_with_residuals` 与 `unverified` 桶，不会把未复核候选混进 `confirmed`。

## 目录结构

```text
agentloop/                  Python 运行时、测试、示例与前端静态资源
  agentloop/               graph.py / gates.py / runtime.py / backends.py / source.py
                           report.py / process_view.py / coverage_ledger.py / compare.py
                           reviews.py / server.py / cli.py / sandbox/
  examples/                sample_target / sandbox_jobs/sqli_diff.json
  tests/                   unittest 测试（含 fake_docker 与可选真实 Docker E2E）
docs/ARCHITECTURE.md       架构、图模型、门禁与沙箱证明的完整说明
docs/BENCHMARK-RESULTS.md  真实模型微基准结果与已知缺口
DESIGN.md / PRODUCT.md     控制台 UI 的设计令牌与产品规范
Makefile                   一键测试、演示、沙箱体检与差分演示
```
