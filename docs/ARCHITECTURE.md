# Graph Agent 架构（`agentloop` 单一主干）

## 1. 定位与退役边界

本仓库已从多架构并存收敛到 **`agentloop` 单一主干**：一个以共享证据图为协调与记忆中心、由递归子代理循环驱动的源码审计 Graph Agent。

已退役并移出主干的历史架构：
- **`linen` 旧主干**：FastAPI Server + 独立 Dispatcher 进程 + Intent 租约/心跳协议 + 外部 `codex/claude/pi` CLI 或 `harness_agent` worker。它把协调交给调度器轮询与队列，仓库切换只改一半导致 CI/部署/文档断裂。
- **`agentcore` 独立内核主干**：`Kernel.tick()` 线性 pack 状态机派生任务。其代码确定性强，但与 Lead 模型驱动编排是两套互斥的控制面。它优秀的**事件账本触发器、加固 Docker 沙箱（create→inspect attestation→start→…→rm -f）与容器内主动隔离探针**已被移植进 `agentloop/agentloop/sandbox/`（沙箱内层模块来自 `agentcore` 2026-12-25 版本并做了纯 stdlib 本地依赖适配）。
- **`app/` 静态 mock 原型**：过程网视觉原型，已演化为 `agentloop` 内的 `audit-radial.js` 与 LIVE/REPLAY 双来源工作台（模拟演示 fixture 已清除）。

## 2. Graph Agent 的定义

在 `agentloop` 里，“graph agent”不是给模型配一张可视化图，而是以下四层约束同时成立：

1. **图是唯一共享记忆与协调真相**：所有跨代理信息都落在每个 run 独立的 `graph.sqlite3` 中（`events` append-only，`nodes`/`edges` 投影），而不是塞进父代理的对话历史里层层转述。
2. **Agent 通过图工具读取和扩展图**：`query_subgraph` 按语义边做多跳邻域遍历，`report_fact` 写入带逐字代码引用的事实并可声明 `links` 语义边；系统也会自动补充关系边。
3. **权限与门禁在工具代码层执行，不依赖角色自觉**：角色标签只是提示词；真正拦截越权的是 `_exec_tool` / `_tool_report_fact` / `_tool_spawn` 里的代码规则。
4. **复核义务与运行时证明由图状态确定性派生**：候选落图即产生初核/终核义务，由 `spawn_reviewers` 从图投影自动派发；`runtime_validated` 只由代码写入的 `runtime_verification` 事实决定。

## 3. 运行时拓扑

```text
┌──────────────────────────────────────────────────────────────┐
│ Browser UI (vanilla JS + audit-radial.js, no CDN / no build) │
│ 项目管理 · 8阶段过程网 · 卫星代理抽屉 · 代理拓扑 · LIVE/REPLAY │
└──────────────────────────┬───────────────────────────────────┘
                           │ JSON / static (loopback HTTP)
┌──────────────────────────▼───────────────────────────────────┐
│ server.py — stdlib ThreadingHTTPServer                        │
│ Origin/Content-Type CSRF 防护 · RunManager · 项目分组注册表     │
└──────────────────────────┬───────────────────────────────────┘
                           │ background thread per run
┌──────────────────────────▼───────────────────────────────────┐
│ AgentLoopRunner (runtime.py)                                  │
│  ├─ Lead loop: tools = spawn_*, query_subgraph, query_graph…   │
│  │    └─ spawn_subagent(s) / spawn_reviewers (同步并行批)       │
│  │         ├─ recon / hunter / trace loop (可嵌套 trace/hunter)│
│  │         ├─ verifier loop (candidate_review 门)              │
│  │         ├─ record_verifier loop (record_review 门)          │
│  │         ├─ critic loop (覆盖账本复盘)                        │
│  │         └─ reproducer loop ── verify_runtime ──► Docker     │
│  └─ 代码门禁：引用逐字、角色权限、预算/深度/墙钟、取消树传播      │
└──────────┬───────────────────────────────┬───────────────────┘
           │                               │
┌──────────▼──────────────────┐ ┌──────────▼───────────────────┐
│ GraphStore (graph.sqlite3)  │ │ Sandbox + ArtifactStore      │
│ events (禁 UPDATE/DELETE)   │ │ create→inspect 证明→start→rm  │
│ nodes / edges / file_reads  │ │ trace 行覆盖 + fixed 差分     │
└─────────────────────────────┘ └──────────────────────────────┘
```

## 4. 数据与状态模型

### 4.1 节点类型（`nodes`，`kind='fact'`）
- `source_snapshot`（启动冻结快照摘要与 SHA-256 manifest）
- `observation` / `note`（攻击面、调用链观察）
- `candidate`（候选漏洞，含 `severity` / `cwe` / `citations`）
- `verdict`（静态裁决，`meta.gate` ∈ `candidate_review` | `record_review`，`decision` ∈ `supported` | `rejected` | `unresolved`）
- `coverage`（critic 覆盖复盘）与 `coverage_unit`（代码按 `file_reads` 账本自动写入，模型不可伪造）；每次运行另由 `coverage_ledger.py` 从清单 + 工具访问日志 + 声明 + 候选引用确定性生成 `coverage_ledger.json` 并校验（错误阻断干净 `finish`，缺口作为残余披露）
- `summary`（收尾摘要）
- `runtime_verification`（**仅代码写入**：`verify_runtime` 的结果与证据 artifact SHA-256，模型通过 `report_fact` 无法写入该类型）
- `phase_obligation`（**仅代码写入**：`_ensure_phase_obligation_nodes` 在 prepare/finish 时写入的 3 个阶段义务声明节点；状态由 `gates.phase_obligations` 从证据实时派生，节点本身不参与满足判定）

代理实例也是节点（`kind='agent'`），含角色、父子关系、深度、步数、token、读过的文件与终态。

### 4.2 边类型与方向
- 结构边（保留兼容）：`spawned`（父代理→子代理）、`produced`（代理→事实）、`assesses`（裁决事实→候选，带 `decision`）、`references`（上下文事实→子代理 或 依据事实→产出事实）。
- 语义边（Graph Agent 新增）：
  - `supports`（证据/裁决/正向运行时事实 → 候选）
  - `refutes`（驳回裁决/反驳证据/负向运行时事实 → 候选）
  - `derived_from`（派生事实 → 依据事实；子代理的产出会自动链向它的 spawn 上下文事实）
  - `traces_to`（链路事实 → 上游来源/下游汇点事实，模型通过 `links` 声明）
  - `covers`（`coverage_unit` → 该 hunter 产出的候选，代码自动写入）

自动语义边规则：
- `verdict(supported)` 自动加 `supports` 边；`verdict(rejected)` 自动加 `refutes` 边；两者都保留 `assesses` 边（供现有 UI 回放模型使用）。
- 非 verdict 事实落库时，自动给它的 spawn 上下文事实（最多前 4 个）补 `derived_from` 边。

### 4.3 有界子图查询 `query_subgraph`
- 输入 `root_fact_ids`（或 `fact_type` 取最近 8 个同类事实作种子）、`depth`（1..3，默认 1）、`edge_types`（默认语义边集合，不含 `produced`/`spawned` 防星型爆炸）、`max_nodes`（1..80，默认 40）。
- 双向邻接 BFS（所以 `references` 和 `derived_from` 方向约定不会困住遍历），返回紧凑节点摘要（候选带实时派生 `status`、引用文件行号列表）与子图内部边、`truncated` 标记、`missing_fact_ids`。输出有硬上限，不会把整张图塞爆模型上下文。

## 5. 复核门与图义务引擎

状态推导在 `gates.py`（纯函数，无循环 import）：
- `candidate_review` 最新裁决为 `supported` → `pending_record`（若开启 `require_record_review`）；`rejected` → `rejected`；`unresolved` → `needs_validation`。
- `pending_record` 获得 `record_review` 最新裁决为 `supported` → `confirmed`。
- 报告统计 `confirmed` 只来自 `evaluate_candidate == confirmed`；`pending_record` 在报告 `unverified_candidates` 桶中单独标 `raw_status: "pending_record"` 并阻止 `finish(residual_risk=false)`。

**图义务引擎（`review_obligations` + `spawn_reviewers`）**：
- `unverified` 候选产生 `candidate_review` 义务；`pending_record` 候选产生 `record_review` 义务；已有裁决（含 `unresolved` → `needs_validation`）的门视为已结算，不会无限重试烧预算，残余在报告中如实披露。
- Lead 调用 `spawn_reviewers(gate="auto")`：代码一次只选一个门（先清 `candidate_review` 再清 `record_review`，避免跨门混批和时序竞争），自动组装 `context_fact_ids`（对 `record_verifier` 自动附带候选与初核裁决），按默认 **1 候选 / 复核员**（硬上限 2）切成小批量并行子代理。
- 每波同步结束后重新从图读取 `open_review_obligations` 回传给 Lead；Lead 的常规工具返回中也附带精简义务计数。若某复核员中途只判了一部分就退出，**剩余义务仍在图投影里**，下一波自动补派（这正是 `run_180233` 中 23 个候选卡在初核后的结构性修复）。
- `finish` 守卫拒绝仍有未裁决候选的正常结束，并在拒绝结果中返回结构化 `open_review_obligations`。

**阶段义务（phase_obligations）**：
- `gates.phase_obligations` 纯投影从图证据确定性推导三项阶段义务：`recon`（role='recon' 的带引用 observation）、`critic`（role='critic' 的 coverage 事实）、`final_verify`（每条 confirmed 候选必须有 `final_verifier` 在 `gate=final_review` 签发的终验裁决；无 confirmed 候选时 vacuous met）。
- `final_review` 是双门之后的第三道独立终验门：`final_verifier` 只能对已 confirmed 候选签发 verdict，且不改写 `evaluate_candidate` 的双门静态状态；`spawn_reviewers` 的 `auto` 顺序为 `candidate_review → record_review → tiebreak → final_review`，`obligations_brief` 提供 `final_review_count`。
- `finish(residual_risk=false)` 在校验双门/计划/覆盖账本之后再校验阶段义务，未满足返回 `error=phase_obligations_open` 与 `missing_phases`；`residual_risk=true` 或 `RunConfig.require_phase_obligations=false` 可显式通行/关闭。
- 图节点：`fact_type='phase_obligation'` 由代码（`_ensure_phase_obligation_nodes`）写入 3 个声明节点，模型不可 `report_fact`；`process_view` 映射到 `STAGE_FACT_TYPES` 的 `phase_recon` / `phase_critic` / `phase_final_verify` 与 `final_verification`，径向节点标签实时派生 `待完成/已完成/无需终验`，`report.json`/Markdown/回放均携带。

## 6. 非自证运行时验证（`sandbox/verify.py`）

移植后的 `docker.py` 保留启动前 attestation：`docker create` → `docker inspect` → `verify_attestation`（runtime、network=none、ro-root、非 root 65532、cap-drop ALL、no-new-privileges、Pids/Mem/CPU/nofile、tmpfs `noexec,nosuid,nodev`、日志上限、精确 `/repo:ro` + `/work:rw` 挂载集合、无 docker.sock/设备/端口、镜像 sha256 digest）→ 全部通过才 `start` → 超时 `kill` → `logs` → `finally rm -f`。清理失败、日志拉取失败、输出截断均不允许通过。`pull_policy` 恒为 `never`，沙箱不可用只产生 fail-closed 结论，**没有宿主执行回退**。

在此基础上，`verify.py` 把“证明容器跑了脚本”升级为“证明目标漏洞行为被差分触发”：

1. **前置校验（失败不耗 Docker 预算）**：候选须已过初核（`pending_record`/`confirmed`）且与验证者不同作者；**至少一条 `.py` 代码引用**（非 `.py` 的 README/契约等文档引用保留逐字核验并校验快照存在性，但不参与 trace、不阻塞）；`fixed_files` 非空（≤5 个、总 ≤200KB）、路径安全、存在于快照、内容有改动、通过 `ast.parse`；PoC 入口脚本必须在 `test_files` 中或 `/repo` 内（拒绝 `-c`/`-m`）。
2. **统一执行包装**：将命令包装为 `python3 /work/_graph_trace_runner.py <script> ...`，在容器内用 `sys.settrace` 记录 `/repo` 下文件执行到的行号区间（区间压缩后写 stderr 尾行，stdout 完全留给业务 marker）。trace 放 stderr 且要求 `not receipt.truncated`，因此大段 stdout marker 或 stderr 截断不会伪造 trace。
3. **三重交叉判定**：
   - 漏洞版：attestation/清理/非超时非 OOM/未截断通过 + `expected_exit_code` 与 `expected_stdout_contains` 匹配 + **trace 命中候选每一条 `.py` 代码引用区间**（至少重叠一行；非 `.py` 文档引用只做存在性/逐字校验，不要求执行行）。
   - 修复负对照版（`fixed_files` 覆盖到临时复制的快照，绝不改冻结快照）：同一 PoC 同一 argv → 不满足正样本预期 + stderr **无 `Traceback`**（拒绝未捕获异常崩溃充当“修复”）+ 退出码 `0..125` + 无超时/OOM + **trace 仍覆盖引用邻域（±15 行窗口）**（拒绝通过破坏 import 或绕开目标函数制造失败）。
4. **裁决枚举**：`validated`（唯一置 `runtime_validated=true`）、`not_reproduced`、`not_discriminative`、`invalid_negative_control`、`sandbox_unavailable`、`attestation_failed`、`error`。
5. **落图与防挑樱桃**：结果写入 `runtime_verification` 事实，`meta` 绑定 `policy_digest`、bundle SHA、`fixed_files_sha256`（补丁前后哈希与全文在 artifact 中）、`result_artifact` 与 trace 命中布尔值，并向候选连 `supports`/`refutes` 语义边。报告对每个候选**只取 `seq` 最大（最新）的一次运行时事实**，且要求 `author_role=='reproducer'` 且作者不等于候选作者——事后一次失败复测会如实把 `runtime_validated` 打回 `false`，不能靠多跑几次挑一次通过。
6. **证据可核验**：每个 run 的 `artifacts/` 目录存内容寻址对象（完整 PoC 文件与内容、负对照补丁内容、stdout/stderr 原文、receipt JSON、trace JSON、result JSON）。HTTP `GET /api/runs/{id}/artifact/{sha256}` 读取时重新校验 SHA-256。

### 诚实边界
- trace 运行在 PoC 同一个 Python 解释器进程内（`in-process trace`），主要防“脚本只 print marker 不走目标代码”的惰性/自证假复现；它不是防恶意对抗进程篡改 tracing 的沙箱外硬件测量。
- `fixed_files` 补丁内容由模型或作业提交者提供，代码约束了“非空改动、语法有效、目标邻域仍执行、无异常栈退出”，并完整公开补丁内容与哈希供复核；最高保证等级仍需人工审定补丁或独立外部 oracle。
- v1 trace 差分仅支持 Python 目标文件（`.py`）。非 Python 目标目前只能做静态双门确认（`runtime_validated=false`）。
- `runc` 是共享内核容器边界，不抗内核级逃逸；要更高隔离等级可配置已注册的 `runsc` 等 runtime，attestation 会核对 `HostConfig.Runtime` 与 daemon 登记运行时，绝不静默回落 `runc`。

## 7. 安全与本机部署边界

- HTTP 服务默认绑 `127.0.0.1`，无登录认证；所有写接口拒绝跨源 `Origin`（403）与非 `application/json` 正文（415），防本机网页跨站触发。
- `OpenAIBackend` 的 `api_key` 不落盘；当请求显式传入的 `base_url` origin 与配置环境 origin 不一致时，**不自动附带环境变量 API Key**，防止通过 `base_url` 外泄环境密钥；非本机地址绝不回退 `magpie` 默认 key。
- `FrozenSource` 跳过所有文件/目录符号链接，引用 `code` 除末尾换行外逐字严格比对（不再做首尾空白 `strip` 放宽）。

## 8. 测试分层

- `make test`（默认离线）：227 个测试，224 通过 + 3 个真实 Docker E2E 跳过；开启 `-W error::ResourceWarning` 确保 SQLite 连接零泄漏。覆盖语义边/子图预算、`spawn_reviewers` 收敛与截断、角色边界、自印 marker/负对照崩溃/差分不显著/沙箱不可用 fail-closed、预算门与最新裁决优先、伪造型事实拦截、CSRF/Content-Type、env key 跨域保护、符号链接与空白引用拒绝、fake Docker CLI 下真实 attestation 拒绝漂移启动。
- `make test-docker`（`AGENTLOOP_DOCKER_TESTS=1`）：在真实 Docker 上运行 shipped `sqli_diff.json` CLI、直接差分三反例（有效 PoC / 自印 marker / 崩溃补丁）以及完整多代理静态审计（测试专用 `tests/scripted_backend.py` 确定性模型替身）+ reproducer 角色运行时验证闭环，并断言无残留 `agentloop-sbx` 容器。


## 9. 工程化护栏（2026-12-27 P0 + P1 首批）

- **上下文预算（CC1）**：`agentloop/context.py` 纯函数 `trim_messages_for_budget` 在每次模型调用前按 `agent_context_token_budget`（默认 80k）确定性裁剪：旧 tool 结果归档为 artifact 并用可信占位符替换 → 截断旧 assistant 文本 → 整组丢弃最旧轮次；系统提示、初始 mission 与最近 `context_keep_recent_tool_turns` 轮永不改动，`tool_calls` 与其 tool 回复成对保留。
- **候选指纹去重（MA1）**：`GraphStore._find_duplicate_candidate` 按引用行集合覆盖率（≥0.75）归并同源候选；CWE 不兼容时仅在标题字符二元组 Jaccard ≥0.25（措辞高度相似）时归并，避免把同位置的无关漏洞类混为一谈；归并写 `candidate.deduplicated` 事件。
- **派发与调用治理**：复核保留槽位（`review_reserve_agents`，OR1）、相同任务不重复派发（OR3）、全局模型调用信号量（`max_concurrent_api_calls`，OR5）、重复工具调用护栏（LP2：同签名在第三回合被拒，返回 `retryable=false` + hint）、统一错误提示字段（LP4）。
- **版本指纹（HR6）**：`runs.harness_json` / 报告 `harness` / `run.created` 事件记录 `harness_version`、`prompt_sha`、`tool_schema_sha`、`config_sha`、`tool_overrides_sha`、`skills_sha`、`mcp_sha`；旧账本自动迁移加列。
- **评测器**：`agentloop/evaluation.py` 把报告候选按引用行区间映射到 `truth.json` 的 `line_ranges`，输出 TP/FP/FN/TN、重复候选、out-of-scope 与 tokens；`score` / `benchmark` CLI 与 `make bench` 固化微基准流程。

## 10. 扩展适配（Skill / MCP / Plugin v1）

- **Skill 渐进披露**：`skills_runtime.py` 只读扫描 `skills/` 与已信任插件的 `skills/`，仅把通过 frontmatter（`name` + `description`）与名字正则校验的条目做成 ≤1800 字符的 `SKILLS_AVAILABLE` 目录注入 system prompt；正文与附件分别由只读工具 `read_skill` / `read_skill_file` 按需返回（附件路径限 skill 目录内、禁 `..`/绝对路径/symlink、≤64 KiB 文本）。技能文本永远不是源码证据，也不改变任何权限。
- **MCP 适配器**：`mcp_client.py` 用 stdlib 实现 JSON-RPC 2.0 客户端（stdio 换行分隔 JSON；Streamable HTTP 支持 JSON/SSE 回复与 `Mcp-Session-Id`），生命周期 `initialize → notifications/initialized → tools/list（游标分页）→ tools/call（超时）→ close`。配置来自本地 `mcp_servers.json`（或 `AGENTLOOP_MCP_CONFIG`）与已信任插件 `mcp.json`，无 HTTP 写接口；stdio 子进程环境仅 `PATH` + 声明的 `env_vars`；远程地址强制 https、禁止 URL 内凭据与内联 headers/env。工具名 `mcp__<server>__<tool>`（非法字符替换、>64 字符截断加哈希），`inputSchema` 转成模型 `parameters`（>16KB 的 schema 跳过）。默认 `trust=read-only` 仅暴露 `annotations.readOnlyHint=true` 的 MCP 工具，`trust=full` 需显式声明；`enabled_tools`/`disabled_tools`/`max_tools` 裁剪工具面（每 server ≤12、全局 ≤32）。**角色硬约束**：MCP 工具只发给 `lead/recon/hunter/trace`，`verifier`/`record_verifier`/`critic`/`reproducer` 的 schema 中永远没有 MCP 工具，直接调用返回 `role_forbidden`。MCP 工具不进同轮只读并发集合，输出走既有 `capture_once` + `wrap_untrusted_output` 包络。
- **Plugin 信任**：`plugins/<name>/plugin.json` + 可选 `skills/`、`mcp.json`；信任是整棵组件树（manifest + mcp.json + skills 文件）的 SHA-256，存于 `<runs_root>/_settings/plugins.json`（0600）。未信任 / 哈希不匹配（`changed`）/ 无效的插件**不加载任何组件**；`plugins trust <name>` 记录信任并写能力审计，`plugins untrust` 撤销。插件技能名 `<plugin>:<skill>`，插件 MCP server 名 `plugin-<plugin>-<server>`（与项目配置重名时项目配置优先）。
- **可观测与指纹**：`extensions.py` 提供每 run 的 `ExtensionRuntime` 与无副作用的 `extension_overview`（`GET /api/extensions`，脱敏：无 env 值、无 token、URL 去 query）。`harness_fingerprint` 增加 `skills_sha`（技能目录集合哈希）与 `mcp_sha`（暴露工具面哈希），保证基准结果可比较。
- **配置与写入口（T1/T2）**：控制台只写**非执行字段**——`PUT /api/extensions/mcp/{name}` 把 `enabled/trust/roles/enabled_tools/disabled_tools/max_tools` 写入 `runs_root/_settings/mcp_overlay.json`（0600，原子写），合并顺序为 文件 → 已信任插件 `mcp.json` → overlay，仅对新启动的 run 生效；命令/参数/URL/环境变量名等定义字段一律 400，控制台不能新增 server，`POST .../reset` 删除覆盖恢复默认。插件信任（T2）需先 `GET /api/extensions/plugins/{name}` 审阅（文件清单 + `mcp.json` 概要 + 整树 sha256），再 `POST .../trust` 回传该 sha（内容变化返回 409，防看 A 信 B）；写入仅在 `--auth` 或 `AGENTLOOP_ALLOW_EXTENSION_WRITE=1` 时开放，否则 403。两条写路径都复用 Host/Origin/JSON/限流守卫并写 `capabilities.sqlite3` 审计。
