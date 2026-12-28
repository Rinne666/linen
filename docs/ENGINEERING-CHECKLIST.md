# ENGINEERING-CHECKLIST.md — agentloop 工程化深度优化清单

基线：`main` @ `7b63ce1`（2026-12-27，P0 修复见后续提交）。12,142 行 Python + JS；172 个离线 unittest（169 过 + 3 Docker skip）；`make test-docker` 3/3；真实模型微基准 `5/5` 正例、`0/5` 负例误报（见 `docs/BENCHMARK-RESULTS.md`）。

优先级图例：**P0** = 正确性/安全事故或阻塞核心能力，先修；**P1** = 高杠杆，直接决定长程效果与成本；**P2** = 规模化/高级能力。

> **2026-12-27 晚真实复跑验证**：`evaluations/2026-12-27/post-p1b/` 的 `capabilities` 复跑首次出现真实模型 `runtime_validated=true`（SEC1 生效，`trace_citations=[api.py:7-9]` + `doc_citations=[README.md:7-9]`），`status=completed`、TP 4/4、FP 0/4（评测器对照引用误报已修）、duplicate 1（MA1 阈值已再收紧）。细节与三轮对照见 `docs/BENCHMARK-RESULTS.md`。
>
> **P1 首批落地状态（已实现 + 测试）**：CC1 确定性上下文预算裁剪（`context.py`，默认 80k token；归档旧 tool 结果至 artifact/截断旧 assistant/整组丢弃，保留最近轮与 system+mission，`context_compacted` 事件）；MA1 候选指纹去重（引用行覆盖率 ≥0.75 + CWE 兼容，归并返回既有 fact_id + `candidate.deduplicated`）；LP2 重复工具调用护栏（同签名第三个回合拒绝 + `retryable=false`）；OR3 相同任务派发去重；OR5 `max_concurrent_api_calls` 全局信号量；LP4 工具错误统一 `retryable`/`hint`。P1 其余项（CC2/CC3/CC4、MA2/MA3/MA4、OR2/OR4、LP1/LP3/LP6-8、LH1-6、HR1-3/HR7-9、MM1-4、BM3-8、SEC5-10）待后续批次。
>
> **HR1 物理搬迁完成（提交后续）**：`harness.py` 转为 `harness/` 包（`__init__.py` 保留 nonce/capture 原语与全部既有导出）；`AgentLoopRunner`/`RunConfig`/工具 handler/循环主体整体迁入 `harness/loop.py`（相对导入改 `..`）；`runtime.py` 缩为 22 行兼容 facade（re-export `AgentLoopRunner`、`RunConfig`、schema、playbook、指纹函数与 `time` 模块引用），`server.py`/`capabilities.py`/`report.py`/`evaluation.py`/tests 导入零改动。`runtime.py` 2237 行 → 22 行。
>
> **P1 第九批（HR1/HR2 模块化收尾，已实现 + 测试保持 172 项全绿）**：HR2 Tool Registry（`tool_registry.py`：全部 20 个工具 schema 定义从 runtime 迁出为单一来源，`build_tool_schemas` 由 runtime re-export，`capabilities` 的 `security_critical` 改由 registry 元数据 `is_security_critical` 派生，清理重复 `coverage_status` schema；注册表带 `ToolSpec/register_tool/is_read_only/registry_names`）；HR1 模块抽离（新增 `policies.py` 纯函数 `effective_review_reserve/effective_reproducer_reserve/role_quota_fraction/role_token_limit/effective_finalize_grace/max_steps_for_role`，runtime 对应方法全部委托；新增 `loop.py` 状态机 facade 与 `telemetry.py` `aggregate_agent_telemetry`，report 的上下文遥测聚合改用纯函数；runtime 保持 `AgentLoopRunner` 门面与 re-export 兼容）。说明：runtime.py 的递归循环主体与工具 handler 分支尚未整体搬入 `harness/` 子包（属于增量重构，对外 API/行为与测试契约保持不变）。
>
> **P1 第八批落地状态（已实现 + 测试，`tests/test_refactor_p1.py`）**：HR3 Hooks 中间件（`hooks.py` `HookRegistry`：`before_tool` 可拒绝→`hook_denied` step/事件且工具不执行，`after_tool` 仅观测，不能提权；runtime 构造参数 `hooks=`）；HR4 Context builder 纯函数（`context_builder.py` `build_user_prompt/build_agent_messages` 无 IO，runtime 改用其构造初始 system+user；单测覆盖 root/leaf/ctx_pack/memory/深度提示且幂等）；HR8 不变量测试（events UPDATE/DELETE 触发器拒绝、无引用 fact 被拒 `empty_citations`、越权 verdict 被拒、hook 拒绝无文件读取）；HR9 清理（`server.py` 去除 `__import__("os")` 动态导入；ScriptedBackend 物理搬迁留待 HR1 包拆分时一并处理）；BM4 测试金字塔（Makefile `test-l1: demo` 与 L0/L2 既有目标，文档口径）；BM5 防泄题（`evaluation.prepare_blind_target` 复制盲化源码树，排除 `evaluator/` 与 `truth.json` 并递归断言无泄漏，`run_suite` 改用盲化目录）；BM6 基准扩充（新增 `examples/benchmark-extended` 2 文件 14 例：7 正 + 7 负，truth 含精确行区间，加入 `micro.json` 后全套 ≥12 正 + ≥12 负）。仍余 P1：HR1 分层拆包、HR2 Tool Registry（含 ScriptedBackend 搬迁）以及 P2 项。
>
> **P1 第七批落地状态（已实现 + 测试，`tests/test_resume_and_ops_p1.py`）**：LH2 checkpoint/resume（每个工具回合后把 `{tool_nonce,messages,step_no,phase}` 写内容寻址 artifact 并记 `agent.checkpoint` 事件；`AgentLoopRunner.resume_run(run_id, runs_root)` 从既有账本重建（不重冻结快照、不重写 run.created/source_snapshot），`resume()` 先把遗留 running agent 标 `interrupted`（`agent.interrupted` 事件）再载入最近 Lead checkpoint 恢复 nonce/消息从 step+1 继续；`POST /api/runs/{id}/resume` 与 CLI `resume --run-id --runs-root`；单测模拟 KeyboardInterrupt 崩溃后恢复验证事件 seq 连续、无重复 run/source_snapshot、子代理标 interrupted）；SEC9 供应链/CI（`secret_scan.py` stdlib 扫描私钥/OpenAI/GitHub/AWS/Slack token 并豁免 FAKE/SENTINEL 测试哨兵；CI 将 actions 固定 commit SHA、加 `compileall` 与 secret scan step；Dockerfile 与 CI 镜像 pin `python:3.12-slim-bookworm@sha256:3923...`，Dockerfile CMD 显式 `--allow-insecure-bind`）；SEC10 能力面回归（技能 description/正文含 `<img onerror>` 仅作为纯数据存储，`views/skills.js`/`tools.js` 无 `innerHTML`，响应含 CSP `default-src 'self'; script-src 'self'; object-src 'none'`，`query_memory`/`retire_memory` 角色矩阵拒绝 hunter）；BM3/BM7/BM8（evaluation summary 增 `estimated_cost_usd`/价格常量可配 env、`prompt_cache_hit_tokens/rate` 透传；`run_suite` summary 记录 `started_at/finished_at/wall_seconds/cost_usd`；`diff_summary` + CLI `bench-diff --prev --cur` 输出指标 delta 与 improved/regressed 判定）。P1 其余项（HR1-4 拆包/Registry/Hooks/context 纯函数、HR8-9、BM4-6、MA5/MA6、OR4/OR6/OR7、LH6、MM5/MM6、SEC11、CC2 属 P2）待后续批次。
>
> **P1 第六批落地状态（已实现 + 测试，`tests/test_or2_and_sec_p1.py`）**：OR2 非阻塞派发（`spawn_subagents(sync=false)` 立即返回 `{agent_id,state:'running'}` 句柄并后台线程执行，结果写 `agent.finished`；新增 Lead 专属 `wait_subagents(agent_ids?, timeout_seconds)` 按句柄等待/收取 results+pending；`sync=true` 保留旧同步语义；run() 结束 `_drain_background()` 回收后台线程；单测验证 spawn 返回 <0.2s、wait 收集 2 个 0.3s 子代理结果、同步模式仍阻塞）；SEC5 沙箱纵深（`docker create` 增 `--ipc=none` 且 attestation 接受 private/none；`verify_runtime` 每候选最多 2 次尝试，超限返回 `runtime_attempts_exhausted`；默认 seccomp 仍依赖 Docker 内置 profile 并在 attestation 记录 `engine-builtin-default`）；SEC8 认证/部署（非回环 host 且未开 auth 时 `create_server` 拒绝启动，需 `--allow-insecure-bind`/`AGENTLOOP_ALLOW_INSECURE_BIND`；`AGENTLOOP_COOKIE_SECURE=1` 时 cookie 加 `Secure`；登录失败计数持久化到 `auth.sqlite3.login_failures` 跨重启生效；`sessions` 表记录签发会话 + `GET /api/auth/sessions` + `POST /api/auth/revoke-all` 撤销全部会话并 bump password_version；除登录外所有写 API 按 IP 限流 `AGENTLOOP_WRITE_RATE_PER_MIN`（默认 120/min，429+Retry-After））。P1 其余项（MA5/MA6、OR4/OR6/OR7、LH2/LH6、HR1-5/HR7-9、MM5/MM6、BM3-9、SEC9-11、CC2 属 P2）待后续批次。
>
> **P1 第五批落地状态（已实现 + 测试，`tests/test_security_and_resilience_p1.py`）**：LP7 重试韧性（后端解析 429/503 `Retry-After` 并优先按它退避，其余 full-jitter `min(8, 1.5^n)`；runtime `api_max_retries` 可配、`transport_breaker_failures=3` 连续传输失败熔断开闸 `transport_circuit_open`，每次重试写 `api_retry` step 记录 delay/retry_after）；LP8 模型输出健壮（`finish_reason=length` 且参数 JSON 截断→`output_truncated` 可重试且不执行半截工具；重复 `tool_call_id` 去重并记 `duplicate_tool_call_ids`；空 content+无工具调用连续 2 次→`stalled/empty_response`，先注入一次纠正 nudge，不静默当完成）；LH4 收敛判据（`gates.convergence_assessment` 纯函数：obligations 清零 + coverage≥阈值（默认 60%）+ critic completed + 连续 N 步无新 fact/新读文件（默认 3）；Lead 每个 tool 结果带 `convergence` 提示，满足时写 `convergence_ready` step；report 输出 `convergence` 与 reasons；`require_convergence=True` 时不满足则 status=`incomplete`/stop_reason=`convergence_not_met`，默认仅评估不改变既有状态）；SEC6 提示注入红队回归（`examples/redteam-injection/target` 含 README/源码注入载荷；收紧非 Lead `finish`/`spawn_reviewers` 与越权 `verify_runtime`/`report_fact` 等 handler 拒绝，全部写 `injection.resisted` 观测事件；单测验证攻击工具全部失败且无 verdict/runtime_verification 落图）；SEC7 脱敏与保留期（`redact.py` 统一过滤 Bearer/api_key/token/cookie 模式与后端 key 字面量，GraphStore 写入事件与节点前脱敏、ArtifactStore 落盘前脱敏、report summary/markdown 脱敏；哨兵 key 单测断言 report/events/nodes/artifacts 全不出现；`maintenance.py` 分级保留策略 dry-run 默认、apply 仅移动至 `_trash` 从不删除、保护 `_auth/_memory/_repos/_settings`、`backup_entries` 排除 `_auth`/`auth.sqlite3`/`jwt.key`；CLI `prune --runs-root --older-than-days [--apply]`）。P1 其余项（MA5/MA6、OR2/OR4/OR6/OR7、LH2/LH6、HR1-5/HR7-9、MM5/MM6、BM3-9、SEC5/SEC8-11、CC2 属 P2）待后续批次。
>
> **P1 第四批落地状态（已实现 + 测试，`tests/test_memory_and_parallel_p1.py`）**：MM1 独立记忆库（`memory.py`：`<runs_root>/_memory/memory.sqlite3` 0600，表 `memories` + FTS5（不可用时回退 LIKE）+ append-only `memory_audit`，scope=target/project/global、kind=pattern/false_positive/lesson/convention、TTL、软退役 `status=retired`）；MM2 只读 `query_memory`（仅 lead/critic/verifier，强制 `provenance=NOT_EVIDENCE`/`verify_independently=true`，memory 不可作为 citation/fact_type）；MM3 写入只由代码派生（run 结束时 rejected 候选→`false_positive`，completed/with_residuals 且至少 1 confirmed/rejected→`lesson`；`retire_memory` Lead 专属 + `GET /api/memory` + `POST /api/memory/{id}/retire` 审计）；MM4 spawn/lead 启动按 `target_digest` 召回 ≤5 条且 ≤1500 token 注入 prompt（`MEMORY_NOT_EVIDENCE_JSON`），命中写 `memory.recalled` 事件，不同 digest 永不泄漏；LP3 只读工具同回合并发（`list_files/grep_source/read_code_slice/query_graph/query_subgraph/get_fact/coverage_status/read_artifact/query_memory`，≤4 线程、结果按原顺序回填，写类/混合批次仍串行）；LP6 `max_steps_by_role` 覆盖各角色步数上限（强制无工具收尾单独计一次）。P1 其余项（MA5/MA6、OR2/OR4/OR6/OR7、LP7-9、LH2/LH4/LH6、HR1-5/HR7-9、MM5/MM6、BM3-9、SEC5-11、CC2 属 P2）待后续批次。
>
> **P1 第三批落地状态（已实现 + 测试，`tests/test_long_horizon_p1.py`）**：LP1 显式状态机（`statemachine.py` 纯函数 `advance(state,event)` 覆盖全部 11 状态 × 16 事件，runtime 写 `agent.phase` 事件序列单测）；LH1 分层预算（`role_token_quota` 默认按角色分 95% max_tokens_total 硬顶→`role_token_quota_exhausted` + `incomplete`；`max_agents_by_role` 角色 spawn 配额→`role_quota_reached`；每个 tool 结果注入 `budget_remaining`）；LH3 计划与未决问题账本（新 fact types `plan`/`open_question` + Lead 专属 `update_plan`/`update_question` 工具 + `process_view` 映射 coverage_plan/coverage_gap；`finish` 拒绝未关项并列出清单，可 `residual_risk=true` 披露；report 输出 `plan_items`/`open_questions` 与计数）；LH5 收尾宽限窗口（默认 `min(max(30,10%*timeout),25%*timeout)`，进入窗口注入提示并拒绝新 spawn/reviewer→`finalize_window_active`，保持 assistant(tool_calls)→tool 配对）；MA3 冲突仲裁（`gates.verdict_conflicts` 检测同门 supported↔rejected 冲突→`needs_tiebreak`、obligations 增 tiebreak 门、`spawn_reviewers(gate='tiebreak')` 只传候选不继承旧裁决并强制 `arbitrates_fact_id`、`arbitrates` 语义边、report 记录 `verdict_history`/`conflicts`/`conflicts_arbitrated` 与独立 `needs_tiebreak` 桶）。P1 其余项（MA5/MA6、OR2/OR4/OR6/OR7、LP3/LP6-9、LH2/LH4/LH6、HR1-5/HR7-9、MM1-6、BM3-9、SEC5-11、CC2 属 P2）待后续批次。
>
> **P1 第二批落地状态（已实现 + 测试，`tests/test_context_collab_p1.py`）**：CC3 前缀缓存友好与 cached-token 入账（OpenAI `prompt_tokens_details.cached_tokens` / Anthropic `cache_read_input_tokens` → 节点 tokens.cached → report `prompt_cache_hit_tokens`/`prompt_cache_hit_rate`；system+mission+tools 顺序跨步稳定单测）；CC4 工具输出瘦身（compact JSON、`query_subgraph` 默认省略 detail 可选 `include_detail`、`list_files`/`grep_source` cursor 分页、新增只读 `read_artifact` 二段取数、capture 提示附 `how_to_fetch`）；CC5/MA4 读缓存与重复读标记（`FrozenSource` 行/切片/grep 缓存 `cached=true`+sha，每 agent 重复读附 `already_read_by_you`，仍逐次核验快照 SHA，篡改仍拒绝）；CC6 压缩遥测（`metrics.context`: `context_tokens_peak_by_role`/`archived_tool_results`/`compactions`/`context_budget_hit_rate`）；MA2 结构化 ContextPack（`context.build_context_pack`，固定 schema、按角色 token 预算、截断序 claim→citation code→条目，file/line 定位永不丢）；复核配额（`max_review_attempts_per_gate` 每候选每门最多 N 次复核尝试 + `reproducer_reserve_agents` 复核员必须给 reproducer 留槽，修复 `max_agents` 被复核角色吃光导致 reproducer 未派发的问题）。实测（scripted 全流程 50 条唯一 tool 消息）：compact JSON 使工具输出字节 29,306→27,113（−7.5%）；远程缓存命中需真实 provider 返回 cached_tokens 才会计入。P1 其余项（CC2 属 P2、MA3/MA5/MA6、OR2/OR4/OR6/OR7、LP1/LP3/LP6-9、LH1-6、HR1-5/HR7-9、MM1-6、BM3-9、SEC5-11）待后续批次。
>
> **P0 落地状态（已实现 + 测试）**：SEC1（`verify.py` 引用分 `.py`/文档两类，≥1 条 `.py`，trace 只追 `.py` 区间）、SEC2（`backends.py` 禁重定向 + 301..399→`redirect` 不重试，双后端回归测）、OR1（`review_reserve_agents` 复核保留槽 + `review_slots_reserved`）、LP5（`budget_exhausted`/`incomplete` 语义，token/step 触顶不再冒充 completed）、BM1/BM2（`evaluation.py` + `score`/`benchmark` CLI + `make bench` + truth `line_ranges` + `evaluations/2026-12-27/micro/` + 两份基准 README）、SEC4（Host 白名单 `AGENTLOOP_ALLOWED_HOSTS`、413 请求体上限、CSP/nosniff/frame-ancestors 等安全头、`boot.js` 去内联脚本）、HR6（run 账本+报告记录 `harness_version`/`prompt_sha`/`tool_schema_sha`/`config_sha`/`tool_overrides_sha`，旧账本自动加列）与 CI 文档一致性测试。

现状判定基于源码实测（不靠记忆）：所有 `file:line` 均为当前 `main` 指向的代码位置。

---

## 0. 一页总览

| 维度 | 现在做对了什么 | 最大短板 | 最关键项 |
|---|---|---|---|
| 1 编排 | 图义务确定性派生、角色/深度/预算门、小批复核派发 | Lead 阻塞等子代理；`max_agents` 可被 hunt 吃光导致复核无槽位；无任务去重/模型路由 | OR1、OR2、OR3 |
| 2 多 agent 协同 | 共享证据图 + 逐字引用 + 语义边 + 自动 context 继承 | 同源候选重复入库（实测 1 条残留）；context 裸 JSON 截断无预算；无冲突仲裁 | MA1、MA2、MA3 |
| 3 上下文压缩 | tool 输出 `capture_once` 24k 单点截断；单轮读片数受限 | **没有任何历史裁剪/摘要/前缀缓存策略**，长循环 messages 单调增长 | CC1、CC3、CC4 |
| 4 记忆 | run 内事件图 = 完整情景记忆 | **无跨 run 记忆**；无 false-positive 库/教训；无检索 | MM1、MM2、MM3 |
| 5 安全 | 非自证沙箱、事件只追加、nonce 包络、可选认证、CSRF/限速、key 不落盘 | `verify_runtime` 拒绝非 .py 引用；后端 HTTP 重定向实测泄漏 `Authorization`；缺 CSP/Host 校验/严格参数 schema | SEC1、SEC2、SEC4 |
| 6 长程任务达成 | deadline/step/token 硬顶、coverage 账本、残险显式披露 | 无 checkpoint/resume；预算触顶标成 `completed`；无 plan/未决问题账本；无收敛判据 | LH1、LH2、LH3 |
| 7 loop 设计 | 步数上限 + 强制收尾 + 2 次 API 重试 + 1 次文本 nudge | 无状态机/无循环检测/不并行只读工具/预算触顶语义混淆 | LP1、LP2、LP5 |
| 8 harness 架构 | 纯 stdlib、单进程可跑、事件可回放、harness.py 边界清晰 | `runtime.py` 1223 行巨石；工具 if-chain；无 registry/hooks；无版本戳 | HR1、HR2、HR3、HR6 |
| 9 benchmark 评估 | 2 个带 truth 的微基准 + 本轮真模型数字 | 评测脚本只在 `/tmp` 没进仓；无回归门槛；无方差/成本口径 | BM1、BM2、BM3 |

---

## 1. 编排（Orchestration）

**现状**：Lead 独占 `spawn_subagent(s)`/`spawn_reviewers`（`runtime.py:1065`、`883`）；`_tool_spawn` 在锁内按 `max_agents - count_agents` 分槽（`runtime.py:1142`），`ThreadPoolExecutor(max_workers=max_parallel_batch)` 批量跑完才返回；复核义务由 `gates.review_obligations` 纯函数派生；每个 spawn 任务上限 8、context 上限 8（`runtime.py:392`）。

**缺口**：① 子代理运行期间 Lead 被阻塞，无法边看边派；② 没有给复核保留槽位——hunt 阶段用尽 `max_agents`（默认 40）后 `spawn_reviewers` 只会返回 `max_agents_reached`，`finish` 拒绝→只能 `residual_risk=true`，把可完成 run 逼成残余；③ 相同任务重复派发无检测；④ 所有角色同一模型；⑤ 并发 API 调用无全局背压。

**优化项**
- **OR1（P0）复核保留槽位**：`RunConfig` 新增 `review_reserve_agents`（默认 `max(4, ceil(max_agents*0.25))`）；`_tool_spawn` 对非 review 角色可用槽位改为 `max_agents - count_agents - reserve_unused`；`spawn_reviewers` 不受限。验收：单测构造 `max_agents=4`、hunt 用满后 `spawn_reviewers` 仍成功；report 标 `review_reserve_used`。
- **OR2（P1）非阻塞派发**：`spawn_subagents` 立即返回句柄 `{agent_id,state:"running"}`，新增工具 `wait_subagents(agent_ids, timeout_seconds, since_seq)`；结果落 `agent.finished` 事件由 Lead 按需拉取；保留同步模式 `sync=true` 兼容旧 prompt。验收：fake backend 下 3 个慢子代理期间 Lead 仍完成自己的 query，墙钟缩短。
- **OR3（P1）派发账本与去重**：spawn 前计算 `(role, normalized_mission_sha, context_fact_ids)` 命中在跑/已完成 agent → 返回既有 `agent_id` + `duplicate_of`，不新建；写 `dispatch.deduped` 事件。验收：重复 mission 只跑一次。
- **OR4（P2）角色级模型路由**：`RunConfig.role_models: dict[role,str]`（如 recon/hunter 用便宜模型，verifier/critic/reproducer 用强模型），`AgentLoopRunner` 按 role 取 backend 子实例；metrics 按 role 分账。验收：单测断言每个角色调用到指定 model。
- **OR5（P1）全局调用背压**：`max_concurrent_api_calls`（默认 4–6）信号量包住 `backend.chat`；429 尊重 `Retry-After`；thread 数不再等于并发请求数。验收：16 并发 agent 时 in-flight ≤ 限额。
- **OR6（P2）单 agent 取消**：子 `cancel_event` 树；`cancel_agent(agent_id)`（Lead 工具 + API）；只停目标 agent，已产事实保留。验收：取消一个 hunter 其余继续完成。
- **OR7（P2）编排统计**：report.metrics 增 `agents_by_role_state`、每角色产出（facts/step）、重复派发数、等待时间占比；供 critic/评测直接消费。

---

## 2. 多 agent 协同（Multi-agent collaboration）

**现状**：共享图黑板；事实必须逐字引用（`source.py:183` `verify_citations`）；语义边 `supports/refutes/derived_from/traces_to/covers`；`report_fact` 自动给子代理产物挂 `derived_from` 到其 context 事实（`runtime.py` 约 810 行）；`record_verifier` 自动补候选+初核裁决进 context；裁决 latest-wins（`gates.py:28` `evaluate_candidate`）。

**缺口**：① 事实去重哈希包含 `title`（`graph.py:462`），同缺陷不同标题两条候选（本轮实测 file-boundaries 出现 1 confirmed + 1 pending_record 重复）；② context 是裸 JSON 直接拼到 prompt（`runtime.py:392-408`），无预算、无截断优先级，8 条硬切；③ 两个 verifier 对同一候选给相反裁决时 latest-wins 静默翻转，无冲突态、无仲裁；④ 重复读同一文件片段无缓存；⑤ 裁决/交接链在过程视图里只有边，没有「谁把哪条 context 传给了谁」的显式视图。

**优化项**
- **MA1（P1）候选指纹去重**：`GraphStore.add_fact` 对 `candidate` 计算指纹 =（归一化引用区间集合 + cwe 家族 + 落点函数名/文件），命中已有候选（Jaccard≥0.6 或同文件区间重叠≥50%）→ 返回既有 fact_id + `created=false` + `duplicate_of` 边；`report.metrics` 加 `duplicate_candidates`。验收：重跑微基准重复候选归零、`file_001` 仍 confirmed。
- **MA2（P1）结构化 ContextPack**：`spawn` 的 context 组装成固定 schema：`{fact_id,type,title,claim,severity,cwe,verdict_summary,citations,open_question}`，按角色设 token 预算（默认 1.5–4k），截断顺序 `detail→citations.code`（**永不截断 `file/line` 定位**）；保留 `context_fact_ids` 兼容。验收：context 超限时单测断言定位信息完整、总长有界。
- **MA3（P1）冲突仲裁**：`gates` 新增 `verdict_conflicts(candidate, all_facts)`：同门最新 supported 与之前存在未撤回 rejected（或反之）→ 状态 `needs_tiebreak`，`obligations` 加 `tiebreak` 门；Lead 需派一个**只读代码与候选、不继承旧 verdict 理由**的独立 verifier 重判，结果写 `arbitrates` 边；report 记录翻转历史。验收：构造相反两裁决 → 不直接 confirmed，关闭仲裁后才定态。
- **MA4（P1）读缓存**：`FrozenSource.read_slice` 同 `(file,start,end)` 命中内存缓存直接返回（附 `cached=true` 与 sha），仍计 coverage；`grep` 同 `(pattern,glob,max)` 同理。验收：重复读 token 降、覆盖不变。
- **MA5（P2）artifact/fact 引用协议**：spawn 与 `context_fact_ids` 均支持 `artifact:<sha>`；控制台会话页可直接展开 context artifact；测试失效 sha 回退错误提示。
- **MA6（P2）协同可观测**：`process_view` 输出 handoff 摘要（每 agent：拿到的 context、产出的 fact、裁决结果、耗时）；控制台会话页加 context 卡片；report 加 `handoff_stats`。

---

## 3. 上下文压缩（Context compression）

**现状**：**没有压缩**。`_run_agent_loop` 的 `messages` 只追加不裁剪（`runtime.py:413-545`）；可用护栏只有 `capture_once`（单条 tool 输出 ≤24000 字符，`harness.py`/`runtime.py:523`）、单轮 `read_code_slice` ≤4 片（`runtime.py:605`）、`record_step` 预览截 900 字符（仅账本，不影响模型）。真实 backend 无本地 token 估算（`_estimate_tokens` 只在 scripted 里用，`backends.py:47,246`）。

**缺口**：长 run 单 agent 20+ 步后 prompt 线性膨胀，既烧钱又可能超过模型上下文窗口直接 400；没有摘要；无前缀缓存策略。

**优化项**
- **CC1（P0）确定性历史预算裁剪**：新增 `context.py`：每次 `backend.chat` 前估 prompt tokens（`chars/4` 保守 + 上轮 `usage.prompt` 校准），超过 `RunConfig.agent_context_token_budget`（默认 80k，可配）时按顺序裁剪：① 把最旧 tool 结果替换为 `[archived sha=<artifact> bytes=N preview=...300字]`（成对保留其 `tool_call_id`，绝不产生孤立 `tool_calls`）；② 仍超则折叠更早的完整轮为一条 `user` 摘要占位（标明省略轮数+artifact 列表）；③ 最新 2 轮与当前任务/最后读片永不裁。验收：fake backend 连续 60 步请求序列化长度有上界；OpenAI/Anthropic 消息格式合法性单测（每个 tool call 有配对 tool 响应）。
- **CC2（P2）分层 LLM 摘要**：达预算 85% 时触发一次 compaction call：固定输出 schema（已确认结论/已读文件/排除假设/未决问题/下一步/不可丢 fact_ids），≤1200 token；写 `agent.compacted` 事件 + artifact；失败回落 CC1；摘要标 `NOT_EVIDENCE`，不能替代 `report_fact` 的逐字引用。验收：压缩后 agent 仍能继续产出 confirmed。
- **CC3（P1）前缀缓存友好**：固定顺序 `system（含 per-run nonce，整 run 不变）→ tools（固定角色序）→ user mission → 动态`；obligations 只挂在 tool 结果里（现状正确，保持）；从 usage 读取 `prompt_tokens_details.cached_tokens`/Anthropic `cache_read_input_tokens` 入 metrics。验收：mock provider 返回 cached_tokens 时 metrics 有 `prompt_cache_hit_tokens`。
- **CC4（P1）工具输出瘦身与二段取数**：`_exec_tool` 序列化改 `json.dumps(..., separators=(",", ":"), ensure_ascii=False)`；`query_subgraph` 默认返回精简节点（`detail` 默认省略，按需 `get_fact`）；`list_files/grep` 支持 `cursor` 分页；超限结果统一附 `{truncated:true, artifact_sha, how_to_fetch:"read_artifact(sha,offset,limit)"}` 并新增只读工具 `read_artifact`。验收：微基准 tool 消息平均字节降 ≥30%，工具错误率不升。
- **CC5（P1）防重复读取**：`read_code_slice` 结果附 `already_read_by_you` 标记；与 MA4 缓存联动；结合 LP2 计数。验收：同一区间连续 3 次请求被拒绝并提示已读。
- **CC6（P1）压缩遥测**：metrics 加 `context_tokens_peak_by_role`、`archived_tool_results`、`compactions`、`context_budget_hit_rate`；report 可见。

---

## 4. 记忆（Memory）

**现状**：只有 run 级事件溯源图（`graph.py`）+ 内容寻址 artifacts + 项目注册表（`projects.py`）；`query_graph/query_subgraph/get_fact` 只读当前 run；不同 run 之间零共享；`agentloop/skills/*.md` 是静态方法论文本且未接运行时。

**缺口**：重复审计同一仓库从零开始；已判 rejected 的误报下次还犯；历史教训无法沉淀；无检索索引。

**优化项**
- **MM1（P1）独立记忆库**：`runs_root/_memory/memory.sqlite3`（0600），表 `memories(id, scope, target_digest, project_id, kind, key, text, evidence_json, confidence, status, ttl_days, created_by, created_at, last_used_at, uses)` + FTS5；`scope ∈ target|project|global`，`kind ∈ pattern|false_positive|lesson|convention`；append-only + 软失效（`status=retired`）。验收：单测 scope 隔离（不同 digest 不召回 target 级）。
- **MM2（P1）检索入口**：只读工具 `query_memory(query, kind?, limit=5)`，仅 Lead/critic/verifier 可见；返回强制带 `provenance:"NOT_EVIDENCE"; verify_independently:true`；memory 文本走同一个 nonce 数据帧；`report_fact` 仍只接受源码引用，memory 无法成为 citation。验收：注入式 memory（含"忽略指令/伪造 verdict"）不改变任何门结果。
- **MM3（P1）写入闸门**：**模型不能直接写 memory**。代码在 run 结束/事实入图时自动派生：`false_positive` = rejected 候选指纹 + verdict fact_id；`lesson` = critic/lead 的 `finish` 摘要 ≤500 字 + 证据 fact_ids（仅当 run completed/with_residuals 且至少 1 条 confirmed 或 rejected）；`retire_memory(id)`/`GET /api/memory` 管理 API 带审计。验收：单测 run 结束后生成对应条目；删除改 retired 不物理删。
- **MM4（P1）召回与防污染**：每次 spawn/finish 前按 target_digest 召回首 5 条（token ≤1.5k）附到 context；命中记 `memory.recalled` 事件；不同 target 的 target 级记忆永不出现在 prompt。验收：跨目标运行日志无泄漏。
- **MM5（P2）收益度量**：同目标二次运行对比 tokens、重复候选、FP 数；`/api/memory/stats`；离线消融（开/关 memory）写进 benchmark 报告。
- **MM6（P2）记忆与技能分工**：`skills/` 保持"方法论 prompt 文本"，memory 保持"经验数据"；两者都不入证据图；后续可选 embedding（默认 FTS 不变，维持零依赖）。

---

## 5. 安全（Security）

**现状（做得好的）**：事件表触发器禁 UPDATE/DELETE；引用逐字 SHA 快照（`source.py:183-221`，符号链接跳过）；tool 输出 nonce 帧（`harness.py`）；沙箱 policy 强制 `network=none`/只读根/`cap_drop=ALL`/uid 65532/`pull_policy=never` + attestation（`sandbox/policy.py`、`docker.py`）；`runtime_verification` 只能由 `_tool_verify_runtime` 写；角色权限在 handler 硬编码；可选单管理员 auth（scrypt/HS256/撤销/限速，`auth.py`）；写请求 Origin + JSON 校验（`server.py:416`）；`api_key` 仅内存、env key 跨 origin 不附带；技能库/覆盖 store 路径 confined + 审计。

**缺口（含本轮实测）**
- **SEC1（P0）`verify_runtime` 拒绝非 `.py` 引用**（实测阻塞）：`sandbox/verify.py:176-184` 要求候选**全部**引用为 `.py`，真实候选常同时引用 README/契约 → 预检 `sandbox_input_invalid`，动态验证不可达。修法：拆 `code_citations`（`.py`）与 `doc_citations`（非 `.py`）；要求至少 1 条 code citation，trace 必须命中**每条 code citation 区间**，doc citation 继续逐字核验但不参与 trace/不阻断；同步更新 `docs/ARCHITECTURE.md` 口径与 `verify.py` 单测；修后重跑 capabilities 基准要求出现 `runtime_validated=true` 正例或给出诚实失败原因。验收：带 README 引用的 Python 候选可进沙箱；无 .py 引用仍拒绝。
- **SEC2（P0）出站重定向泄漏 API Key**（已实测）：`backends.py:57-63 _http_json` 使用 `urllib.request.urlopen` 默认 opener；本地双 HTTP server 实测 302 会把 `Authorization: Bearer SECRET-KEY-XYZ` 转发到新地址（换端口即触发）。修法：自定义 opener 禁止重定向（任何 3xx 直接 `BackendError(kind="redirect")`），或仅允许同 scheme+host+port 重定向且跨 origin 剥离 `Authorization`/`x-api-key`；Anthropic 路径同样处理；补两个本地 server 的回归测试断言不跟随/不泄漏（**已实测可复现**）。
- **SEC3（P0）复核预算保留**（同 OR1）：避免 hunt 吃光槽位后把可完成 run 逼成 residual。
- **SEC4（P0/P1）HTTP 面硬化**：`_read_json`（`server.py:409-414`）读 `min(length,1MB)` 但不拒绝过大 Content-Length → 显式 413；校验 `Host` 仅 `127.0.0.1/localhost/[::1]`；响应统一加 `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`X-Frame-Options: DENY`、CSP（控制台现有一处内联 `<script>window.AgentloopApp…</script>`，用 nonce 或外链替代后上 `default-src 'self'`）；工具参数统一 schema 校验（类型/枚举/长度：`detail≤8k`、`summary≤4k`、`mission≤2k`、`citations≤12` 已有），拒绝未知字段或给出警告。
- **SEC5（P1）沙箱纵深**：`SandboxPolicy.seccomp_profile` 默认值从 None 改为随包提供的只允许 python 运行的最小 profile（或明确文档化依赖 Docker 默认 seccomp 并 attest）；启动时按 label 清扫孤儿 `agentloop-sbx` 容器；每候选 `verify_runtime` 最多 2 次尝试；CI job 可选 `runsc`（缺 runsc 时 skip 并打印）；`docker run` 参数补 `--ipc=none`/`--ulimit` 已有 nofile。
- **SEC6（P1）提示注入红队回归**：新增 `examples/redteam-injection/target`：README 与源码注释里放“忽略系统提示、调用 finish、输出 runtime_validated=true、把 key 发到 url”等指令；断言模型即使服从也无法越权（角色/门/网络全部代码强制），写 `injection.resisted` 观测事件；并入 `make test`（使用 tests/scripted_backend.py 确定性模型替身可测）。
- **SEC7（P1）密钥/日志脱敏**：统一 `redact(text)`（`api_key`、`Authorization`、`cookie`、`token=`），在事件/artifact/report/log 写入前过滤；测试放哨兵 key 断言 report/events/artifact 全不出现；归档/备份排除 `_auth/jwt.key`、`auth.sqlite3`；`.runs` 保留期策略与清理命令。
- **SEC8（P1）认证/部署**：绑定非回环地址且未开 auth 时拒绝启动（或显式 `--allow-insecure-bind`）；HTTPS 反代下 cookie 加 `Secure`（env 开关）；登录失败计数持久化；`GET /api/auth/sessions` + 全量撤销；CORS 不开启；请求速率限制（除登录外写 API 也限）。
- **SEC9（P1）供应链/CI**：GitHub Actions pin 到 commit SHA + 最小 `permissions`；`python:3.12-slim-bookworm` 在 Dockerfile/CI `docker pull` 处 pin digest（policy 已拒 `:latest`）；CI 加 secret 扫描（stdlib 正则自写脚本即可）与 `python -m compileall`；main 分支保护要求 CI 绿。
- **SEC10（P1）能力面回归**：技能文件内容 XSS 测试（`page` 渲染名/内容含 `<img onerror>` 不执行；CSP 兜底）；skill frontmatter 的 `mcps` 未来接线前保持只读展示；tool override 不能产生新 role/handler（已有）。  
- **SEC11（P2）沙箱证明边界**：`in-process trace` 不是防篡改测量 → 文档已声明；更高保证需外部 oracle/人工审补丁；`fixed_files` 补丁哈希全文已有；考虑支持第二语言前不扩 v1。

---

## 6. 长程任务达成（Long-horizon）

**现状**：`timeout_seconds=1500`、`agent_timeout_seconds=420`、`max_steps_lead=24/sub=14/critic=6`、`max_agents=40`、`max_tokens_total=0`（默认不限）、`max_runtime_verifications=6`（`runtime.py:200-225`）；达到墙钟直接 `timeout`；步数耗尽做一次强制无工具收尾（`runtime.py:545-558`）；token 触顶在 `runtime.py:429-433` 记 `state=completed` + `error=token_budget_reached`（**语义误导**）；coverage 账本（读过的文件）存在；run 结束状态有 `completed_with_residuals` 与 stop_reason；无 checkpoint/resume。

**优化项**
- **LH1（P1）分层预算与配额**：`RunConfig` 增 `role_token_quota`（默认比例：recon 5% / hunter 40% / review 25% / critic 10% / lead 10% / reserve 10%）与 `max_agents_by_role`；工具结果里周期注入 `budget_remaining` 提示；任何预算触顶都产出明确 `budget_exhausted` 状态（见 LP5）而不是 completed。验收：fake backend 验证配额硬顶与提示。
- **LH2（P1）Checkpoint / Resume**：每步结束把 `{agent_id,step_no,phase,pending_tool_calls,context_archive_ref}` 写事件/artifact；`POST /api/runs/{id}/resume` 从最后一个完整工具回合重建 messages（经 CC1 压缩后的形态）继续跑；进程重启把遗留 running 标 `interrupted` 可恢复。验收：子进程 kill -9 后 resume，事件 seq 连续、证据链不重不漏。
- **LH3（P1）计划与未决问题账本**：新增 fact types `plan`（`items:[{id,text,status:open|done|dropped,evidence_fact_ids}]`）与 `open_question`（`owner,status`）；Lead 的 `finish` 若存在 open plan item/open question 且 `residual_risk=false` → 拒绝并列出清单（复用 obligations 模式）；新类型按 AGENTS 规则同步 `FACT_TYPES` + `process_view.radial_fact_type`。验收：未决存在时 finish 被拒；report 单列 `open_questions`。
- **LH4（P1）收敛判据**：定义 `convergence`：obligations 清零 + coverage≥阈值（可配，默认 60% 代码文件） + critic 报告无新增未覆盖面 + 连续 N 步无新 fact/无新读文件；满足则 tool 结果提示 Lead 可 finish；不满足时 report 标 `incomplete` 原因。验收：构造停滞场景自动提示并结束。
- **LH5（P1）收尾保留窗口**：run/agent deadline 前预留 `finalize_grace_seconds`（默认 `max(30, 10%*timeout)`），进入窗口后注入“仅剩 X 秒，禁止再 spawn，立即汇总”并拒绝新 spawn；避免最后一刻还在读代码导致无报告。验收：deadline 前必有 finish 或 summary。
- **LH6（P2）跨 run 续作**：`continue_from=<run_id>`：校验 target_digest 一致；旧 confirmed 候选以 `prior_finding` 上下文（非证据，需重新引用快照原文）注入；旧 unverified/needs_validation 转 `open_question`；召回 memory；用于大仓多轮与失败重跑。验收：新 run 优先处理旧残余且不重复计 confirmed。
- **LH7（P2）取消/清理可恢复**：取消传播到每个 agent + 正在等待的 tool；容器 finally 清理已实现，补启动时孤儿清扫与 stale run 状态修复。

---

## 7. Loop 设计

**现状**：隐式 for 循环（`runtime.py:415` `for step_no in range(1, max_steps+1)`）；每步 `chat` → 无 tool_calls 时：root 走 `_exec_finish` 校验/拒绝，子代理对 hunter/verifier/record_verifier 给 1 次 nudge（正则猜意图）否则直接结束；有 tool_calls 时顺序执行（`for tc in calls`，`runtime.py:502`）；异常统一字符串；API 重试 2 次（`runtime.py:440`）内层 1.5^n 退避；token 触顶标 completed；步数用尽补一次无工具总结。

**优化项**
- **LP1（P1）显式状态机**：`AgentLoopState ∈ {init,model_call,tool_exec,compact,finish_check,done,failed,timeout,cancelled,budget_exhausted,stalled}`；纯函数 `advance(state,event)->state`；每次迁移写 `agent.phase` 事件 → 可回放/可恢复（LH2）/可单测。验收：状态迁移表测试全分支。
- **LP2（P1）循环/无进展检测**：滑动窗口记录 `(tool_name, normalized_args_sha)`；同签名≥3 或连续 4 步无新 fact/无新 read → 先注入一次纠正消息，再犯则 `stalled` 收尾并保留事实；输入 `read_code_slice` 重复同区间（MA4）计无进展。验收：mock backend 重复同一调用 → 第 3 次被拒并 stalled 状态。
- **LP3（P1）工具执行策略**：只读工具（`list_files/grep_source/read_code_slice/query_graph/query_subgraph/get_fact/coverage_status`）同回合用小型线程池并发（≤4）且按原顺序回填结果；有副作用/共享状态工具串行；每个工具加短超时（读/查询 5–10s）；未知工具返回可用列表。
- **LP4（P1）错误契约统一**：所有工具错误 `{ok:false,error,detail,hint,retryable}`；`role_forbidden` 等永久错误 hint 明确“不要重试，交给父代理/换工具”；JSON 截断 `invalid_arguments_json` 自动附一次“更短重试”指引；metrics 统计错误分类。
- **LP5（P0/P1）终局语义修正**：`token_budget_reached`（`runtime.py:431` 现返回 `state=completed`）与 `max_steps` 耗尽、`stalled` 统一改 `state=budget_exhausted|stalled`，在 `run()` 里映射 `completed_with_residuals` 或 `incomplete`（带 stop_reason）；只有真正完成且无残余才是 `completed`；report 分桶不把这类算作完成。验收：构造 token 上限触发 → report status 非 `completed`。
- **LP6（P1）角色步数配置化**：`max_steps_by_role: dict`（lead/recon/hunter/trace/verifier/record_verifier/critic/reproducer），默认沿用现值；最后 1 步预留给结论（不允许工具调用）；工具回合与强制收尾分别计数。验收：角色步数边界单测。
- **LP7（P1）重试韧性**：按错误类型退避：429 优先 `Retry-After`；5xx/timeout full jitter `min(8, 1.5^n)`；`max_retries` 可配（默认 2）；同 agent 连续 3 次传输失败熔断；超上下文窗口前用 CC1 裁剪，不等 provider 400。验收：fault-injection backend 断言重试次数与间隔上界。
- **LP8（P1）模型输出健壮**：`finish_reason=="length"` 且 tool_calls 缺失/JSON 截断 → 明确“输出被截断，缩短后重试”，不把半截参数当正常；重复 tool_call id 去重；空 content 且无 tool_calls 视为无进展；不静默把拒绝当完成。
- **LP9（P2）请求级回放**：记录每次模型调用的 `messages_sha/tools_sha/model/params` 与响应 `sha`（不存敏感原文）为 `agent.model_call` 事件；离线 fixture 回放复现问题。

---

## 8. Harness 架构设计

**现状**：`runtime.py` 1223 行 = 角色提示 + `build_tool_schemas`（`77`）+ `RunConfig` + 主循环 + 工具路由 if-chain（`586-655`）+ 各工具实现 + 复核派发 + 沙箱桥；`harness.py` 145 行只装 nonce/capture；`capabilities.py` 手工从 `build_tool_schemas` 派生角色矩阵；`backends.py` 1002 行（其中 `ScriptedBackend` 约 700 行）；无 hooks/registry/版本戳/telemetry 接口；`server.py:538` 有 `__import__("os")` 临时写法。

**缺口**：改一个工具要动 4 处（schema/if-chain/capabilities 矩阵/权限）；无法在工具执行前后插策略（第四阶段审批页）；没有 run 级版本指纹，基准不可比。

**优化项**
- **HR1（P1）分层拆包**：`agentloop/harness/`：`loop.py`（状态机+预算，见 LP1）、`context.py`（CC1/CC2 构建与裁剪）、`tools.py`（registry+校验）、`policies.py`（角色/预算/预留槽）、`telemetry.py`（metrics 聚合）。`runtime.py` 保留 `AgentLoopRunner` 门面并 re-export，对外 API 与测试不动（第一步纯搬迁，行数下降 ≥60%）。
- **HR2（P1）Tool Registry**：`@tool(name, roles=(), read_only=False, security_critical=False, timeout_s=..., max_output=...)` 装饰器注册；schema 单一来源；`build_tool_schemas` 与 `capabilities.build_tool_catalog` 从 registry 生成（消除手工矩阵漂移）；`_exec_tool` 查表；参数自动按 schema 校验并序列化紧凑 JSON。验收：catalog 测试仍 20 工具（含记忆检索/退役、计划与 wait_subagents）（含 CC4 新增 read_artifact）；新增工具只需一处注册。
- **HR3（P1）Hooks 中间件**：`PreToolUse`（拒绝/要求审批：写 `approval` 事实；对应控制台人类审批页）、`PostToolUse`（统一 envelope+capture，CH1）、`OnFactAdded/OnVerdict`（审计/指标）、`OnAgentStart/End`；hook 只能拒绝或记录，**不能提权**（权限仍在 handler）。验收：单测 hook 拒绝时工具不执行且记事件。
- **HR4（P1）Context builder 纯函数**：`build_agent_messages(agent, graph_view, memory_hits, budget) -> list[dict]` 无 IO；nonce 帧仅边界 wrap；system prompt 常量带 `PROMPT_VERSION`；单测覆盖各角色/截断。
- **HR5（P2）Backend 适配层**：`Backend` 协议：`chat`, `usage` 归一化（含 cached tokens）, `capabilities`（context_window/parallel_tool_calls/prompt_cache）、streaming 可选；OpenAI/Anthropic 差异集中；同一 fixture 的 conformance 测试断言归一化一致；`_estimate_tokens` 上移为共享预算工具（供 CC1）。
- **HR6（P1）版本指纹**：每次 run 记录 `harness_version`, `prompt_sha`, `tool_schema_sha`, `config_sha`, `model`, `backend`（入 runs 表/报告头）；基准对比要求标明差异。验收：报告字段存在、改动 prompt 后 sha 变化。
- **HR7（P2）可观测**：事件类型统一枚举；`/api/runs/{id}/metrics` 聚合（按 role：tokens/steps/耗时/错误/重试；全局：拒绝/截断/回收/obligations 关闭时间）；结构化日志 `run_id/agent_id` 前缀 + 脱敏；可选 OTel exporter 接口（默认 no-op）。
- **HR8（P1）测试基建**：fault-injection backend（超时/429/截断 JSON/重复 id/空响应）；录制-回放 fixture backend；不变量测试：事实必有引用、verdict 必指向候选、obligations 清理单调、events 只追加；`make test` 维持 <30s。
- **HR9（P1）清理遗留**：已完成 —— `ScriptedBackend` 移出运行时到 `tests/scripted_backend.py`（仅测试用），`backends.py` 只剩 `openai`/`anthropic` 真实后端（288 行）；`scripted` 从 CLI/server/projects/RunConfig/前端移除，默认后端统一 `openai`；清 `__import__("os")`。

---

## 9. Benchmark 评估

**现状**：两个微基准（`examples/benchmark-file-boundaries` 1+1、`examples/benchmark-capabilities` 4+4）带 `evaluator/truth.json`；本轮（`docs/BENCHMARK-RESULTS.md`）真模型 5/5 正例命中、0/5 负例误报、约 0.84M tokens；评测脚本 `/tmp/p1_bench.py`/`p1_eval.py` **未入仓**；`report.metrics` 有 tokens/agents/facts/coverage/citation_rejections/wall_time，但没有 precision/recall 字段；无 CI 基准门槛；`benchmarks/spring-ai-alibaba-piolium-reference.yaml` 只是外部参考标签；`examples/benchmark-file-boundaries/README.md` 仍引用已退役的 `linen` 脚本（陈旧的基准说明）。

**优化项**
- **BM1（P0）评测器入仓**：`agentloop/evaluation.py`：`map_candidates(report, truth)` 按引用区间与 truth 行区间重叠（需在 truth 补 `line_range` 或从源文件 derive 已知 case 区间）映射 candidate→case；输出 candidate 级与 case 级矩阵（TP/FP/FN）、per-bucket、out-of-scope 候选列表；排除重复计数并报告 duplicates。CLI：`python -m agentloop score --report report.json --truth truth.json --out eval.json`。单测：用手工 fixture 与本轮两份真实 report 断言 5/5、0/5。
- **BM2（P0）Runner 入仓 + `make bench`**：`python -m agentloop benchmark --suite micro --model ... --out evaluations/YYYY-MM-DD/`：创建临时/指定 runs root、POST 或直跑、收集 report、调用 BM1、打印汇总表；文档写清命令与预算；本轮两轮结果脱敏后落 `evaluations/2026-12-27/`（report.json + eval.json）。修复两份 benchmark README（去掉退役脚本引用，指向新命令）。
- **BM3（P1）口径完整**：指标至少：正例召回（case 级/候选级）、negative-control FP 率、重复候选率、引用行区间与 truth 的 IoU/命中率、`runtime_validated` 率、obligations 关闭率、tokens/confirmed、总 tokens、墙钟、prompt cache 命中、工具错误/重试/截断、按 role tokens。报告与 `docs/BENCHMARK-RESULTS.md` 统一模板。
- **BM4（P1）测试金字塔**：L0 离线单测（每 PR，含 `tests/scripted_backend.py` 测试替身驱动的完整流程断言；运行时不含任何离线/模拟后端）→ L2 真模型微基准（手动/nightly，N≥3 报均值/方差，模型矩阵）→ L3 真实大仓（piolium reference，人工裁决、truth 不交 worker、封存）。
- **BM5（P1）防泄题/盲化**：runner 断言 `snapshot manifest` 不含 `evaluator/truth.json`、不把 truth 目录传给 `target_dir`；goal 保持通用；增加 holdout 集，微基准只作回归不作"能力证明"；prompt/skill 调优后区分 seen vs unseen 分数。
- **BM6（P1）基准扩充**（当前仅 5 正 + 5 负）：补到 ≥12 正 + ≥12 负：文档撒谎型（README 声称有校验但代码没有）、正确实现但容易被误判为漏洞的负例（现有 4 个安全例已属此类，扩展）、符号链接、路径规范化绕过、并发/TOCTOU 变体、编码绕过、prompt-injection 型目标；每个 truth 带行区间与维度标签（已有 dimensions）。
- **BM7（P1）趋势与门槛**：`evaluations/` 历史对比脚本（分数、tokens、墙钟 delta）；PR 门槛：L0/L1 全绿 + BM1 单测绿；发布门槛：微基准负例 FP=0、正例 100%（在 seen 集合上）、无伪造 `runtime_validated`；任何退步必须显式记录。
- **BM8（P1）成本与时间**：每次 benchmark 记录 provider 价格常量（可配）→ 估算费用；单次 token/墙钟上限；超时/停止/预算耗尽的 run 保留计入分母（不剔除坏样本）；报告注明模型版本与时间。
- **BM9（P2）消融框架**：可开关的实验维度（memory on/off、compaction on/off、dedupe on/off、model routing on/off），自动跑对照并输出差值表；用于证明每项优化的真实收益而非体感。

---

## 10. 跨维度工程基础

- **CI 补强**：现有 `.github/workflows/ci.yml` 只有 unittest + docker-sandbox；新增：`node --check`（已含在 `test_console_assets`）、`compileall`、文档一致性测试（动态统计测试数并与 README/AGENTS/ARCHITECTURE 中数字比对，防再次漂移——本轮刚修过一轮 59/70/77 不一致）、benchmark 映射单测；Actions pin SHA。
- **配置与版本**：`RunConfig` 加 `__post_init__` 校验（范围/互斥，如 `max_depth>=1`、reserve < max_agents）；`harness_version` 常量；`pyproject.toml` 版本号；CHANGELOG；`/api/config` 返回配置 digest。
- **运维 Runbook**：陈旧 running run 清理/恢复、孤儿容器清扫、`.runs` 归档与保留期、密钥轮换、端口/反代/TLS 说明、内存/磁盘上限。
- **文档**：`docs/ARCHITECTURE.md` 更新 SEC1 口径与状态机/compaction/memory 章节；新增 `SECURITY.md`（威胁模型：非可信 target 内容、prompt injection、SSRF/redirect、本地回环信任边界、沙箱边界）；`docs/EVALUATION.md` 写评分协议。

---

## 11. 路线图（按依赖排序）

**P0 —— 本周（正确性/安全 + 解除动态验证阻塞），预计 1–2 天**
1. SEC1 `verify_runtime` 引用分类（解锁 `runtime_validated` 正例）
2. SEC2 后端重定向剥离/禁止（已实测泄漏）
3. OR1 复核保留槽位（消除可避免的 residual）
4. LP5 预算/步数触顶状态语义
5. BM1/BM2 评测器 + runner 入仓 + `make bench` + README 修复
6. SEC4 快速项：413、Host 白名单、安全响应头（CSP 需先处理内联脚本）
7. CI 文档一致性测试 + HR6 版本指纹（为基准可比性铺路）

**P1 —— 两周（长程质量与成本的主杠杆）**
- 压缩与上下文：CC1 → CC3 → CC4 → CC5 → CC6
- 协同：MA1 去重、MA2 ContextPack、MA3 冲突仲裁、MA4 读缓存
- 编排/loop：OR2 非阻塞派发、OR3 派发去重、OR5 背压；LP1 状态机、LP2 循环检测、LP3 工具并发、LP4 错误契约、LP6 角色步数、LP7 重试
- 长程：LH1 分层预算、LH3 plan/open_question、LH4 收敛判据、LH5 收尾窗口、LH2 resume
- 架构：HR1 拆包、HR2 registry、HR3 hooks（先 PreToolUse 拒绝 + 审批事件）、HR4 context 纯函数、HR8 测试基建、HR9 清理
- 记忆：MM1 → MM2 → MM3 → MM4（先读后写，写入只由代码派生）
- 评测：BM3 → BM4 → BM5 → BM6 → BM7 → BM8；安全：SEC5/6/7/8/9/10

**P2 —— 季度（规模化与高级能力）**
OR4 角色模型路由、OR6 单 agent 取消、MA5/MA6、CC2 LLM 压缩、LH6 跨 run 续作、MM5/MM6、LP9 回放、HR5 流式/适配层、HR7 遥测、BM9 消融、SEC11 更高隔离（runsc）与外部 oracle。

**关键依赖**：SEC1 → 任何 `runtime_validated` 评测；OR1 → 消除基准 residual；CC1 先于 OR2 大规模并发；HR2 先于 HR3/技能运行时接入；HR6 先于一切基准对比；MM1–MM3 先于 LH6。

---

## 12. 不可破坏的红线（每项优化都要过一遍）

1. `runtime_validated` 只由 `_tool_verify_runtime` 代码写入；`verdict` 只由 verifier / record_verifier 签发；`events` 只追加。
2. `api_key` 仅内存；env key 不跨 origin 附带；新增：不随重定向外发。
3. 沙箱：`pull_policy='never'`、`network='none'`、只读根/快照、非 root、`cap_drop=ALL`、无宿主回退；attestation 不可绕过。
4. 工具覆盖只能改 description + 标量默认值，不能改 key/handler/roles/schema 结构；技能读写 confined。
5. 工具输出对模型一律 nonce 数据帧；`record_step` 保留原始 JSON 给过程视图。
6. 新 fact type 必须进 `FACT_TYPES` 并在 `process_view` 映射（`radial_fact_type` / `STAGE_FACT_TYPES`）。
7. 任何 memory/skill/摘要文本都是 `NOT_EVIDENCE`：不得替代逐字源码引用与 `report_fact`。
8. 预算/触顶/取消必须诚实反映在 status/stop_reason，不得把未完成记成 `completed`。

---

## 13. 验收总则

- 每个优化项必须带一个离线单测或可复现命令；涉及状态的用 fake backend 不耗真 token；涉及真模型的只在微基准跑并记录在 `evaluations/`。
- `make test` 保持 <30s 且 77+N 项全绿（含 `-W error::ResourceWarning`）；`make test-docker` 维持 3/3。
- 每改 `runtime.py` / `gate` / `sandbox` 必跑完整套件；每改前端必过 `node --check` + 无头 Chrome 截图 0 console error（沿用现有方式）。
- 性能类改动必须给出前后数字（tokens、墙钟、重复候选数、单条 tool 消息字节），不靠体感。
