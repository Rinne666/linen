# ARTEX → agentloop 移植契约

口径：源 = `ARTEX`（AGPL-3.0，参考只读副本 `/tmp/artex-read`），目标 = 本仓库 `agentloop`（AGPL-3.0，纯 Python stdlib）。
不引入 Go/Node/PostgreSQL 运行时；只移植机制与信息架构。

## 层映射

| ARTEX | agentloop 落点 | 状态 |
|---|---|---|
| `agent/data_envelope.go` nonce 工具输出边界 | `harness.py: wrap_untrusted_output / unwrap_untrusted_output / nonce_instruction`，`runtime.py` 工具回填处 | Phase 1 已落 |
| `agent/capture.go` CaptureOnce 单点截断 | `harness.py: capture_once`，全文落 `run_dir/artifacts`（复用 `/api/runs/{id}/artifact/{sha256}`） | Phase 1 已落 |
| `agent/compaction.go` 上下文压缩 | `agentloop/context.py` 确定性预算裁剪已落（CC1：旧 tool 结果归档替换/旧文本截断/整组丢弃，最近轮与 system/mission 不可动）；LLM 摘要压缩（CC2）待做 | 部分已落 |
| 空转轮检测 / wall-clock 收尾 / retry | `runtime.py` 已有 deadline + 2 次 API 重试 + 步数耗尽强制收尾 | 已完成 |
| `server/auth.go` 单管理员 + JWT + 限速 | `agentloop/auth.py`（scrypt/PBKDF2 + HS256 JWT + setup token + 每 IP 5 次/60s 限速 + 注销/改密撤销），`server.py` 全 `/api/*` 门禁，`AGENTLOOP_AUTH=1`/`--auth` 才开 | Phase 2 已落 |
| `web/src/app/(main)` 侧边栏 IA | 静态 vanilla SPA：`static/index.html` + `shell.css` + `app.js` + `views/{auth,overview,run,findings,settings,radial,workbench}.js`；旧独立工作台页 `workbench.html` 已退役，其项目管理/发起审计/径向过程图谱并入控制台 `#/workbench`（`radial.js` 直接挂载 `LinenAuditRadial`，事实/代理抽屉复用 `#drawer`）；旧 `/workbench[?run=|?project=]` 302 到控制台对应路由 | Phase 3 已落（ARTEX 风格改版 + 工作台合并） |
| ARTEX screenshots UI 框架（分组侧边栏 / 顶栏搜索 / 统计卡 / 发现表 / sessions 双栏会话） | 保留 Cairn 绿+纸配色令牌重写 `shell.css`：分组侧边栏（可折叠）、顶栏全局搜索+刷新+账户、`views/run.js` 运行详情（概览/会话记录/候选发现/原生径向过程图谱/事件/报告，ARTEX session 式左代理列表+右只读 transcript，真实数据来自 graph/process/events/report） | Phase 3 已落 |
| 管理只读视图（agents/settings） | `GET /api/agents` 暴露 `ROLE_DESCRIPTIONS`/`SPAWNABLE_ROLES`/`SYSTEM_BASE`（只读，不学 ARTEX DB 覆盖工具可见性） | Phase 3 已落 |
| ARTEX `tools` 目录 + `server_mgmt.go` ToolResolve | `capabilities.py build_tool_catalog()` 从 `runtime.build_tool_schemas` 派生 20 工具（含记忆检索/退役、计划与 wait_subagents）矩阵（只读 key/handler/roles/结构）；`CapabilityStore` SQLite overlay 只允许覆盖模型可见 description 与标量参数 description/default，`apply_tool_overrides` 在 `runtime.py` 装配时应用（新 run 生效）；`GET/PUT/POST reset /api/tools[...]` + audit | 已落（1+2） |
| ARTEX skills 文件系统库 | `agentloop/skills/<name>/SKILL.md`（agentskills 风格 frontmatter）+ `SkillStore`（名字/路径 confined、拒绝 `..`/绝对路径/symlink、SKILL.md 不可单删、512KiB 上限）；`GET/POST/PUT/DELETE /api/skills[...]` 文件树/编辑/元信息/删除；种子技能 `codeaudit`、`evidence-gates`、`sandbox-runtime-verification`；**运行时不加载 Skill 元工具**（当前为参考方法库，无 usage/missing 统计、无调用引擎、无 MCP） | 已落（1+2） |
| ARTEX MCP 层（mcp_servers/mcphttp/skill-gated deferred） | **不移植**（离线源码审计无需外部 MCP；stdio 起宿主机进程/HTTP 出网与 Cairn 沙箱边界冲突）；`mcps` 字段仅在技能 frontmatter 中声明展示 | — |
| `companies` / `tasks` / `goals` | 映射到 `projects` / `runs` / 事件图 | 已有语义 |
| traffic / intercept proxy / OOB / Ghidra / JEPA / ScopeSentry / notify | 不移植（与源码审计模型无关） | — |

## 红线（任何 Phase 不得突破）

- `runtime_validated` 只由 `_tool_verify_runtime` 写入；`verdict` 只由 verifier / record_verifier 签发；`events` 只追加。
- `api_key` 只内存；不引入 ARTEX 的 DB 密封密钥列。
- 工具输出对模型一律走 nonce 数据帧；`record_step` 保留原始 JSON 供过程视图解析。
- 沙箱 `pull_policy='never'`、`network='none'`、只读快照等不可放松。

## 验收

- `make test`（共 227 项：224 过 + 3 Docker 跳过；含 `tests/test_harness.py`、`tests/test_auth.py`、`tests/test_console_assets.py`、`tests/test_evaluation.py`、`tests/test_http_hardening.py`、`tests/test_harness_fingerprint.py`、`tests/test_docs_consistency.py`、`tests/test_backend_redirect.py`、`tests/test_context_and_loop_p1.py`、`tests/test_ops_p1.py`、`tests/test_context_collab_p1.py`、`tests/test_extensions.py`、`tests/test_console_audit_p1.py`、`tests/test_coverage_ledger.py`）。
- 改 `runtime.py` 后必跑 `make test`。
- 工具覆盖红线：`key`/handler/角色矩阵/schema 结构(required/type/属性) 只来自 `runtime.build_tool_schemas`，overlay 只改 description 与标量 `default`；任何权限/裁决/双门路径（`report_fact`/`verify_runtime`/`finish`/`spawn_*`）仍由 handler 强制。
- 技能库红线：仅 `skills/<name>/...` 白名单 confined 读写，无 symlink/遍历逃逸；每次工具覆盖/重置、技能创建/写文件/元信息/删除写 append-only `_settings/capabilities.sqlite3` audit。

## 前端改版（ARTEX Screenshots 风格）

- 只搬信息架构与视觉层次（分组侧边栏、白卡片+柔和阴影、彩色状态/严重度 pill、统计卡、表格式发现视图、sessions 双栏会话），配色沿用 Cairn 的绿/纸色令牌；不引入 Tailwind/Next.js/Node 构建。
- 全部数据来自真实 API，无 mock：`/api/runs`、`/api/projects`、`/api/runs/{id}/{process,graph,events,report,findings-buckets}`、`/api/agents` 只读角色、`/api/config`、`/api/sandbox/doctor`、`/api/auth/*`、`/api/tools`、`/api/skills[...]`、`/api/capabilities/audit`；工作台与运行详情「过程图谱」直接用 `views/radial.js` 挂载原生径向图，无 iframe。
- 作用域取舍：不移植无人值守渗透任务队列/流量拦截/资产同步等 ARTEX 专页；保留代码审计需要的 运行总览 / 项目工作台（项目 CRUD + 目录浏览 + 发起审计/停止 + 原生径向过程图谱 + 节点证据抽屉）/ 运行详情（6 tabs，图谱标签页原生径向图、无 iframe）/ 候选发现（筛选+分组+CSV+抽屉）/ 系统设置（含工具目录、技能库）。旧 `workbench.html` 已退役，仅 git 历史可达（`123615f`），无运行时引用。
- 浏览器实测：无头 Chrome 渲染 `/`、`/#/findings`、`/#/runs/<id>?tab={overview,session,findings,graph,events,report}`、`/#/settings/*` 截图通过且无 console 错误（无头验证脚本为一次性，不随仓库提交）。

## Phase 2/3 安全契约

- 默认关闭认证；开启后公开面只有 `/api/health`、`/api/auth/status|init|login` 与登录页静态资源。
- `jwt.key`/`auth.sqlite3`/`setup-token.txt` 位于 `runs_root/_auth/`（0600，白名单静态路由不可达）；setup token 初始化成功后删除。
- 会话 Cookie：`HttpOnly; SameSite=Strict; Path=/`，写请求仍过既有 Origin/Content-Type CSRF 门禁； logout 与改密即时失效（jti 撤销表 + `password_version`）。
- `/workbench` 在已初始化且未登录时 302 到 `/#/login`；已登录或无认证时 302 到 `/#/workbench`（`?run=` → `/#/runs/<id>?tab=graph`，`?project=` → `/#/workbench?project=<id>&tab=graph`）；`/` 始终可加载登录外壳。
