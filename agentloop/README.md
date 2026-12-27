# agentloop 包说明

`agentloop` 是本仓库的**唯一运行时主干**：基于共享语义证据图的无 Dispatcher 递归子代理安全审计运行时（Graph Agent）。纯 Python 标准库实现，运行时零第三方依赖。

完整架构、图模型、门禁与非自证差分沙箱原理请读仓库根目录的：
- [../README.md](../README.md) — 快速开始、命令、API 与限制说明
- [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) — 详细架构与证明边界
- [../PRODUCT.md](../PRODUCT.md) / [../DESIGN.md](../DESIGN.md) — 过程网工作台产品与视觉规范

## 在本目录内直接运行

```bash
cd /path/to/repo/agentloop

# Web 控制台（默认读 PORT 或 8790；绑定 127.0.0.1）
python3 -m agentloop serve --host 127.0.0.1 --port 8790

# 离线 scripted 审计（无需 Key，无需 Docker；示例靶场含 1 个 HMAC 上游未证候选，故诚实输出 completed_with_residuals，退出码 0）
python3 -m agentloop run --backend scripted --delay-ms 0 --format markdown

# 真实 OpenAI 兼容模型（默认 kimi/k3.2-flash + 本机 magpie http://127.0.0.1:3425/v1）
export OPENAI_API_KEY="..."   # 本机 magpie 也可不传，回退内存 Bearer "magpie"
python3 -m agentloop run --backend openai --target /path/to/repo --format markdown

# 离线单元测试（136 项：133 通过 + 3 项真实 Docker 测试默认跳过）
python3 -m unittest discover -s tests

# 真实 Docker 沙箱差分 E2E（需 Docker daemon + 本地 python:3.12-slim-bookworm）
AGENTLOOP_DOCKER_TESTS=1 python3 -m unittest discover -s tests -p 'test_runtime_docker_e2e.py' -v

# 沙箱体检 + 容器内主动隔离探针 / 单文件差分作业演示
python3 -m agentloop sandbox-doctor --probe
python3 -m agentloop verify-sandbox --job examples/sandbox_jobs/sqli_diff.json --artifacts-dir /tmp/al-sbx-art
```

## 模块速查

| 文件 | 职责 |
|---|---|
| `agentloop/graph.py` | append-only SQLite `events`（触发器禁改删）、`nodes`/`edges` 投影、`subgraph()` 有界邻域查询 |
| `agentloop/gates.py` | 纯函数静态门推导 `evaluate_candidate`、复核义务 `review_obligations` |
| `agentloop/runtime.py` | 递归 Agent Loop、工具权限、语义 `links`、`spawn_reviewers` 义务派发、`verify_runtime` 包装、预算取消 |
| `agentloop/sandbox/` | Docker fail-closed 沙箱（attestation 后启动）+ `verify.py`（trace 引用命中 + fixed 非崩溃负对照差分）+ 内容寻址 Artifact |
| `agentloop/backends.py` | `scripted` / `openai` / `anthropic` 模型后端（env Key 跨 origin 不附带，API Key 永不落盘） |
| `agentloop/harness.py` | 运行边界harness：nonce 工具输出数据帧（防伪造边界）+ capture-once 单点截断/artifacts 全文落盘 |
| `agentloop/context.py` | CC1 上下文预算纯函数：估算 token、归档旧 tool 结果为 artifact + 可信占位符、截断/整组丢弃旧轮次（保留 system/mission/最近轮与 tool_call 配对） |
| `agentloop/evaluation.py` | 离线评测器：truth `line_ranges` 映射候选、TP/FP/FN/重复/out-of-scope 统计 + `benchmark` suite runner（`make bench`） |
| `agentloop/report.py` | 报告投影：静态 `confirmed` 与最新一次 `runtime_validated` 分列 |
| `agentloop/process_view.py` | 8 阶段过程网映射与事件流回放帧（不泄露未来裁决） |
| `agentloop/server.py` | 本机 HTTP API、项目管理分组、Origin/Content-Type CSRF 防护、artifact 下载；`/` 控制台外壳、`/workbench` 302 到 `/#/workbench` |
| `agentloop/auth.py` | 可选单管理员登录（`--auth`/`AGENTLOOP_AUTH=1`）：scrypt/PBKDF2 密码、HS256 JWT、setup token、登录限速、注销/改密撤销；Key 文件在 `runs_root/_auth/`，永不对外提供 |
| `agentloop/capabilities.py` | 能力目录：`build_tool_catalog`（从 runtime 派生的 17 工具（含 lead 专属 update_plan/update_question）只读矩阵）+ `CapabilityStore` SQLite overlay（只覆盖 description/标量默认值，新 run 生效，append-only 审计）+ `SkillStore`（`skills/<name>/SKILL.md` confined CRUD） |
| `agentloop/skills/` | 3 个 agentskills 风格参考技能（`codeaudit`、`evidence-gates`、`sandbox-runtime-verification`）；控制台可编辑，运行时 Skill 元工具尚未接入 |
| `agentloop/static/` | `index.html`+`shell.css`+`app.js`+`views/` ARTEX 风格统一控制台（分组侧边栏/全局搜索/运行总览/项目工作台/运行详情六标签含会话记录/候选发现/系统设置/工具目录 `views/tools.js`/技能库 `views/skills.js`）；旧 `workbench.html` 已退役，项目管理+发起审计+径向过程图并入 `views/workbench.js`，`views/radial.js` 直接挂载 `audit-radial.js` 到 `#/workbench` 与运行详情「过程图谱」；`/workbench` 302 到 `/#/workbench` |

历史运行账本保存在本目录 `.runs/`（已加入 `.gitignore`，不要提交）。
