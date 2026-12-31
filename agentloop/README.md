# agentloop 包说明

`agentloop` 是本仓库的 Python 运行时包：基于共享语义证据图的递归子代理安全审计运行时（Graph Agent）。纯 Python 标准库实现，运行时零第三方依赖。

完整架构、图模型、门禁与非自证差分沙箱原理请读仓库根目录的：
- [../README.md](../README.md) — 快速开始、命令、API 与限制说明
- [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) — 详细架构与证明边界
- [../PRODUCT.md](../PRODUCT.md) / [../DESIGN.md](../DESIGN.md) — 控制台产品与视觉规范

## 在本目录内直接运行

```bash
cd /path/to/repo/agentloop

# Web 控制台（默认读 PORT 或 8790；绑定 127.0.0.1）
python3 -m agentloop serve --host 127.0.0.1 --port 8790

# 真实 OpenAI 兼容模型（默认 kimi/k3.2-flash + 本机 magpie http://127.0.0.1:3425/v1）
export OPENAI_API_KEY="..."   # 本机 magpie 也可不传，回退内存 Bearer "magpie"
python3 -m agentloop run --backend openai --target /path/to/repo --format markdown

# 离线单元测试（227 项：224 通过 + 3 项真实 Docker 测试默认跳过）
python3 -m unittest discover -s tests

# 真实 Docker 沙箱差分 E2E（需 Docker daemon + 本地 python:3.12-slim-bookworm）
AGENTLOOP_DOCKER_TESTS=1 python3 -m unittest discover -s tests -p 'test_runtime_docker_e2e.py' -v

# 沙箱体检 + 容器内主动隔离探针 / 单文件差分作业演示
python3 -m agentloop sandbox-doctor --probe
python3 -m agentloop verify-sandbox --job examples/sandbox_jobs/sqli_diff.json --artifacts-dir /tmp/al-sbx-art

# 覆盖账本构建与校验（针对某次运行或已有 coverage_ledger.json）
python3 -m agentloop coverage-ledger --run-id <run_id> --runs-root .runs --json
python3 -m agentloop coverage-ledger --ledger /path/to/coverage_ledger.json
```

## 模块速查

| 文件 | 职责 |
|---|---|
| `agentloop/graph.py` | append-only SQLite `events`（触发器禁改删）、`nodes`/`edges` 投影、`subgraph()` 有界邻域查询、文件访问账本 |
| `agentloop/gates.py` | 纯函数门推导：`evaluate_candidate`、`review_obligations`、`phase_obligations`（侦察/覆盖复盘/独立终验） |
| `agentloop/coverage_ledger.py` | 覆盖账本确定性构建与校验（清单 × 工具访问 × 猎查声明 × 候选引用），错误阻断干净收尾 |
| `agentloop/runtime.py` | 递归 Agent Loop、工具权限、语义 `links`、`spawn_reviewers` 义务派发、`verify_runtime` 包装、预算取消 |
| `agentloop/sandbox/` | Docker fail-closed 沙箱（attestation 后启动）+ `verify.py`（trace 引用命中 + fixed 非崩溃负对照差分）+ 内容寻址 Artifact |
| `agentloop/backends.py` | `openai` / `anthropic` 真实模型后端（env Key 跨 origin 不附带，API Key 永不落盘） |
| `agentloop/harness/` | 运行边界 harness：nonce 工具输出数据帧（防伪造边界）+ capture-once 单点截断/artifacts 全文落盘 |
| `agentloop/context.py` | 上下文预算纯函数：估算 token、归档较早 tool 结果为 artifact + 可信占位符、截断/整组丢弃较早轮次（保留 system/mission/最近轮与 tool_call 配对） |
| `agentloop/compare.py`、`reviews.py` | 跨运行候选启发式对照；人工复核判定独立存储（`.human_reviews.json`，0600） |
| `agentloop/evaluation.py` | 离线评测器：truth `line_ranges` 映射候选、TP/FP/FN/重复/out-of-scope 统计 + `benchmark` suite runner（`make bench`） |
| `agentloop/report.py` | 报告投影：静态 `confirmed` 与最新一次 `runtime_validated` 分列，附覆盖账本与阶段义务状态 |
| `agentloop/process_view.py` | 8 阶段过程投影与事件流回放帧（不泄露未来裁决），含阶段义务节点与技能归因 |
| `agentloop/server.py` | 本机 HTTP API、项目管理分组、Origin/Content-Type CSRF 防护、artifact 下载与控制台静态资源 |
| `agentloop/auth.py` | 可选单管理员登录（`--auth`/`AGENTLOOP_AUTH=1`）：scrypt/PBKDF2 密码、HS256 JWT、setup token、登录限速、注销/改密撤销；Key 文件在 `runs_root/_auth/`，永不对外提供 |
| `agentloop/capabilities.py`、`plugins.py`、`mcp_client.py`、`extensions.py`、`skills_runtime.py` | 能力目录与覆盖、技能渐进披露、MCP 客户端、插件内容哈希信任与扩展运行时 |
| `agentloop/skills/` | 内置技能（`codeaudit`、`evidence-gates`、`role-templates`、`sandbox-runtime-verification`）；控制台可编辑，运行时通过渐进披露接入（`read_skill` / `read_skill_file`） |
| `agentloop/static/` | 统一控制台单页（总览/候选发现/跨运行对照/项目工作台/过程图谱/运行详情/引擎配置/技能库/工具目录/扩展能力） |
| `scripts/seed_demo_console.py` | 在运行目录副本上生成演示项目、人工复核样例与一次失败运行（不动真实 `.runs`） |

运行账本保存在本目录 `.runs/`（已加入 `.gitignore`，不要提交）。
