# DESIGN.md — Graph Agent (`agentloop`) 控制台与过程网工作台设计规范

本文件记录唯一前端表面：`/` 控制台（`agentloop/agentloop/static/index.html` + `shell.css` + `app.js` + `views/*.js`，ARTEX 信息架构 + Cairn 绿/纸配色）。旧 `linen` Operate 森林青绿工作台与独立 `workbench.html` 均已退役（原文件仅 git 历史可达）；径向过程图组件 `audit-radial.js` 仍由 `views/radial.js` 原生挂载，下文 §1–§5 的 paper/marker 令牌继续适用于该组件。

## 0. 控制台（ARTEX 风格改版，2026-12-27）
- 布局：分组侧边栏（审计 / 运行时 / 系统，可折叠并记入 localStorage）+ 顶栏（面包屑、全局搜索回车跳候选发现、刷新、账户头像）。
- 令牌：`--bg #f2f5ee`、`--surface #fff`、`--ink #1b2a20`、`--brand #2e6b47`、`--brand-dark #1d4a31`、`--brand-soft #e7f1e4`、`--line #e2e9dc`、`--shadow` 柔和双层阴影；状态/严重度 pill 语义色 ok/warn/bad/info 与 critical/high/medium/low。
- 组件：白卡片 + 统计卡、表格、`.tabs` 胶囊 / `.tabs.line` 下划线标签页、右滑抽屉、模态框（`.modal-backdrop/.modal`，项目/发起审计表单 + 目录浏览）、ARTEX sessions 式运行详情（运行头 chips + 6 tabs；会话记录左代理列表 + 右只读 transcript）、原生径向过程图谱（`views/radial.js` 挂载 `audit-radial.js` 到 `.radial-host`，含事实/代理抽屉，无 iframe）。
- 合并：项目管理 + 发起审计 + 径向过程图谱已并入控制台 `#/workbench`（`views/workbench.js`）；旧独立 `workbench.html` 退役，旧 `/workbench` 302 到控制台路由；运行详情「过程图谱」与工作台共用同一径向组件。
- 能力页面：`#/settings/tools` 工具卡片网格 + 右滑抽屉（description/标量默认覆盖、角色只读、恢复默认、审计表）；`#/settings/skills` 技能列表 + 元信息卡 + 文件树与等宽编辑器 + 新建/编辑/删除模态框。
- 范围：只移植 ARTEX 的信息架构与视觉层次，不引入 Tailwind/Next.js/Node 构建，不 mock 数据；全部视图直接消费现有 HTTP API。

## 1. 径向过程图组件的气质与表面模式（paper/marker 令牌，§1–§5）
- **表面模式**：Operate（证据优先的安全审计过程阅读器）。
- **视觉隐喻**：暖纸画布上的森林绿马克笔手绘图（paper + marker），强调图拓扑、阶段环与子代理卫星，而非 KPI 卡片墙。
- **文案原则**：克制、可扫读；不在界面卡片与路径标签上暴露本机绝对路径（只显示目录名或 `github.com/owner/repo`）；`confirmed`、`runtime_validated`、`SIMULATION` 等关键口径直接标明。

## 2. 色彩令牌（`:root`）
| 令牌 | 色值 | 用途 |
|---|---|---|
| `--paper` | `#e6ebda` | 页面与过程网画布底色 |
| `--paper-card` | `#f4f7ef` | 卡片、按钮、面板表面 |
| `--ink` | `#245c3c` | 主描边、强调色、选中填充、主按钮 |
| `--ink-deep` | `#173f29` | 主标题与核心正文 |
| `--ink-soft` | `#4f715b` | 次级说明、元信息 |
| `--line` | `#b9cdb0` | 细分割线、次级边框、胶囊描边 |
| 顶栏底色 | `#eef3e6` | `.topbar` 表面，底部 `2px solid #245c3c` |

## 3. 字体与控件尺度
- **正文栈**：`"Yuanti SC", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif`（圆体/黑体温润气质）。
- **等宽品牌/编号栈**：`ui-monospace, SFMono-Regular, Menlo, monospace`（用于品牌字标、指标与哈希前缀）。
- **控件**：按钮 `.tbtn` 使用 `1.8px solid #245c3c`、圆角 `8px`、最小高度 `32px`；激活态导航 `.nav-tabs button[aria-pressed="true"]` 为森林绿实心 + `#f2f6ec` 文字；胶囊 `.env-chip` 为 `999px` 圆角。

## 4. 过程网双通道与三来源
- **8 阶段环 + 菱形门**：`candidate_review`（门①）与 `record_review`（门②）使用菱形视觉语法；未发生事实的阶段保持未记录，不伪造点亮。
- **卫星代理层**：外圈挂真实子代理实例，点按打开该代理 Loop 轨迹抽屉（步数、工具调用、输入/结果摘要），溢出的实例由 `+N代理` 计数兜底并可在「代理拓扑」Tab 查看完整树。
- **来源徽章**：`LIVE`（实时账本）、`REPLAY`（事件流折叠回放，按 `seq` 截断，绝不泄露未来裁决）、`SIMULATION · A/B/C`（独立 fixture，仅显式加载，绝不与真实账本混流）。

## 5. 状态与裁决表达一致性
- 候选事实新增 `derived_status`（`unverified / pending_record / confirmed / rejected / needs_validation`）用于抽屉与精确状态展示，同时保留兼容旧 JS 模型的 `status` 字段，避免污染 confirmed/rejected 计数。
- `runtime_verification` 事实映射为 `reproduction` 类型放入 `record_review` 阶段：`runtime_validated=true` 显示绿色 `verified` 边框通道和 `runtime_validated=true` 徽标；未通过显示 `needs_validation` 或沙箱不可用说明，并附 SHA-256 证据产物下载链接。
- 抽屉内**报告口径**与**事实口径**分开：候选的 `runtime_validated` 徽标读取该候选最新一次 `runtime_verification` 事实（与报告 `latest attempt wins` 规则一致），不读静态 `meta`。
