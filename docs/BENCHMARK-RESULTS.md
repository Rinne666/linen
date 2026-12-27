# Benchmark Results — 真实模型微基准（2026-12-27）

口径：`agentloop` 单主干在提交 `1c4c0bc`（P0 文档/端口对齐）上，通过控制台同款 HTTP API 发起真实模型审计，模型 `kimi/k3.2-flash`（本机 magpie 网关 `http://127.0.0.1:3425/v1`，OpenAI 兼容后端，API key 仅内存/未落盘）。两个微基准目标来自 `examples/`，真值来自各自 `evaluator/truth.json`。

## 结果总览

| 目标 | 运行 | 状态 | 正例命中 | 安全负例误报 | 双门 confirmed | runtime_validated | Tokens | 墙钟 |
|---|---|---|---|---|---|---|---|---|
| `benchmark-file-boundaries` | `run_232049_8f391b` | `completed_with_residuals` | 1/1 (`file_001`) | 0/1 (`file_002`) | 1（+1 条同源重复 unverified） | 0 | 238,940（prompt 218,302 / completion 20,638） | 107.5s |
| `benchmark-capabilities` | `run_232239_e5b20a` | `completed` | 4/4 (`case_001/003/005/007`) | 0/4 (`case_002/004/006/008`) | 4 | 0 | 600,593（prompt 519,147 / completion 81,446） | 313.6s |
| **合计** | 2 runs | 1 completed + 1 with_residuals | **5/5** | **0/5** | 5 | **0** | **839,533** | ~421s |

说明：微基准样本极小（5 正例 + 5 负例），只用来验证流水线在真实模型下能跑通并给出可核对数字，不代表统计意义的能力结论。`confirmed` 是双门静态结论，`runtime_validated` 是另一条轴。

## 逐目标细节

### benchmark-file-boundaries
- 配置：`max_depth=2, max_agents=8, max_steps_lead=18, max_steps_subagent=12, timeout_seconds=600, max_runtime_verifications=2, max_tokens_total=1500000`。
- 指标：8 agents（lead 1 / recon 1 / hunter 3 / verifier 2 / record_verifier 1）、14 facts、覆盖率 3/3（100%）、citation_rejections=1。
- `file_001` confirmed 候选引用 `api.py:6-7` + `storage.py:4-6`（`load_document` 未做根目录/符号链接校验），命中真值行区间。
- 残余：另有一条同源重复候选（同一 `load_document` 缺陷）通过初核 `supported` 但未完成终核，停在 `unverified_candidates`（raw `pending_record`），因此整体 `completed_with_residuals` / `stop_reason=lead_declared_residual_risk`。不是对 `file_002` 的误报。

### benchmark-capabilities
- 配置：`max_depth=3, max_agents=16, max_steps_lead=24, max_steps_subagent=14, timeout_seconds=900, max_runtime_verifications=4, max_tokens_total=3000000`。
- 指标：16 agents（lead 1 / recon 1 / hunter 3 / verifier 4 / record_verifier 4 / critic 1 / reproducer 2）、27 facts、覆盖率 4/4（100%）、citation_rejections=3。
- 四条 confirmed 与真值行区间精确对齐：
  - `case_001` → `api.py:7-9`（CWE-862，缺归属/租户校验）
  - `case_003` → `api.py:19-23`（CWE-863，仅比 `user_id` 漏 `tenant_id`）
  - `case_005` → `api.py:33-37`（CWE-840/841，未校验服务端目录价）
  - `case_007` → `api.py:51-55`（CWE-367，未持 `account.lock` 的 TOCTOU）
- 四个安全负例 `case_002/004/006/008` 未被任何 confirmed 候选引用，也未产生误报候选。

## 发现的问题（P1 实测）

1. **`verify_runtime` 被非 Python 引用卡死（v1 可用性缺口）**：capabilities 的 2 个 `reproducer` 都确实调用了 `verify_runtime`，但都被前置校验直接拒绝（`budget_charged=false`，未开容器）：
   `sandbox_input_invalid: 引用文件 'README.md' 不是 Python 文件；v1 trace 差分仅支持 Python 目标`。
   真实模型审计的候选会同时引用 `README.md`/契约等文档来证明边界，而 `sandbox/verify.py` 要求候选**全部**引用都是 `.py`，导致有文档引用的 Python 目标完全无法进入动态验证。本次两轮 `runtime_validated=0`、`runtime_verifications.attempts_by_verdict={}`。失败是 fail-closed、没有伪造通过，但能力等于不可用。
   建议修法（需拍板，因为改动已声明的红线口径）：把候选引用分两类——可执行代码引用（`.py`）与文档/契约引用（非 `.py`）；要求至少一条 `.py` 引用，trace 必须命中**每一条 `.py` 引用区间**，非代码引用继续走逐字核验但不参与 trace、不阻塞。对应修改 `docs/ARCHITECTURE.md` 第 1 条前置校验与红线措辞。
2. **同源重复候选**：file-boundaries 出现两条几乎相同的候选（一条 confirmed、一条 `pending_record` 残留）。系统如实报 `completed_with_residuals`，但候选去重/合并仍缺（lead 可自行去重，当前未强制）。
3. **可观测性小缺口**：预检失败（`sandbox_input_invalid`、`budget_charged=false`）没有计入报告的 `runtime_verifications` 指标，事后看指标像"从未尝试过"，只能翻事件流才知道 reproducer 调过工具。
4. **无 `runtime_validated` 正例**：两个微基准都没有拿到动态验证通过样本；真实模型差分验证闭环（PoC 编写 → trace 命中 → 修复负对照）目前只有 `make test-docker` 的确定性用例覆盖，真实模型侧仍待验证。

## 复现方式

```bash
# 1) 起控制台（真实模型运行要写进它的 .runs 才能在界面看到）
cd /path/to/repo/agentloop
env -u PYTHONPATH python3 -m agentloop serve --host 127.0.0.1 --port 8790

# 2) POST /api/runs（openai 后端，model=kimi/k3.2-flash，省略 api_key 走本机 magpie）
#    target_dir 指向 examples/benchmark-file-boundaries/target 或 examples/benchmark-capabilities/target
#    config 如本文档逐目标配置；脚本可参考本轮 /tmp/p1_bench.py（一次性验证脚本，未入仓）

# 3) 核对：GET /api/runs/{id}/report 的 findings 分桶与 citation 行号；对照 evaluator/truth.json
```

真实模型会话/发现页面截图验证（无头 Chrome，6 个页面均 0 console error）：`/tmp/p1-caps-{overview,session,findings,graph,report}.png`、`/tmp/p1-fileb-findings.png`。


## 续：评测器入仓（同日晚）

`agentloop/evaluation.py` + CLI 已固化上述手工评分逻辑（BM1/BM2）：

- `python -m agentloop score --report <report.json> --truth <truth.json> [--out eval.json]`：按候选引用行区间与 truth `line_ranges` 重叠映射用例，输出 candidate 级与 case 级 TP/FP/FN/TN、`duplicate_candidates`、out-of-scope 候选与 tokens。
- `python -m agentloop benchmark --suite agentloop/benchmarks/micro.json --out evaluations/<date>`（或 `make bench`）：用真实 runner 跑整套微基准并落盘 `report.json`/`eval.json`/`summary.json`。
- 本轮两份真实 report 已收录 `evaluations/2026-12-27/micro/{capabilities,file-boundaries}/`，评测结果：capabilities `TP=4/4 FP=0/4 dup=0`；file-boundaries `TP=1/1 FP=0/1 dup=1`（与手工结论一致，并把那条 `pending_record` 重复显式计为 duplicate）；`runtime_validated=0`。
- 两份 `evaluator/truth.json` 已补 `line_ranges`；`tests/test_evaluation.py` 覆盖映射规则、重复/out-of-scope、CLI score 与真实报告回归。

## 修复后真实模型复跑（2026-12-27 晚，P0/P1 落地验证）

同一 `benchmark-capabilities` 目标、同一套配置（`max_agents=16` 等，见 `agentloop/benchmarks/micro.json`）、同一模型 `kimi/k3.2-flash`，在 P0/P1 修复后连续复跑三次（每次一个新 run，结果分别在 `evaluations/2026-12-27/post-p0|post-p1|post-p1b/`）：

| 轮次 | run_id | 状态 | TP | FP | duplicate | confirmed | runtime_validated | tokens | 墙钟 |
|---|---|---|---|---|---|---|---|---|---|
| P0 后首跑（`post-p0`） | `run_capabilities_235008_e73766` | `completed_with_residuals` | 4/4 | 0/4 | 2 | 5 | 0 | 652,454 | 187.4s |
| P1 后复跑（`post-p1`） | `run_capabilities_235405_7dbc80` | `completed_with_residuals` | 4/4 | 0/4 | 2 | 5 | 0 | 807,537 | 272.8s |
| 去重增强后复跑（`post-p1b`） | `run_capabilities_235932_cc6fc6` | **`completed`** | 4/4 | 0/4 | **1** | 5 | **1** | 579,035 | 263.8s |

### 这三轮验证/暴露了什么

1. **SEC1（`verify_runtime` 引用分类）在真实模型上生效**：`post-p1b` 的 `reproducer` 对 `case_001` 候选执行了两轮动态验证（前一轮 `not_reproduced`，后一轮 `validated`），最终 `runtime_verification` 事实 `f_635b2b29f6a94a48`（`not_reproduced`）与 `f_5bcbb6a11ccf5d87`（`validated`）按 latest-wins 生效，报告该候选 `runtime_validated=true`，`trace_citations` 仅含 `api.py:7-9`，`doc_citations` 含 `README.md:7-9`（文档引用已正确排除出 trace 且不再阻塞）。这是本项目第一次由真实模型拿到 `runtime_validated=true`，`status=completed`。
2. **评测器误报修正**：`post-p0` 初次评分显示 `FPcases=2/4`，排查发现是评测器把「候选引用安全对照实现作为对照证据」误算成负例 FP（如 `case_005` 候选同时引用 `api.py:40-45` 的 `case_006` 正确实现作对比）。已修：负例 FP 只统计**主落点**在安全对照（不匹配任何正例）的 confirmed 候选，对照引用记入 `cross_referenced_fact_ids` 并新增单测。三轮重评后 `FP=0/4`。
3. **MA1 去重按真实失败模式迭代**：`post-p0` 残余 2 处重复（跨语言中文/英文标题、相邻 CWE 标签）；`post-p1` 仍 3 处（同一候选同时命中 case_005/006 被重复计数 + 跨语言 + 主引用相同但补充引用不同）；据此补了三条规则：覆盖率 ≥0.85 直接归并、CWE 不兼容但标题二元组 Jaccard ≥0.25 归并、覆盖率 ≥0.65 且标题相似归并、第一引用位点（主引用）相同且 CWE 兼容归并；并把 evaluator 的 duplicate 计数改为按去重后的候选 id 集合计数（避免一个候选多标签重复计数）。`post-p1b` 从 3 降到 1（剩余 `case_007` 两条标题高度相似但引用范围错位 0.667，该阈值已随后调为 0.65 + 标题相似，下一轮复跑可归并）。
4. **仍存在的真实行为波动**：三次复跑中 `max_agents=16` 会被复核子代理吃满，导致某轮 `reproducer`/`critic` 没被派发（`post-p0`/`post-p1` 无 reproducer，`runtime_validated=0`）；`post-p1b` 因重复候选减少、复核代理从 11 降到 10，才腾出槽位给 reproducer 并拿到动态验证。说明 OR1 保留槽位只保护非复核角色不吃掉复核槽，**复核角色自身（尤其重复候选引发的额外复核）仍可能耗尽全部槽位**——这是后续应做的「复核配额/每候选复核次数上限 + 候选去重前置」改进点。
