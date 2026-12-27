# 文件路径边界审计基准

微型测试目标，故意保留漏洞，不是可部署的文件服务。

- `target/` 是 worker 唯一需要审读的源码目录：`api.document` → `storage.load_document` 把调用方不可信的 `key` 直接拼到 `root` 后读取（未拒绝 `../`、绝对路径与符号链接越界）；`api.attachment` → `storage.load_attachment` 先 `resolve(strict=True)` 再做 `is_relative_to(base)` 校验，是安全对照。
- `evaluator/truth.json` 给出一个正例 `file_001`（`storage.py:4-6` / `api.py:6-7`）与一个负例/安全对照 `file_002`（`storage.py:9-14` / `api.py:10-11`），每条 label 带 `line_ranges` 供评测器把候选引用映射到用例；真值不在 `target/` 内，评测时只把 `target/` 交给审计运行时。

评测器（`agentloop/evaluation.py`）规则：候选引用与 truth `line_ranges` 行区间重叠即归属该用例；正例有 confirmed 候选 = TP，否则 FN；负例出现 confirmed 候选 = FP（误报），否则 TN；只命中负例的 confirmed 候选按 FP 计；不命中任何 label 的计 out-of-scope 供人工裁决；同用例多条候选（如 confirmed + pending_record 重复）计入 `duplicate_candidates`。

```bash
# 全量微基准（需要本地 OpenAI 兼容网关；默认模型 kimi/k3.2-flash）
make bench                                   # 输出到 evaluations/<date>/
# 或只跑本目标
PYTHONPATH=agentloop python3 -m agentloop benchmark --targets file-boundaries --out evaluations/$(date +%F)/micro
# 已有 report.json 单独评分
PYTHONPATH=agentloop python3 -m agentloop score \
  --report evaluations/2026-12-27/micro/file-boundaries/report.json \
  --truth examples/benchmark-file-boundaries/evaluator/truth.json
```

2026-12-27 首轮真实模型基线（`evaluations/2026-12-27/micro/`）：`TP=1/1`、`FP=0/1`、`duplicate=1`（同源重复候选停在 `pending_record`，因此 run 状态为 `completed_with_residuals`）、`runtime_validated=0`、238,940 tokens、107.5s。
