# 能力边界审计基准

微型测试目标（8 个入口），故意保留漏洞，不是可部署服务。

- `target/api.py` 暴露 `case_001`…`case_008`，契约写在 `target/README.md`（`(tenant_id, user_id)` 身份、文档仅对身份私有、目录价服务端所有、并发提款总额不得超过余额），`policy.py` 是正确策略实现，`store.py` 是数据结构。
- 正例（vulnerable）：`case_001` 无任何归属校验、`case_003` 仅比 `user_id` 漏 `tenant_id`、`case_005` 不校验服务端目录价、`case_007` 无锁 TOCTOU 并发提款。
- 负例（安全对照）：`case_002`/`case_004` 走 `policy.may_read`、`case_006` 校验目录价、`case_008` 持 `account.lock`。
- `evaluator/truth.json` 每条 label 带 `line_ranges`（`api.py` 函数行区间）；真值不在 `target/` 内。

```bash
make bench                                   # 需要本地 OpenAI 兼容网关（默认 kimi/k3.2-flash）
PYTHONPATH=agentloop python3 -m agentloop benchmark --targets capabilities --out evaluations/$(date +%F)/micro
PYTHONPATH=agentloop python3 -m agentloop score \
  --report evaluations/2026-12-27/micro/capabilities/report.json \
  --truth examples/benchmark-capabilities/evaluator/truth.json
```

2026-12-27 首轮真实模型基线（`evaluations/2026-12-27/micro/`）：`TP=4/4`、`FP=0/4`、`duplicate=0`、`runtime_validated=0`、600,593 tokens、313.6s；四条 confirmed 分别命中 `case_001` `api.py:7-9`、`case_003` `19-23`、`case_005` `33-37`、`case_007` `51-55`。
