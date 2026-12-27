# 文件路径边界审计基准

这是用于验证审计流程的微型测试目标，包含故意保留的漏洞，不是可部署的文件服务。
`target/` 是 worker 唯一需要审读的源码目录：`document` 路径未限制调用者
提供的文件名，`attachment` 路径先规范化路径，再检查它是否位于指定根目录内。
目标契约明确要求存储树由可信操作者管理、审读期间保持稳定。

`evaluator/truth.json` 保存一个路径穿越正例和一个路径约束负例。真值、案例
归属标注、评估结果和配置必须保留在 worker 的目标与工作目录之外，不要把
整个示例目录交给 worker。回归测试使用相同的父目录路径、绝对路径和符号
链接读取探针检验两个入口；测试通过不等于模型已经发现或独立验证了漏洞。

先冻结当前 `linen/src/linen/` 为一个包含 `linen/cli.py` 的包目录，然后运行：

```sh
uv run --project linen python scripts/run_live_audit_acceptance.py \
  --execute --config dispatch.yaml \
  --source examples/benchmark-file-boundaries/target \
  --truth examples/benchmark-file-boundaries/evaluator/truth.json \
  --suite-id file-boundaries-2 --code-snapshot /tmp/frozen-package \
  --output /tmp/linen-file-boundaries --port 9022 \
  --max-runs 24 --wall-seconds 600 --task-seconds 120 --critic-limit 3
```

该命令会实际调用配置的模型，并在创建项目之前登记三次独立运行及固定预算。
输出目录必须尚不存在。保留所有超时、不完整和失败运行，不替换标签或增加
本轮预算。配置文件可能包含凭据，不能提交或公开。只读 CLI 不提供严格的
文件系统隔离；不可信目标需要更强的隔离边界。

收集后，依据真实产物逐项编写 `evaluator/run-N-case-map.json` 和
`run-N-case-assessments.json`，再执行：

```sh
uv run --project linen python scripts/score_live_audit_acceptance.py /tmp/linen-file-boundaries
```

没有充分审查证据的案例应保持未评估，不能因为没有报告漏洞就把负例算作安全。
源代码候选也不能升级成动态确认。评分器会保留并拒绝不完整覆盖；详细规则见
[案例基准说明](../../docs/CASE-BENCHMARK.md)。
