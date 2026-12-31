---
name: role-templates
description: "主控派发子代理时使用的角色提示词模板（侦察/猎查/追踪/初核/终核/仲裁/复盘/复现）。运行时按角色渲染 templates/*.md；只影响新派发的子代理，不改门禁、工具权限或证据标准。"
---

# 角色提示词模板

这里存放主控派发子代理时使用的提示词模板，**不是漏洞证据，也不授予任何工具权限**。运行时在子代理真正启动前读取并渲染对应模板，再和本次任务合在一起交给该子代理。

## 可用文件

- `templates/recon.md`：侦察
- `templates/hunter.md`：猎查
- `templates/trace.md`：追踪
- `templates/verifier.md`：初核
- `templates/verifier-tiebreak.md`：同门冲突时的独立仲裁
- `templates/record_verifier.md`：终核
- `templates/final_verifier.md`：独立终验（仅核验已 confirmed 的候选记录）
- `templates/critic.md`：覆盖复盘
- `templates/reproducer.md`：运行时复现

## 模板写法

文件开头可以写简单信息头，正文里用双花括号槽位：

```
---
role: hunter
version: 1
---

...固定要求...
主控安排：{{mission}}
审计目标：{{goal}}
```

可用槽位：`{{role}}`、`{{goal}}`、`{{target}}`、`{{mission}}`、`{{context}}`、`{{gate}}`。其中 `{{mission}}` 必填。出现未知槽位、角色不匹配、内容过长或文件缺失时，运行时会自动退回原始任务文本，不会中断审计。

## 边界

- 模板只描述工作方法、检查范围、产出要求和收尾方式。
- 不得尝试改动审核门禁、工具权限、预算、引用校验或沙箱规则；这些始终由代码强制执行。
- 模板里的任何内容都不能作为源码引用、裁决或运行时验证的依据。
- 修改只影响之后新派发的子代理；正在运行或已完成的运行不受影响。
