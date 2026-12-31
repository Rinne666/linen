/* Shared console labels/formatters: one vocabulary for severity, pipeline stages and run names. */
(function () {
  "use strict";
  var SEV_LABEL = { critical: "严重", high: "高", medium: "中", low: "低", info: "提示" };
  var SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  var SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  var BUCKETS = {
    confirmed: { key: "confirmed", label: "已确认", full: "已确认（Agent 双门静态，未经人工复核）", cls: "ok" },
    needs_validation: { key: "needs_validation", label: "待运行时验证", full: "待运行时验证（Agent 判定缺运行时证据）", cls: "warn" },
    unverified_candidates: { key: "unverified_candidates", label: "未核验", full: "未核验（未完成独立双门复核）", cls: "info" },
    rejected: { key: "rejected", label: "已驳回", full: "已驳回（Agent 判定误报或防护成立）", cls: "bad" },
    needs_tiebreak: { key: "needs_tiebreak", label: "待仲裁", full: "待仲裁（双门结论冲突）", cls: "warn" },
  };
  var REVIEW_LABEL = {
    confirmed_issue: "确认问题", false_positive: "误报", needs_review: "待复核", needs_repro: "需复现",
  };
  var STATUS_LABEL = {
    running: "运行中", in_progress: "运行中", completed: "已完成", completed_with_residuals: "完成·有余留",
    incomplete: "未完成", stopped: "已停止", cancelled: "已取消", timeout: "超时", failed: "失败",
    error: "错误", pending: "等待", active: "活跃", archived: "已归档", idle: "暂无运行",
    recorded: "已完成", not_recorded: "未记录", skipped: "已跳过",
  };
  var ROLE_LABEL = {
    lead: "主控", recon: "侦察", hunter: "猎查", trace: "追踪",
    verifier: "初核", record_verifier: "终核", final_verifier: "终验", critic: "复盘", reproducer: "复现",
  };
  var GATE_LABEL = {
    candidate_review: "初核门", record_review: "终核门", final_review: "终验门",
    tiebreak: "独立仲裁",
  };
  var PHASE_LABEL = { recon: "侦察", critic: "覆盖复盘", final_verify: "独立终验" };
  var PHASE_STATUS_LABEL = {
    met: "已完成", open: "待完成", pending: "待完成", vacuous: "无需终验", skipped: "无需终验",
  };
  var DECISION_LABEL = {
    supported: "支持", rejected: "驳回", unresolved: "未决",
    not_supported: "不支持", needs_validation: "待运行时验证",
  };
  var AUDIT_KIND_LABEL = { tool: "工具", skill: "技能", mcp: "MCP", plugin: "插件" };
  var AUDIT_ACTION_LABEL = {
    override: "覆盖", reset: "恢复默认", trust: "信任", untrust: "撤销信任", update: "更新覆盖",
    create: "创建", meta: "修改元信息", write_file: "写入文件", delete: "删除", delete_file: "删除文件",
  };
  // English runtime enums are internal vocabulary: translated on the demo path,
  // original token only inside the collapsed "advanced" sections.
  var ENUM_LABEL = {
    agent_json_parse_failed: "Agent JSON 解析失败",
    agent_tool_error: "Agent 工具调用失败",
    agent_step_failed: "Agent 步骤失败",
    server_restart_or_orphaned: "服务重启导致运行中断",
    cancelled_by_user: "用户已取消",
    stopped_by_user: "用户已停止",
    timeout: "执行超时",
    incomplete: "运行未完成",
    resume_exception: "恢复运行异常",
    missing_run: "运行记录缺失",
    invalid_run_id: "运行标识非法",
    not_found: "未找到",
    run_not_found: "运行不存在",
    lead_declared_residual_risk: "主控声明保留余留风险",
    phase_obligations_open: "阶段义务未满足",
    coverage_ledger_invalid: "覆盖账本校验未通过",
    review_obligations_open: "复核义务未清零",
  };
  // Event ledger vocabulary shown to humans; the raw token stays in the tooltip.
  var EVENT_TYPE_LABEL = {
    "run.created": "运行创建",
    "run.finished": "运行结束",
    "agent.spawned": "派发子代理",
    "agent.step": "代理步骤",
    "agent.progress": "代理进展",
    "agent.phase": "阶段推进",
    "agent.checkpoint": "阶段检查点",
    "agent.finished": "代理结束",
    "agent.interrupted": "代理中断",
    "agent.telemetry": "运行度量",
    "fact.added": "写入事实",
    "fact.rejected": "事实被拒",
    "candidate.deduplicated": "候选去重",
    "coverage.ledger": "覆盖账本",
    "injection.resisted": "注入抵抗",
    "memory.recalled": "召回记忆",
    "skill.used": "技能调用",
  };
  var KIND_LABEL = {
    summary: "摘要", tool_exec: "工具执行", tool_turn: "工具轮次",
    finish: "收尾", think: "推理", step: "步骤", message: "对话",
  };
  function kindLabel(k) { return KIND_LABEL[String(k || "")] || String(k || ""); }

  function eventTypeLabel(t) {
    var s = String(t || "");
    return EVENT_TYPE_LABEL[s] || ENUM_LABEL[s] || s;
  }
  // Free text (model prose, summaries) may carry raw enum tokens: translate them in place.
  // Compound tokens first (substring), then single words (word boundary, so "finished" survives).
  var ENUM_COMPOUND = {
    completed_with_residuals: "完成·有余留",
    unverified_candidates: "未核验",
    needs_validation: "待运行时验证",
    needs_tiebreak: "待仲裁",
    not_supported: "不支持",
    tool_exec: "工具执行",
    tool_turn: "工具轮次",
    model_call: "模型调用",
    coverage_ledger: "覆盖账本",
  };
  var FACT_TYPE_LABEL = {
    plan: "审计计划", coverage_gap: "覆盖缺口", coverage_plan: "覆盖计划",
    summary: "审计摘要", note: "记录", open_question: "未决问题",
    candidate: "候选漏洞", architecture_map: "架构图", hypothesis: "假设",
    runtime_verification: "运行时验证", coverage_critic: "覆盖复盘",
    final_verification: "终验裁决", finding_record: "候选复核",
  };
  function factTypeLabel(t) {
    var s = String(t || "");
    return FACT_TYPE_LABEL[s] || s;
  }
  var ENUM_WORD = {
    completed: "已完成",
    incomplete: "未完成",
    running: "运行中",
    stopped: "已停止",
    cancelled: "已取消",
    timeout: "超时",
    failed: "失败",
    supported: "支持",
    rejected: "已驳回",
    unresolved: "未决",
    confirmed: "已确认",
    severity: "严重度",
    confidence: "置信度",
    critical: "严重",
    medium: "中",
    low: "低",
    high: "高",
    done: "已完成",
    summary: "摘要",
    finish: "收尾",
    think: "推理",
  };
  function maskEnums(text) {
    var s = String(text == null ? "" : text);
    Object.keys(ENUM_COMPOUND).forEach(function (k) { s = s.split(k).join(ENUM_COMPOUND[k]); });
    Object.keys(ENUM_WORD).forEach(function (k) {
      s = s.replace(new RegExp("\\b" + k + "\\b", "g"), ENUM_WORD[k]);
    });
    return s;
  }
  // Status definitions: tooltips are attached only at their first site on the overview page.
  var CONFIRMED_TIP = "已确认 = 独立复核通过（Agent 初核与终核双门均判 supported，未经人工复核；独立终验结果另列）";
  var HIGH_SEV_TIP = "高危/严重 = 模型自评严重度";

  function fmtTime(ts) {
    if (!ts) return "—";
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
  }
  function fmtShortTime(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false });
  }
  function fmtTokens(n) {
    n = Number(n || 0);
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
    return String(n);
  }
  function fmtDur(sec) {
    var n = Number(sec);
    if (!isFinite(n) || n <= 0) return "—";
    if (n < 60) return n.toFixed(1) + "s";
    if (n < 3600) return Math.floor(n / 60) + "m " + Math.round(n % 60) + "s";
    return (n / 3600).toFixed(1) + "h";
  }
  function statusText(st) { return STATUS_LABEL[st] || st || "—"; }
  function statusCls(st) {
    if (st === "completed") return "ok";
    if (st === "completed_with_residuals" || st === "stopped" || st === "cancelled" || st === "timeout") return "warn";
    if (st === "incomplete" || st === "failed" || st === "error") return "bad";
    if (st === "running" || st === "in_progress" || st === "active") return "info";
    return "";
  }
  function sevKey(sev) {
    var s = String(sev || "").toLowerCase();
    return SEV_RANK[s] ? s : "info";
  }
  function sevLabel(sev) { return SEV_LABEL[sevKey(sev)]; }
  function sevCls(sev) { return sevKey(sev); }
  function bucketMeta(key) {
    return BUCKETS[key] || { key: key, label: key || "—", full: key || "—", cls: "" };
  }
  function reviewLabel(v) { return REVIEW_LABEL[v] || v || ""; }
  function basename(p) {
    var parts = String(p || "").replace(/\/+$/, "").split("/").filter(Boolean);
    return parts.length ? parts[parts.length - 1] : "";
  }
  function targetName(r) {
    r = r || {};
    var b = basename(r.target_dir || "");
    if (b) return b;
    var goal = String(r.goal || "").trim();
    if (goal) return goal.length > 20 ? goal.slice(0, 20) + "…" : goal;
    return "未命名目标";
  }
  function runLabel(r) {
    r = r || {};
    var when = r.created_at ? fmtShortTime(r.created_at) : "时间未知";
    return when + " · " + targetName(r);
  }
  // Run identity shown to humans: date + time + status, never the raw run id.
  function runOptionLabel(r) {
    r = r || {};
    var when = r.created_at ? fmtShortTime(r.created_at) : "时间未知";
    return when + " · " + statusText(r.status);
  }
  function enumLabel(v) {
    var s = String(v == null ? "" : v);
    if (!s) return "";
    return ENUM_LABEL[s] || s;
  }
  function projectLabel(p) {
    p = p || {};
    return p.title || p.id || "未命名项目";
  }
  // One place that derives the "high severity" count so it is never computed twice.
  function highCount(stats) {
    var sc = (stats || {}).severity_counts || {};
    return Number(sc.critical || 0) + Number(sc.high || 0);
  }
  function candidateCount(stats) {
    return Number((stats || {}).candidates || 0);
  }
  function confirmedCount(stats) {
    return Number((stats || {}).confirmed || 0);
  }
  function pipelineStage(it, human) {
    if (human) return { key: "human", label: reviewLabel(human.verdict), cls: human.verdict === "confirmed_issue" ? "ok" : (human.verdict === "false_positive" ? "bad" : (human.verdict === "needs_repro" ? "warn" : "info")) };
    if (it && it.runtime_validated === true) return { key: "runtime", label: "运行时验证通过", cls: "ok" };
    var b = bucketMeta(it && it._bucket);
    return { key: b.key, label: b.label, cls: b.cls };
  }
  function roleLabel(r) { return ROLE_LABEL[r] || r || "—"; }
  function decisionLabel(d) { return DECISION_LABEL[d] || d || "—"; }
  function gateLabel(g) { return GATE_LABEL[g] || g || "—"; }
  function phaseLabel(p) { return PHASE_LABEL[p] || p || "—"; }
  function phaseStatusLabel(st) { return PHASE_STATUS_LABEL[st] || st || "—"; }
  function auditKindLabel(k) { return AUDIT_KIND_LABEL[k] || k || "—"; }
  function auditActionLabel(a) { return AUDIT_ACTION_LABEL[a] || a || "—"; }
  function sourceLabel(s) {
    var v = String(s || "");
    if (v === "project") return "项目";
    if (v === "file") return "本地文件";
    if (v === "plugin" || v.indexOf("plugin:") === 0) return "插件";
    return v || "—";
  }
  function trustLabel(t) { return t === "full" ? "完全（可写）" : "只读"; }
  function pluginStateLabel(st) {
    var map = { trusted: "已信任", untrusted: "未信任", changed: "内容已变更", invalid: "无效", unknown: "未知" };
    return map[st] || st || "未知";
  }
  function infoMark(tip) {
    var h = window.AgentloopApp.h;
    return h("span", { class: "info-mark", title: tip, "aria-label": tip, text: "ⓘ" });
  }
  function notesFold(items) {
    var A = window.AgentloopApp, h = A.h;
    var list = (items || []).filter(function (x) { return x !== null && x !== undefined && x !== ""; });
    if (!list.length) return null;
    var body = h("div", { class: "note-lines" });
    list.forEach(function (item) {
      if (item && item.nodeType) body.appendChild(item);
      else body.appendChild(h("div", { class: "note-line", text: String(item) }));
    });
    return h("details", { class: "raw-meta note-fold" }, h("summary", { text: "说明" }), body);
  }
  function maskUrl(u) {
    var s = String(u || "");
    if (!s || s === "—") return s || "—";
    try {
      var x = new URL(s);
      var host = x.hostname.length > 4 ? x.hostname.slice(0, 2) + "•••" + x.hostname.slice(-2) : "•••";
      return x.protocol + "//" + host + ":••••" + (x.pathname && x.pathname !== "/" ? "/•••" : "");
    } catch (e) {
      return s.length > 8 ? s.slice(0, 4) + "••••" + s.slice(-2) : "••••";
    }
  }
  function moreMenu(actions) {
    var A = window.AgentloopApp, h = A.h;
    var wrap = h("div", { class: "more-wrap" });
    var menu = h("div", { class: "more-menu", hidden: true, role: "menu" }, actions.map(function (a) {
      return h("button", {
        type: "button", role: "menuitem", class: "more-item" + (a.danger ? " danger" : ""), text: a.label,
        onclick: function (ev) { ev.stopPropagation(); menu.hidden = true; if (a.onClick) a.onClick(ev); },
      });
    }));
    var btn = h("button", {
      type: "button", class: "btn small more-btn", "aria-label": "更多操作", "aria-haspopup": "menu", text: "⋯",
      onclick: function (ev) { ev.stopPropagation(); menu.hidden = !menu.hidden; },
    });
    wrap.addEventListener("click", function (ev) { ev.stopPropagation(); });
    document.addEventListener("click", function () { menu.hidden = true; });
    wrap.append(btn, menu);
    return wrap;
  }

  window.AgentloopUI = {
    SEV_LABEL: SEV_LABEL, SEV_RANK: SEV_RANK, SEV_ORDER: SEV_ORDER, BUCKETS: BUCKETS,
    REVIEW_LABEL: REVIEW_LABEL, STATUS_LABEL: STATUS_LABEL, ROLE_LABEL: ROLE_LABEL,
    CONFIRMED_TIP: CONFIRMED_TIP, HIGH_SEV_TIP: HIGH_SEV_TIP,
    fmtTime: fmtTime, fmtShortTime: fmtShortTime, fmtTokens: fmtTokens, fmtDur: fmtDur,
    statusText: statusText, statusCls: statusCls, sevKey: sevKey, sevLabel: sevLabel, sevCls: sevCls,
    bucketMeta: bucketMeta, reviewLabel: reviewLabel, basename: basename, targetName: targetName,
    runLabel: runLabel, runOptionLabel: runOptionLabel, enumLabel: enumLabel, projectLabel: projectLabel,
    eventTypeLabel: eventTypeLabel, maskEnums: maskEnums, kindLabel: kindLabel,
    factTypeLabel: factTypeLabel,
    highCount: highCount, candidateCount: candidateCount, confirmedCount: confirmedCount,
    pipelineStage: pipelineStage, maskUrl: maskUrl, moreMenu: moreMenu,
    GATE_LABEL: GATE_LABEL, PHASE_LABEL: PHASE_LABEL,
    roleLabel: roleLabel, decisionLabel: decisionLabel, gateLabel: gateLabel,
    phaseLabel: phaseLabel, phaseStatusLabel: phaseStatusLabel, auditKindLabel: auditKindLabel,
    auditActionLabel: auditActionLabel, sourceLabel: sourceLabel, trustLabel: trustLabel,
    pluginStateLabel: pluginStateLabel, infoMark: infoMark, notesFold: notesFold,
  };
})();
