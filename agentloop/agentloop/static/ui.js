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
  };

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
  function pipelineStage(it, human) {
    if (human) return { key: "human", label: "人工复核：" + reviewLabel(human.verdict), cls: human.verdict === "confirmed_issue" ? "ok" : (human.verdict === "false_positive" ? "bad" : (human.verdict === "needs_repro" ? "warn" : "info")) };
    if (it && it.runtime_validated === true) return { key: "runtime", label: "运行时验证通过 · 待人工复核", cls: "ok" };
    var b = bucketMeta(it && it._bucket);
    if (b.key === "rejected") return { key: "rejected", label: "已驳回", cls: "bad" };
    if (b.key === "needs_validation") return { key: "runtime", label: "停在：运行时验证", cls: "warn" };
    if (b.key === "unverified_candidates") return { key: "agent", label: "停在：Agent 确认", cls: "info" };
    if (b.key === "confirmed") return { key: "human", label: "停在：人工复核", cls: "warn" };
    return { key: "candidate", label: b.label, cls: b.cls };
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
    REVIEW_LABEL: REVIEW_LABEL, STATUS_LABEL: STATUS_LABEL,
    fmtTime: fmtTime, fmtShortTime: fmtShortTime, fmtTokens: fmtTokens, fmtDur: fmtDur,
    statusText: statusText, statusCls: statusCls, sevKey: sevKey, sevLabel: sevLabel, sevCls: sevCls,
    bucketMeta: bucketMeta, reviewLabel: reviewLabel, basename: basename, targetName: targetName,
    runLabel: runLabel, pipelineStage: pipelineStage, maskUrl: maskUrl, moreMenu: moreMenu,
  };
})();
