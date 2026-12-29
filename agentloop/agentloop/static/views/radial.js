/* Shared radial process graph (LinenAuditRadial) bridge + fact/agent drawers for console views. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  function enc(s) { return encodeURIComponent(String(s)); }
  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  var STATUS_LABEL = {
    in_progress: "运行中", running: "运行中", completed: "已完成", completed_with_residuals: "完成·有未决",
    stopped: "已停止", incomplete: "未完成", timeout: "超时", failed: "失败",
  };

  function buildPayload(p) {
    var subs = (p && p.project && p.project.subagents) || [];
    var hubSub = "";
    if (p && p.auditProcess) {
      var rs = p.auditProcess.run_status;
      var tok = subs.reduce(function (a, s) { return a + Number(s.tokens || 0); }, 0);
      hubSub = (STATUS_LABEL[rs] || rs || "") + " · " + subs.length + " 代理 · " + (tok / 1000).toFixed(1) + "k tok";
    }
    return { auditProcess: p ? p.auditProcess : null, project: p ? p.project : { facts: [], intents: [], subagents: [] }, hubSub: hubSub };
  }

  function findFact(payload, id) {
    var facts = (payload && payload.project && payload.project.facts) || [];
    for (var i = 0; i < facts.length; i++) if (facts[i].id === id) return facts[i];
    return null;
  }

  function drawerOpen(title, bodyNodes, extraActions) {
    var d = document.getElementById("drawer");
    if (!d) return;
    var actions = extraActions || [];
    actions.push(h("button", { type: "button", class: "btn small", text: "关闭", onclick: function () { ctx.closeDrawer(); } }));
    d.replaceChildren(
      h("div", { class: "drawer-head" }, h("h3", { text: title }), h("div", { class: "filters" }, actions)),
      h("div", { class: "drawer-body" }, bodyNodes)
    );
    d.hidden = false;
  }

  function openFactDrawer(runId, factId, payload) {
    var f = findFact(payload, factId);
    if (!f) { A.toast("未在当前投影中找到事实 " + factId); return; }
    var allFacts = (payload.project && payload.project.facts) || [];
    var isRtFact = f.fact_type === "runtime_verification" || f.type === "reproduction";
    var title = f.type === "candidate_finding" ? "候选漏洞事实"
      : (isRtFact ? "运行时验证记录" : (String(f.type || "").indexOf("finding_") === 0 ? "复核裁决记录" : "审计事实记录"));
    var m = f.meta || {};
    var pills = h("div", { class: "drawer-meta" },
      pill(f.verdict_label || f.type || "fact", "info"),
      (m.decision === "supported" || f.verdict === "supported") ? pill("supported", "ok") : null,
      (m.decision === "rejected" || f.verdict === "rejected" || f.verdict === "not_supported") ? pill("rejected", "bad") : null,
      (m.decision === "unresolved" || f.verdict === "unresolved" || f.verdict === "needs_validation") ? pill("needs_validation", "warn") : null,
      m.gate ? pill(m.gate === "record_review" ? "记录复核门" : "候选复核门", "violet") : null
    );
    if (f.type === "candidate_finding") {
      var rtList = allFacts.filter(function (x) { return x.fact_type === "runtime_verification" && x.meta && x.meta.target_fact_id === f.id; });
      var latestRt = rtList.length ? rtList[rtList.length - 1] : null;
      var rv = Boolean(latestRt && latestRt.meta && latestRt.meta.runtime_validated);
      if (rv) pills.appendChild(pill("runtime_validated=true", "ok"));
    } else if (isRtFact) {
      var rv2 = Boolean(m.runtime_validated);
      if (rv2) pills.appendChild(pill("runtime_validated=true", "ok"));
    }
    var sections = [pills,
      h("div", {}, h("div", { style: "font-weight:700;font-size:14px;margin-bottom:4px", text: f.title || f.display_title || f.id }),
        h("pre", { class: "pre-wrap", text: f.description || "(无描述)" }))
    ];
    sections.push(h("dl", { class: "kv" },
      h("dt", { text: "Fact ID" }), h("dd", { text: f.id }),
      h("dt", { text: "映射类型" }), h("dd", { text: f.type || f.fact_type || "—" }),
      h("dt", { text: "产出角色" }), h("dd", { text: f.author_role || "—" }),
      h("dt", { text: "状态" }), h("dd", { text: (f.derived_status || f.status || "—") + (f.derived_status && f.status && f.derived_status !== f.status ? " (raw " + f.status + ")" : "") })
    ));
    if (m.target_fact_id && findFact(payload, m.target_fact_id)) {
      var target = findFact(payload, m.target_fact_id);
      sections.push(h("div", { class: "drawer-section" },
        h("h4", { text: "被裁决候选" }),
        h("button", { type: "button", class: "link-btn", text: target.title || target.id, onclick: function () { openFactDrawer(runId, target.id, payload); } })
      ));
    }
    if (f.type === "candidate_finding") {
      var verdicts = allFacts.filter(function (x) { return x.meta && x.meta.target_fact_id === f.id && x.fact_type === "verdict"; });
      if (verdicts.length) {
        var vbox = h("div", { class: "drawer-section" }, h("h4", { text: "关联复核裁决（" + verdicts.length + "）" }));
        verdicts.forEach(function (v) {
          vbox.appendChild(h("div", {}, h("button", {
            type: "button", class: "link-btn",
            text: "[" + (v.meta && v.meta.gate === "record_review" ? "记录复核" : "候选复核") + "] " + (v.title || v.id),
            onclick: function () { openFactDrawer(runId, v.id, payload); },
          })));
        });
        sections.push(vbox);
      }
      var rts = allFacts.filter(function (x) { return x.fact_type === "runtime_verification" && x.meta && x.meta.target_fact_id === f.id; });
      if (rts.length) {
        var rtbox = h("div", { class: "drawer-section" }, h("h4", { text: "运行时验证事实（" + rts.length + "，报告取最新一次）" }));
        rts.slice().reverse().forEach(function (rt) {
          rtbox.appendChild(h("div", {}, h("button", {
            type: "button", class: "link-btn",
            text: "[" + ((rt.meta && rt.meta.runtime_validated) ? "runtime_validated=true" : (rt.meta && rt.meta.verdict)) + "] " + (rt.title || rt.id),
            onclick: function () { openFactDrawer(runId, rt.id, payload); },
          })));
        });
        sections.push(rtbox);
      }
    }
    if (isRtFact && (m.result_artifact || m.job_artifact)) {
      var abox = h("div", { class: "drawer-section" }, h("h4", { text: "沙箱证据产物（SHA-256 内容寻址）" }));
      [["完整结果与证据索引 result.json", m.result_artifact], ["作业定义（PoC 脚本 + 负对照补丁）", m.job_artifact]].forEach(function (pair) {
        if (!pair[1]) return;
        abox.appendChild(h("div", {}, h("a", {
          class: "mono", style: "font-size:11.5px", target: "_blank", rel: "noopener",
          href: "/api/runs/" + enc(runId) + "/artifact/" + enc(pair[1]), text: pair[0] + " → " + String(pair[1]).slice(0, 16) + "…",
        })));
      });
      sections.push(abox);
    }
    var cites = f.citations || [];
    if (cites.length) {
      var cbox = h("div", { class: "drawer-section" }, h("h4", { text: "逐字核验通过的源码引用（" + cites.length + "）" }));
      cites.forEach(function (c) {
        cbox.appendChild(h("div", { style: "margin-bottom:8px" },
          h("div", { class: "mono", style: "font-size:11.5px", text: (c.file || "?") + ":" + (c.line_start != null ? c.line_start : (c.line || "?")) + (c.line_end ? "-" + c.line_end : "") }),
          c.code ? h("pre", { class: "code", text: c.code }) : null
        ));
      });
      sections.push(cbox);
    }
    if (f.author_agent_id) {
      sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "产出子代理" }),
        h("button", { type: "button", class: "link-btn", text: "查看子代理详情与 Loop 轨迹 → (" + f.author_agent_id + ")", onclick: function () { openAgentDrawer(runId, f.author_agent_id, payload); } })));
    }
    var actions = [];
    if (f.type === "candidate_finding") {
      actions.push(h("a", { class: "btn small", href: "#/runs/" + enc(runId) + "?tab=findings", text: "候选发现" }));
      actions.push(h("a", { class: "btn small", href: "#/runs/" + enc(runId) + "?tab=session", text: "会话记录" }));
    }
    drawerOpen(title, sections, actions);
  }

  function openAgentDrawer(runId, agentId, payload) {
    var subs = (payload && payload.project && payload.project.subagents) || [];
    var a = null;
    for (var i = 0; i < subs.length; i++) if (subs[i].id === agentId) { a = subs[i]; break; }
    if (!a) { A.toast("未在当前投影中找到子代理 " + agentId); return; }
    var sections = [
      h("div", { class: "drawer-meta" },
        pill(a.role || "agent", a.role === "lead" ? "violet" : "info"),
        pill(STATUS_LABEL[a.state] || a.state || "—", a.state === "completed" ? "ok" : (a.state === "running" ? "info" : (a.state === "failed" ? "bad" : ""))),
        a.stage_id ? pill("stage " + a.stage_id, "mono") : null,
        pill("depth " + (a.depth || 0), "mono")
      ),
      h("div", {}, h("div", { style: "font-weight:700;font-size:14px", text: (a.title || a.role || "agent") + " · " + a.id }),
        a.sub ? h("div", { class: "sub", text: a.sub }) : null),
      h("dl", { class: "kv" },
        h("dt", { text: "Agent ID" }), h("dd", { text: a.id }),
        h("dt", { text: "父代理" }), h("dd", { text: a.parent_id || "—" }),
        h("dt", { text: "步骤" }), h("dd", { text: String(a.steps != null ? a.steps : "—") }),
        h("dt", { text: "Tokens" }), h("dd", { text: Number(a.tokens || 0).toLocaleString("en-US") }),
        h("dt", { text: "读取文件" }), h("dd", { text: String((a.files_read || []).length) }),
        h("dt", { text: "事实" }), h("dd", { text: String((a.fact_ids || []).length) })
      ),
    ];
    if ((a.files_read || []).length) {
      sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "读取文件清单（" + a.files_read.length + "）" }),
        h("details", { class: "cov-details" }, h("summary", { text: "展开文件列表" }),
          h("ul", { class: "plain-list mono" }, a.files_read.map(function (f) { return h("li", { text: f }); })))));
    }
    if (a.error) sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "错误" }), h("pre", { class: "pre-wrap", style: "color:var(--bad)", text: a.error })));
    if (a.mission) sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "Mission" }), h("pre", { class: "pre-wrap", text: a.mission })));
    if (a.summary) sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "收尾摘要" }), h("pre", { class: "pre-wrap", text: a.summary })));
    var actions = [
      h("a", { class: "btn small primary", href: "#/runs/" + enc(runId) + "?tab=session&agent=" + enc(a.id), text: "查看会话记录" }),
      h("a", { class: "btn small", href: "#/runs/" + enc(runId), text: "运行详情" }),
    ];
    drawerOpen("子代理实例详情", sections, actions);
  }

  function mount(host, opts) {
    opts = opts || {};
    var runId = opts.runId;
    if (!runId) { host.replaceChildren(h("div", { class: "empty", text: "尚未选择运行。" })); return { destroy: function () {} }; }
    if (!window.LinenAuditRadial || typeof window.LinenAuditRadial.mount !== "function") {
      host.replaceChildren(h("div", { class: "empty", text: "径向图组件 audit-radial.js 未加载。" }));
      return { destroy: function () {} };
    }
    var state = { payload: null, stopped: false, timer: null };
    var el = h("div", { class: "radial-host" });
    host.replaceChildren(el);
    var ctrl = window.LinenAuditRadial.mount(el, {
      getPayload: function () {
        return state.payload ? buildPayload(state.payload) : { project: { facts: [], intents: [], subagents: [] }, auditProcess: null };
      },
      replayUrl: function () { return "/api/runs/" + enc(runId) + "/replay"; },
      onOpenFact: function (id) { openFactDrawer(runId, id, state.payload); },
      onInspectAgent: function (id) { openAgentDrawer(runId, id, state.payload); },
    });
    async function refresh() {
      if (state.stopped) return;
      try {
        var p = await api("/api/runs/" + enc(runId) + "/process");
        if (state.stopped) return;
        state.payload = p;
        ctrl.update(buildPayload(p));
        if (opts.onPayload) opts.onPayload(p);
      } catch (e) {
        if (opts.onError) opts.onError(e);
      }
      if (!state.stopped) state.timer = setTimeout(refresh, opts.pollMs || 3000);
    }
    refresh();
    return {
      destroy: function () {
        state.stopped = true;
        if (state.timer) clearTimeout(state.timer);
        try { ctrl.destroy(); } catch (e) { /* ignore */ }
      },
    };
  }

  window.AgentloopRadial = {
    mount: mount, buildPayload: buildPayload,
    openFactDrawer: openFactDrawer, openAgentDrawer: openAgentDrawer,
  };
})();
