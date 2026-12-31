/* Shared radial process graph (LinenAuditRadial) bridge + fact/agent drawers for console views. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;

  function enc(s) { return encodeURIComponent(String(s)); }
  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function tagPill(text, cls, tip) { return h("span", { class: "pill " + (cls || ""), title: tip || "", text: text }); }
  var STAGE_ZH = {
    snapshot: "目标快照", recon: "侦察", coverage: "覆盖计划", hunt: "分波狩猎",
    critic: "覆盖复盘", candidate_review: "候选复核", record_review: "记录复核 / 终验", report: "报告",
  };

  function buildPayload(p, extra) {
    extra = extra || {};
    var subs = (p && p.project && p.project.subagents) || [];
    var hubSub = "";
    if (p && p.auditProcess) {
      var rs = p.auditProcess.run_status;
      var tok = subs.reduce(function (a, s) { return a + Number(s.tokens || 0); }, 0);
      hubSub = (U.statusText(rs) || rs || "") + " · " + subs.length + " 代理 · " + (tok / 1000).toFixed(1) + "k 令牌";
    }
    return {
      auditProcess: p ? p.auditProcess : null,
      project: p ? p.project : { facts: [], intents: [], subagents: [] },
      hubSub: hubSub,
      loading: !!extra.loading,
      coverageText: extra.coverageText || "",
      emptyText: extra.emptyText || "",
    };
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
      : (isRtFact ? "运行时验证记录" : (String(f.type || "").indexOf("phase_") === 0 ? "阶段义务节点"
        : (f.type === "final_verification" ? "终验裁决记录"
          : (String(f.type || "").indexOf("finding_") === 0 ? "复核裁决记录" : "审计事实记录"))));
    var m = f.meta || {};
    var pills = h("div", { class: "drawer-meta" },
      pill(f.verdict_label || title, "info"),
      (m.decision === "supported" || f.verdict === "supported") ? tagPill(U.decisionLabel("supported"), "ok", "supported") : null,
      (m.decision === "rejected" || f.verdict === "rejected" || f.verdict === "not_supported") ? tagPill(U.decisionLabel("rejected"), "bad", "rejected") : null,
      (m.decision === "unresolved" || f.verdict === "unresolved" || f.verdict === "needs_validation") ? tagPill(m.gate === "final_review" ? "终验未决" : "待运行时验证", "warn", "unresolved") : null,
      m.gate ? pill(m.gate === "record_review" ? "记录复核门" : (m.gate === "final_review" ? "终验门" : "候选复核门"), "violet") : null
    );
    if (f.type === "candidate_finding") {
      var rtList = allFacts.filter(function (x) { return x.fact_type === "runtime_verification" && x.meta && x.meta.target_fact_id === f.id; });
      var latestRt = rtList.length ? rtList[rtList.length - 1] : null;
      var rv = Boolean(latestRt && latestRt.meta && latestRt.meta.runtime_validated);
      if (rv) pills.appendChild(tagPill("运行时验证通过", "ok", "runtime_validated=true"));
    } else if (isRtFact) {
      var rv2 = Boolean(m.runtime_validated);
      if (rv2) pills.appendChild(tagPill("运行时验证通过", "ok", "runtime_validated=true"));
    }
    var sections = [pills,
      h("div", {}, h("div", { style: "font-weight:700;font-size:14px;margin-bottom:4px", text: f.title || f.display_title || f.id }),
        h("pre", { class: "pre-wrap", text: f.description || "(无描述)" }))
    ];
    sections.push(h("dl", { class: "kv" },
      h("dt", { text: "Fact ID" }), h("dd", { text: f.id }),
      h("dt", { text: "映射类型" }), h("dd", { text: f.type || f.fact_type || "—" }),
      h("dt", { text: "产出角色" }), h("dd", { text: f.author_role || "—" }),
      h("dt", { text: "状态" }), h("dd", { text: (f.derived_status || f.status || "—") + (f.derived_status && f.status && f.derived_status !== f.status ? "（原始 " + f.status + "）" : "") })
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
            text: "[" + (v.meta && v.meta.gate === "record_review" ? "记录复核" : (v.meta && v.meta.gate === "final_review" ? "终验" : "候选复核")) + "] " + (v.title || v.id),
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
            text: "[" + ((rt.meta && rt.meta.runtime_validated) ? "已验证" : "未通过") + "] " + (rt.title || rt.id),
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
      actions.push(h("a", { class: "btn small", href: "#/runs/" + enc(runId) + "?tab=process", text: "运行过程" }));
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
        tagPill(U.roleLabel(a.role), a.role === "lead" ? "violet" : "info", a.role || ""),
        pill(U.statusText(a.state), U.statusCls(a.state)),
        a.stage_id ? pill(STAGE_ZH[a.stage_id] || a.stage_id, "info") : null,
        pill("深度 " + (a.depth || 0), "")
      ),
      h("div", {}, h("div", { style: "font-weight:700;font-size:14px", text: (a.title || a.role || "agent") + " · " + a.id }),
        a.sub ? h("div", { class: "sub", text: a.sub }) : null),
      h("dl", { class: "kv" },
        h("dt", { text: "Agent ID" }), h("dd", { text: a.id }),
        h("dt", { text: "父代理" }), h("dd", { text: a.parent_id || "—" }),
        h("dt", { text: "步骤" }), h("dd", { text: String(a.steps != null ? a.steps : "—") }),
        h("dt", { text: "令牌用量" }), h("dd", { text: Number(a.tokens || 0).toLocaleString("en-US") }),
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
    if (a.mission) sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "任务" }), h("pre", { class: "pre-wrap", text: a.mission })));
    if (a.summary) sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "收尾摘要" }), h("pre", { class: "pre-wrap", text: a.summary })));
    var actions = [
      h("a", { class: "btn small primary", href: "#/runs/" + enc(runId) + "?tab=process&agent=" + enc(a.id), text: "查看会话记录" }),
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
    var state = {
      payload: null, stopped: false, timer: null,
      loading: true, coverageText: opts.coverageText || "", emptyText: opts.emptyText || "",
    };
    var el = h("div", { class: "radial-host" });
    host.replaceChildren(el);
    var ctrl = window.LinenAuditRadial.mount(el, {
      getPayload: function () {
        return buildPayload(state.payload, {
          loading: state.loading,
          coverageText: state.coverageText,
          emptyText: state.emptyText,
        });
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
        state.loading = false;
        ctrl.update(buildPayload(p, { loading: false, coverageText: state.coverageText, emptyText: state.emptyText }));
        if (opts.onPayload) opts.onPayload(p);
      } catch (e) {
        state.loading = false;
        ctrl.update(buildPayload(state.payload, { loading: false, coverageText: state.coverageText, emptyText: state.emptyText }));
        if (opts.onError) opts.onError(e);
      }
      if (!state.stopped) state.timer = setTimeout(refresh, opts.pollMs || 3000);
    }
    refresh();
    return {
      setCoverage: function (text) {
        state.coverageText = text || "";
        ctrl.update(buildPayload(state.payload, { loading: state.loading, coverageText: state.coverageText, emptyText: state.emptyText }));
      },
      setEmpty: function (text) {
        state.emptyText = text || "";
        ctrl.update(buildPayload(state.payload, { loading: state.loading, coverageText: state.coverageText, emptyText: state.emptyText }));
      },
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

/* ---------------------------------------------------------------------------
 * Process graph console page: audit project -> run -> radial process graph (main view)
 * with the stage timeline as helper view. Lives in this file on purpose: the console
 * must not depend on a newly added static route to render the graph page.
 * ----------------------------------------------------------------------- */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;

  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function enc(s) { return encodeURIComponent(String(s)); }

  var STAGE_ROLES = {
    recon: "侦察", coverage: "侦察 / 主控", hunt: "猎查 / 追踪", critic: "复盘",
    candidate_review: "初核", record_review: "终核 / 终验 / 复现", report: "主控",
  };
  var COVERAGE_STATE_LABEL = {
    declared_complete: "声明完成", partial: "部分覆盖", in_progress: "进行中", unknown: "未知",
  };

  /* One coverage source for the whole page: the radial header and the timeline read the same numbers. */
  function coverageSummary(ledger, proc) {
    var lsum = (ledger && ledger.summary) || null;
    if (!lsum) {
      var st = (proc && proc.auditProcess && proc.auditProcess.coverage_state) || "";
      return {
        text: COVERAGE_STATE_LABEL[st] || "未知",
        detail: "覆盖账本未记录（无法给出精读文件数）。",
        known: false,
      };
    }
    var total = Number(lsum.code_files_total || 0);
    var read = Number(lsum.read_files || 0);
    var unread = Number(lsum.unread_files || 0);
    var grepOnly = Number(lsum.grep_only_files || 0);
    var parts = ["已精读 " + read + "/" + total];
    if (unread) parts.push("未读 " + unread);
    if (grepOnly) parts.push("仅检索 " + grepOnly);
    return {
      text: parts.join(" · "),
      detail: lsum.complete
        ? "覆盖账本校验通过，精读范围覆盖全部代码文件。"
        : "覆盖账本记录 " + Number(lsum.gap_count || 0) + " 个缺口（未精读或仅检索）。",
      known: true,
      valid: lsum.valid,
    };
  }

  function hasProcessData(proc) {
    if (!proc) return false;
    var stages = (proc.auditProcess && proc.auditProcess.stages) || [];
    var facts = (proc.project && proc.project.facts) || [];
    var recorded = stages.some(function (s) { return s && s.state && s.state !== "not_recorded"; });
    return recorded || facts.length > 0;
  }

  A.register("graph", {
    title: "过程图谱",
    render: async function (root, params) {
      var state = {
        projects: [],
        projectId: params.project || "",
        runId: params.run || "",
        mode: params.view === "timeline" ? "timeline" : "radial",
        proc: null,
        ledger: null,
        loading: true,
        ctrl: null,
        timelineTimer: null,
      };

      var pageHead = h("div", { class: "page-head" });
      var railHost = h("div", { class: "graph-rail" });
      var mainHost = h("div", { class: "graph-main" });
      root.replaceChildren(pageHead, h("div", { class: "graph-layout" }, railHost, mainHost));

      function projects() { return state.projects || []; }
      function realProjects() { return projects().filter(function (p) { return !p.virtual; }); }
      function currentProject() {
        return projects().filter(function (p) { return p.id === state.projectId; })[0] || null;
      }
      function projectRuns(p) {
        return ((p && p.runs) || []).slice().sort(function (a, b) {
          return Number(b.created_at || 0) - Number(a.created_at || 0);
        });
      }
      function currentRun() {
        var p = currentProject();
        var runs = projectRuns(p);
        return runs.filter(function (r) { return r.run_id === state.runId; })[0] || null;
      }
      function syncUrl() {
        var q = "#/graph";
        if (state.projectId) q += "?project=" + enc(state.projectId);
        if (state.runId) q += (state.projectId ? "&" : "?") + "run=" + enc(state.runId);
        if (state.mode === "timeline") q += (state.projectId || state.runId ? "&" : "?") + "view=timeline";
        try { history.replaceState(null, "", q); } catch (e) { /* deep link is best effort */ }
      }

      function renderHead() {
        var radialBtn = h("button", {
          type: "button", class: "chip " + (state.mode === "radial" ? "active" : ""), text: "径向图谱",
          title: "主视图：中心为项目/运行，环层为阶段 → Agent → 发现",
          onclick: function () { state.mode = "radial"; syncUrl(); renderAll(); },
        });
        var timelineBtn = h("button", {
          type: "button", class: "chip " + (state.mode === "timeline" ? "active" : ""), text: "阶段时间线",
          title: "辅助视图：按八阶段列出事实与任务",
          onclick: function () { state.mode = "timeline"; syncUrl(); renderAll(); },
        });
        pageHead.replaceChildren(
          h("div", { class: "titles" }, h("h2", { text: "过程图谱" })),
          h("div", { class: "page-actions" }, h("div", { class: "chips" }, radialBtn, timelineBtn))
        );
      }

      function renderRail() {
        var list = realProjects();
        var ungrouped = projects().filter(function (p) { return p.virtual; })[0] || null;
        var projItems = list.map(function (p) {
          var st = p.stats || {};
          var active = p.id === state.projectId;
          return h("button", {
            type: "button", class: "rail-item select-card " + (active ? "is-selected" : ""),
            onclick: function () { pickProject(p.id); },
          },
            h("span", { class: "rail-item-name", title: p.title || p.id, text: p.title || p.id }),
            h("span", { class: "rail-item-meta", text: "已确认 " + U.confirmedCount(st) + " · 高危 " + U.highCount(st) })
          );
        });
        if (ungrouped) {
          projItems.push(h("button", {
            type: "button", class: "rail-item select-card " + (ungrouped.id === state.projectId ? "is-selected" : ""),
            onclick: function () { pickProject(ungrouped.id); },
          },
            h("span", { class: "rail-item-name", text: "未分组" }),
            h("span", { class: "rail-item-meta", text: (ungrouped.run_count || 0) + " 次运行" })
          ));
        }
        var runs = projectRuns(currentProject());
        var runItems = runs.map(function (r) {
          var active = r.run_id === state.runId;
          return h("button", {
            type: "button", class: "rail-item select-card " + (active ? "is-selected" : ""),
            onclick: function () { pickRun(r.run_id); },
          },
            h("span", { class: "rail-item-name", text: U.runOptionLabel(r) }),
            h("span", { class: "rail-item-meta", text: (r.fact_count || 0) + " 条事实" })
          );
        });
        railHost.replaceChildren(
          h("div", { class: "panel rail-panel" },
            h("div", { class: "panel-h" }, h("span", { text: "项目" }), h("span", { class: "spacer" }), h("span", { class: "sub", text: list.length + " 个" })),
            h("div", { class: "rail-list" }, projItems.length ? projItems : [h("div", { class: "tbl-empty", text: state.loading ? "正在读取项目…" : "还没有审计项目。" })])
          ),
          h("div", { class: "panel rail-panel" },
            h("div", { class: "panel-h" }, h("span", { text: "运行" }), h("span", { class: "spacer" }), h("span", { class: "sub", text: runs.length ? runs.length + " 次" : "" })),
            h("div", { class: "rail-list" }, runItems.length ? runItems : [h("div", { class: "tbl-empty", text: state.loading ? "正在读取运行…" : "该项目还没有运行记录。" })])
          )
        );
      }

      function pickProject(pid) {
        state.projectId = pid;
        var runs = projectRuns(currentProject());
        state.runId = runs.length ? runs[0].run_id : "";
        state.proc = null;
        state.ledger = null;
        state.loading = true;
        syncUrl();
        renderAll();
      }
      function pickRun(rid) {
        state.runId = rid;
        state.proc = null;
        state.ledger = null;
        state.loading = true;
        syncUrl();
        renderAll();
      }

      function coverageStrip() {
        var cov = coverageSummary(state.ledger, state.proc);
        var run = currentRun();
        var status = run ? (run.status || "") : "";
        return h("div", { class: "graph-meta" },
          h("span", { class: "sub", text: "覆盖" }),
          h("span", { class: "graph-meta-value", title: cov.detail, text: cov.text }),
          h("span", { class: "spacer" }),
          run ? pill(U.statusText(status), U.statusCls(status)) : null,
          state.runId ? h("a", { class: "btn small", href: "#/runs/" + enc(state.runId), text: "运行详情 →" }) : null
        );
      }

      function timelineView(proc) {
        var cc = (proc && proc.auditProcess) || {};
        var stages = cc.stages || [];
        var subs = (proc && proc.project && proc.project.subagents) || [];
        if (!stages.length) {
          return h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "本次运行没有阶段记录" }),
            h("div", { class: "state-desc", text: "事件账本里没有任何阶段状态记录，因此没有可展示的时间线。" })
          );
        }
        var completed = stages.filter(function (s) { return s.state === "recorded" || s.state === "skipped"; }).length;
        var box = h("div", { class: "timeline-wrap" });
        box.appendChild(h("div", { class: "timeline-summary" },
          h("span", { class: "sub", text: "已完成 " + completed + " / " + stages.length + " 阶段" }),
          h("span", { class: "sub", text: "代理 " + subs.length + " 个" })
        ));
        var list = h("div", { class: "v-timeline" });
        stages.forEach(function (stg, idx) {
          var cls = stg.state === "recorded" ? "done" : (stg.state === "running" ? "active" : (stg.state === "skipped" ? "skipped" : "pending"));
          var agents = subs.filter(function (a) { return a.stage_id === stg.id; });
          var fc = (stg.counts && stg.counts.facts != null) ? stg.counts.facts : (stg.fact_ids || []).length;
          var tc = (stg.counts && stg.counts.tasks != null) ? stg.counts.tasks : (stg.intent_ids || []).length;
          list.appendChild(h("div", { class: "vt-item " + cls },
            h("div", { class: "vt-marker", text: String(idx + 1) }),
            h("div", { class: "vt-card" },
              h("div", { class: "vt-head" },
                h("span", { class: "vt-title", text: stg.title || stg.id }),
                h("span", { class: "sub", text: STAGE_ROLES[stg.id] || "" })
              ),
              h("div", { class: "vt-meta" },
                h("span", { text: "事实 " + fc }),
                h("span", { text: "任务 " + tc }),
                h("span", { text: "代理 " + agents.length })
              )
            )
          ));
        });
        box.appendChild(list);
        return box;
      }

      function renderMain() {
        var run = currentRun();
        if (state.loading && !state.proc) {
          mainHost.replaceChildren(h("div", { class: "panel" }, h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "正在读取运行过程…" }),
            h("div", { class: "state-desc", text: "正在拉取事件账本、阶段状态与覆盖账本。" })
          )));
          return;
        }
        if (!state.projectId) {
          mainHost.replaceChildren(h("div", { class: "panel" }, h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "还没有审计项目" }),
            h("div", { class: "state-desc", text: "过程图谱按审计项目组织：先新建项目并发起一次审计，再回到这里查看完整过程。" }),
            h("div", { class: "state-actions" }, h("a", { class: "btn primary", href: "#/workbench?new=1", text: "＋ 新建项目" }))
          )));
          return;
        }
        if (!run) {
          mainHost.replaceChildren(h("div", { class: "panel" }, h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "该项目还没有运行记录" }),
            h("div", { class: "state-desc", text: "运行结束后，这里会显示完整的阶段、代理与发现关系图。" }),
            h("div", { class: "state-actions" }, h("a", { class: "btn primary", href: "#/workbench", text: "打开项目工作台" }))
          )));
          return;
        }
        var body = h("div", { class: "panel-b flush" });
        var panel = h("div", { class: "panel graph-panel" },
          h("div", { class: "panel-h" },
            h("span", { text: state.mode === "radial" ? "径向过程图谱" : "阶段时间线" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: state.mode === "radial" ? "滚轮缩放 · 节点可点开详情" : "辅助视图" })
          ),
          coverageStrip(),
          body
        );
        mainHost.replaceChildren(panel);
        if (state.mode === "radial") {
          var host = h("div", { class: "radial-host graph-radial" });
          body.appendChild(host);
          if (!window.AgentloopRadial) {
            body.replaceChildren(h("div", { class: "empty", text: "径向图组件 audit-radial.js 未加载。" }));
            return;
          }
          state.ctrl = window.AgentloopRadial.mount(host, {
            runId: state.runId,
            pollMs: 5000,
            coverageText: coverageSummary(state.ledger, state.proc).text,
            onPayload: function (p) {
              state.proc = p;
              state.loading = false;
              var cov = coverageSummary(state.ledger, p);
              if (state.ctrl && state.ctrl.setCoverage) state.ctrl.setCoverage(cov.text);
              var empty = hasProcessData(p)
                ? ""
                : "本次运行没有阶段记录或事实（事件账本为空），因此没有可展示的图谱节点。";
              if (state.ctrl && state.ctrl.setEmpty) state.ctrl.setEmpty(empty);
              var strip = panel.querySelector(".graph-meta");
              if (strip) {
                var value = strip.querySelector(".graph-meta-value");
                if (value) { value.textContent = cov.text; value.title = cov.detail; }
              }
              var note = panel.querySelector(".graph-empty-note");
              if (empty && !note) {
                panel.insertBefore(h("div", { class: "graph-empty-note state-box warn" },
                  h("div", { class: "state-title", text: "本次运行没有可展示的过程记录" }),
                  h("div", { class: "state-desc", text: empty })
                ), body);
              } else if (!empty && note) {
                note.remove();
              }
            },
            onError: function () { state.loading = false; },
          });
        } else {
          var tl = h("div", { class: "panel-b timeline-host" });
          body.appendChild(tl);
          tl.replaceChildren(h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "正在读取运行过程…" }),
            h("div", { class: "state-desc", text: "正在拉取事件账本与阶段状态。" })
          ));
          var wanted = state.runId;
          api("/api/runs/" + enc(wanted) + "/process").then(function (p) {
            if (state.runId !== wanted) return;
            state.proc = p;
            state.loading = false;
            var host = mainHost.querySelector(".timeline-host");
            if (host && state.mode === "timeline") host.replaceChildren(timelineView(p));
          }).catch(function (err) {
            var host2 = mainHost.querySelector(".timeline-host");
            if (host2) host2.replaceChildren(h("div", { class: "state-box error" },
              h("div", { class: "state-title", text: "读取运行过程失败" }),
              h("div", { class: "state-desc", text: (err && err.message) || "未知错误" })
            ));
          });
        }
      }

      function renderAll() {
        renderHead();
        renderRail();
        renderMain();
      }

      async function loadCoverage() {
        if (!state.runId) { state.ledger = null; return; }
        try {
          state.ledger = await api("/api/runs/" + enc(state.runId) + "/coverage-ledger");
        } catch (e) {
          state.ledger = null;
        }
      }

      async function loadProjects() {
        var res = await api("/api/projects");
        state.projects = res.projects || [];
        var known = state.projects.some(function (p) { return p.id === state.projectId; });
        if (!known) {
          var pick = null;
          realProjects().forEach(function (p) {
            if (!pick || Number(p.last_run_created_at || 0) > Number(pick.last_run_created_at || 0)) pick = p;
          });
          if (!pick) pick = state.projects[0] || null;
          state.projectId = pick ? pick.id : "";
        }
        var runs = projectRuns(currentProject());
        var runKnown = runs.some(function (r) { return r.run_id === state.runId; });
        if (!runKnown) state.runId = runs.length ? runs[0].run_id : "";
      }

      var onRefresh = function () {
        loadProjects()
          .then(loadCoverage)
          .then(function () { state.loading = false; renderAll(); })
          .catch(function (e) { A.toast("刷新失败：" + ((e && e.message) || e)); });
      };
      window.addEventListener("agentloop:refresh", onRefresh);
      renderAll();              // paint the shell immediately (no blank main area)
      syncUrl();
      await loadProjects();
      await loadCoverage();
      state.loading = false;
      renderAll();
      var timer = setInterval(function () {
        if (document.hidden) return;
        loadProjects().catch(function () { /* keep last render */ });
      }, 6000);
      return function () {
        clearInterval(timer);
        if (state.timelineTimer) clearInterval(state.timelineTimer);
        window.removeEventListener("agentloop:refresh", onRefresh);
        if (state.ctrl) { try { state.ctrl.destroy(); } catch (e) { /* ignore */ } }
      };
    },
  });
})();
