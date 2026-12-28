/* Run detail: ARTEX sessions-style console for one code-audit run (overview/session/findings/graph/events/report). */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  var TABS = [
    { id: "overview", label: "概览" },
    { id: "session", label: "会话记录" },
    { id: "findings", label: "候选发现" },
    { id: "graph", label: "过程图谱" },
    { id: "events", label: "事件" },
    { id: "report", label: "报告" },
  ];
  var STAGE_STATE = { recorded: "已完成", running: "进行中", not_recorded: "未记录", skipped: "跳过" };

  function fmtTime(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
  }
  function fmtClock(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "";
    return new Date(n * 1000).toLocaleTimeString("zh-CN", { hour12: false });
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
  function statusCls(st) {
    if (st === "completed") return "ok";
    if (st === "completed_with_residuals") return "warn";
    if (st === "incomplete" || st === "failed" || st === "error") return "bad";
    if (st === "running" || st === "in_progress") return "info";
    if (st === "stopped" || st === "cancelled" || st === "timeout") return "warn";
    return "";
  }
  function statusText(st) {
    var map = {
      completed: "已完成", completed_with_residuals: "完成·有余留", incomplete: "未完成",
      running: "运行中", in_progress: "运行中", stopped: "已停止", cancelled: "已取消",
      failed: "失败", timeout: "超时", pending: "等待", error: "错误",
    };
    return map[st] || st || "—";
  }
  function pill(text, cls) { return h("span", { class: "pill dot " + (cls || ""), text: text }); }
  function statCard(label, value, cls, note) {
    return h("div", { class: "stat-card" },
      h("div", { class: "stat-label", text: label }),
      h("div", { class: "stat-value " + (cls || ""), text: String(value) }),
      note ? h("div", { class: "stat-note", text: note }) : null
    );
  }
  function kvList(pairs) {
    var dl = h("dl", { class: "kv" });
    pairs.forEach(function (p) {
      dl.appendChild(h("dt", { text: p[0] }));
      dl.appendChild(h("dd", { text: p[1] == null || p[1] === "" ? "—" : String(p[1]) }));
    });
    return dl;
  }
  function summarizeArgs(name, rawArgs) {
    var a = {};
    try { a = typeof rawArgs === "string" ? JSON.parse(rawArgs) : (rawArgs || {}); } catch (e) { return String(rawArgs || "").slice(0, 90); }
    var parts = [];
    if (a.file) parts.push(a.file + (a.start_line != null ? ":" + a.start_line + "-" + (a.end_line != null ? a.end_line : a.start_line) : ""));
    if (a.pattern) parts.push("/" + String(a.pattern).slice(0, 40) + "/");
    if (a.fact_type) parts.push("fact_type=" + a.fact_type);
    if (a.title) parts.push(String(a.title).slice(0, 46));
    if (a.role) parts.push("role=" + a.role);
    if (a.mission) parts.push(String(a.mission).slice(0, 52));
    if (a.decision) parts.push("decision=" + a.decision);
    if (a.target_fact_id) parts.push("target=" + a.target_fact_id);
    if (Array.isArray(a.tasks)) parts.push("tasks=" + a.tasks.length);
    if (a.only_unverified != null) parts.push("only_unverified=" + a.only_unverified);
    if (!parts.length) {
      parts = Object.keys(a).slice(0, 3).map(function (k) { return k + "=" + String(a[k]).slice(0, 26); });
    }
    var s = parts.join(" · ") || "{}";
    return s.length > 112 ? s.slice(0, 110) + "…" : s;
  }
  function summarizeEvent(ev) {
    var p = ev.payload || {};
    if (ev.type === "agent.step") {
      var calls = (p.tool_calls || []).map(function (c) { return c.name; }).join(",");
      return (p.kind || "step") + (p.step_no != null ? " #" + p.step_no : "") + (calls ? " · " + calls : "") + (p.text ? " · " + String(p.text).slice(0, 90) : "");
    }
    if (ev.type === "agent.spawned") return (p.node && p.node.role ? p.node.role : "agent") + " · " + String((p.node && (p.node.mission || p.node.label)) || "").slice(0, 90);
    if (ev.type === "agent.finished") return String(p.agent_id || "") + " · " + statusText(p.state) + " · " + String(p.summary || "").slice(0, 70);
    if (ev.type === "fact.added") return [p.fact_type || "", p.title || ""].filter(Boolean).join(" · ").slice(0, 110) || JSON.stringify(p).slice(0, 110);
    if (ev.type === "fact.rejected") return String(p.reason || p.detail || JSON.stringify(p)).slice(0, 110);
    var s = "";
    try { s = JSON.stringify(p); } catch (e) { s = String(p); }
    return s.length > 140 ? s.slice(0, 140) + "…" : s;
  }

  async function loadAllEvents(runId) {
    var out = [];
    var since = 0;
    for (var i = 0; i < 40; i++) {
      var r = await api("/api/runs/" + encodeURIComponent(runId) + "/events?since_seq=" + since + "&limit=800");
      var evs = r.events || [];
      if (!evs.length) break;
      out = out.concat(evs);
      since = evs[evs.length - 1].seq;
      if (!r.has_more) break;
      if (out.length >= 8000) break;
    }
    return out;
  }

  function renderTranscript(host, agent, events) {
    host.replaceChildren();
    var steps = events.filter(function (ev) {
      return ev.type === "agent.step" && ev.payload && ev.payload.agent_id === agent.id;
    });
    var finished = events.filter(function (ev) {
      return ev.type === "agent.finished" && ev.payload && ev.payload.agent_id === agent.id;
    });
    if (!steps.length) {
      host.appendChild(h("div", { class: "transcript-empty", text: "该代理没有可显示的步骤事件（可能仍在启动或未产生工具调用）。" }));
    }
    steps.forEach(function (ev) {
      var p = ev.payload || {};
      var meta = h("div", { class: "msg-meta" },
        h("span", { class: "step", text: "STEP " + (p.step_no != null ? "#" + p.step_no : "?") }),
        h("span", { text: p.kind || "step" }),
        h("span", { text: fmtClock(ev.created_at) }),
        h("span", { class: "mono muted", text: "seq " + ev.seq })
      );
      var bubbleChildren = [];
      if (p.text) bubbleChildren.push(h("div", { text: String(p.text) }));
      if (p.error) bubbleChildren.push(h("div", { style: "color:var(--bad)", text: String(p.error) }));
      (p.tool_calls || []).forEach(function (c) {
        bubbleChildren.push(h("span", { class: "tool-call" }, h("span", { text: "∇ " + c.name }), h("span", { class: "muted", text: summarizeArgs(c.name, c.arguments) })));
      });
      if (!bubbleChildren.length) bubbleChildren.push(h("div", { class: "muted", text: "(空步骤)" }));
      host.appendChild(h("div", { class: "msg left" }, meta, h("div", { class: "msg-bubble" }, bubbleChildren)));
      (p.results || []).forEach(function (res) {
        var preview = res.preview == null ? "" : String(res.preview);
        host.appendChild(h("div", { class: "msg left" },
          h("div", { class: "tool-result" }, h("b", { text: "↳ " + (res.name || "tool") + " 结果" }), "\n" + preview)
        ));
      });
    });
    var summaryText = (finished[0] && finished[0].payload && finished[0].payload.summary) || agent.summary || "";
    if (finished.length || summaryText) {
      host.appendChild(h("div", {
        class: "session-summary",
        style: "margin:6px 0 0",
      }, h("h4", { text: "代理收尾摘要 · " + statusText((finished[0] && finished[0].payload && finished[0].payload.state) || agent.state) }),
        h("pre", { class: "pre-wrap", text: summaryText || "(无摘要)" })));
    }
  }

  A.register("run", {
    title: "运行详情",
    render: async function (root, params) {
      var runId = params.runId;
      var tab = TABS.some(function (t) { return t.id === params.tab; }) ? params.tab : "overview";
      var state = {
        runId: runId, tab: tab,
        base: null, events: null, report: null, reportLoaded: false,
        selectedAgentId: params.agent || null,
        cleanups: [],
        pollTimer: null,
      };

      var heroHost = h("div");
      var tabsHost = h("div");
      var contentHost = h("div");
      root.replaceChildren(heroHost, tabsHost, contentHost);

      function runStatus() {
        if (!state.base) return "";
        var run = state.base.graph && state.base.graph.run;
        return (state.base.process && state.base.process.auditProcess && state.base.process.auditProcess.run_status) ||
          (run && run.status) || (state.report && state.report.status) || "";
      }
      function goalText() {
        if (state.base) {
          var p = state.base.process && state.base.process.project;
          if (p && p.project && p.project.goal) return p.project.goal;
          var r = state.base.graph && state.base.graph.run;
          if (r && r.goal) return r.goal;
        }
        return state.report && state.report.goal || "";
      }
      function backendText() {
        var r = state.base && state.base.graph && state.base.graph.run;
        if (r) return [r.backend, r.model].filter(Boolean).join(" · ");
        if (state.report) return [state.report.backend, state.report.model].filter(Boolean).join(" · ");
        return "";
      }

      function renderHero() {
        var st = runStatus();
        var goal = goalText();
        var created = state.base && state.base.graph && state.base.graph.run && state.base.graph.run.created_at;
        var running = st === "running" || st === "in_progress";
        var actions = [
          h("a", { class: "btn small", href: "#/workbench?run=" + encodeURIComponent(runId) + "&tab=graph", text: "项目工作台" }),
          h("a", { class: "btn small", href: "/api/runs/" + encodeURIComponent(runId) + "/report", target: "_blank", rel: "noopener", text: "报告 JSON" }),
        ];
        if (running) {
          var stopBtn = h("button", {
            type: "button", class: "btn small danger", text: "停止运行",
            onclick: async function () {
              stopBtn.disabled = true;
              try {
                await api("/api/runs/" + encodeURIComponent(runId) + "/stop", { method: "POST", body: {} });
                A.toast("已发送停止信号（沿子代理树传播）");
                await reloadAll();
              } catch (e) { A.toast("停止失败：" + ((e && e.message) || e)); stopBtn.disabled = false; }
            },
          });
          actions.unshift(stopBtn);
        }
        heroHost.replaceChildren(h("div", { class: "run-hero" },
          h("a", { class: "btn small back-btn", href: "#/runs", title: "返回运行总览", text: "←" }),
          h("div", { class: "titles" },
            h("h2", { text: runId }),
            goal ? h("div", { class: "goal", text: goal }) : null,
            h("div", { class: "chips-row" },
              pill(statusText(st || "未知"), statusCls(st)),
              backendText() ? h("span", { class: "pill mono", text: backendText() }) : null,
              created ? h("span", { class: "pill", text: "创建 " + fmtTime(created) }) : null,
              state.base && state.base.graph && state.base.graph.counts ? h("span", { class: "pill", text: state.base.graph.counts.agents + " 代理 · " + state.base.graph.counts.facts + " 事实" }) : null
            )
          ),
          h("div", { class: "page-actions" }, actions)
        ));
      }

      function renderTabs() {
        tabsHost.replaceChildren(h("div", { class: "tabs line", role: "tablist" }, TABS.map(function (t) {
          return h("a", {
            class: "tab " + (t.id === tab ? "active" : ""),
            href: "#/runs/" + encodeURIComponent(runId) + "?tab=" + t.id,
            role: "tab", "aria-selected": t.id === tab ? "true" : "false",
            text: t.label,
          });
        })));
      }

      async function ensureBase() {
        if (state.base) return state.base;
        var r = await Promise.allSettled([
          api("/api/runs/" + encodeURIComponent(runId) + "/process"),
          api("/api/runs/" + encodeURIComponent(runId) + "/graph?since_seq=0"),
          api("/api/runs/" + encodeURIComponent(runId) + "/report"),
        ]);
        var process = r[0].status === "fulfilled" ? r[0].value : null;
        var graph = r[1].status === "fulfilled" ? r[1].value : null;
        var report = r[2].status === "fulfilled" ? r[2].value : null;
        if (!process && !graph && !report) {
          throw new Error("运行 " + runId + " 不存在或尚未就绪");
        }
        state.base = { process: process, graph: graph };
        if (report) { state.report = report; state.reportLoaded = true; }
        return state.base;
      }
      async function ensureEvents() {
        if (state.events) return state.events;
        state.events = await loadAllEvents(runId);
        return state.events;
      }
      async function ensureReport() {
        if (state.reportLoaded) return state.report;
        state.reportLoaded = true;
        try { state.report = await api("/api/runs/" + encodeURIComponent(runId) + "/report"); }
        catch (e) { if (e.status !== 404) throw e; state.report = null; }
        return state.report;
      }

      function tabOverview() {
        var b = state.base, proc = b.process, graph = b.graph, report = state.report;
        var metrics = (report && report.metrics) || {};
        var cc = (proc && proc.auditProcess) || {};
        var agents = graph ? (graph.nodes || []).filter(function (n) { return n.kind === "agent"; }) : [];
        var stages = cc.stages || [];
        var facts = cc.facts || [];
        var counts = (graph && graph.counts) || {};
        var candCounts = metrics.candidate_counts || {};
        var confirmed = candCounts.confirmed != null ? candCounts.confirmed : (counts.verdicts != null ? "—" : 0);
        var tokens = (metrics.tokens && metrics.tokens.total) || agents.reduce(function (acc, a) { return acc + Number((a.tokens || {}).total || 0); }, 0);
        var toolCalls = agents.reduce(function (acc, a) { return acc + Number(a.tool_calls || 0); }, 0);
        var steps = agents.reduce(function (acc, a) { return acc + Number(a.steps_used || 0); }, 0);
        var host = h("div");
        host.appendChild(h("section", { class: "stat-row" },
          statCard("状态", statusText(runStatus()), statusCls(runStatus())),
          statCard("代理", agents.length, "", "Lead + 子代理"),
          statCard("步骤 / 工具调用", steps + " / " + toolCalls),
          statCard("Tokens", fmtTokens(tokens), "mono", ((metrics.tokens && metrics.tokens.prompt) || 0) ? ("in " + fmtTokens(metrics.tokens.prompt) + " · out " + fmtTokens(metrics.tokens.completion)) : ""),
          statCard("耗时", fmtDur(metrics.wall_time_seconds), "", "覆盖率 " + ((metrics.coverage && metrics.coverage.coverage_pct != null) ? metrics.coverage.coverage_pct + "%" : "—")),
          statCard("已确认", confirmed, confirmed ? "ok" : "", "候选桶共 " + (candCounts.confirmed != null ? (candCounts.confirmed + (candCounts.needs_validation || 0) + (candCounts.unverified || 0) + (candCounts.rejected || 0)) : "—") + " 条")
        ));
        var stagesPanel = h("div", { class: "panel" },
          h("div", { class: "panel-h" }, h("span", { text: "八阶段过程" }), h("span", { class: "sub", text: stages.length + " stages" }), h("span", { class: "spacer" }),
            h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=graph", text: "打开过程图谱" })),
          h("div", { class: "panel-b" },
            stages.length ? h("div", { class: "stage-grid" }, stages.map(function (stg, idx) {
              var cls = stg.state === "recorded" ? "done" : (stg.state === "running" ? "active" : "");
              var fc = (stg.counts && stg.counts.facts != null) ? stg.counts.facts : (stg.fact_ids || []).length;
              return h("div", { class: "stage-card " + cls },
                h("div", { class: "s-idx", text: "0" + (idx + 1) }),
                h("div", { class: "s-title", text: stg.title || stg.id }),
                h("div", { class: "s-meta", text: statusText(stg.state) + " · 事实 " + fc + ((stg.intent_ids || []).length ? " · 任务 " + stg.intent_ids.length : "") })
              );
            })) : h("div", { class: "empty", text: "尚未记录阶段状态" })
          )
        );
        var infoPanel = h("div", { class: "panel" },
          h("div", { class: "panel-h" }, h("span", { text: "运行信息" })),
          h("div", { class: "panel-b" }, kvList([
            ["目标", goalText() || "—"],
            ["后端 / 模型", backendText() || "—"],
            ["创建时间", fmtTime(graph && graph.run && graph.run.created_at)],
            ["结束时间", fmtTime(graph && graph.run && graph.run.finished_at)],
            ["覆盖文件", ((metrics.coverage && metrics.coverage.files_read) != null ? metrics.coverage.files_read + " / " + (metrics.coverage.files_total || "?") : "—")],
            ["覆盖率", ((metrics.coverage && metrics.coverage.coverage_pct != null) ? metrics.coverage.coverage_pct + "%" : "—")],
            ["假设空间", metrics.assumption_space_exhaustiveness || "—"],
            ["Lead 摘要", (report && report.lead_summary) || "—"],
          ]))
        );
        host.appendChild(h("div", { class: "split" }, stagesPanel, infoPanel));
        if (report && report.findings) {
          var total = 0;
          var links = [];
          Object.keys(report.findings).forEach(function (k) {
            var n = (report.findings[k] || []).length;
            total += n;
            if (n) links.push(h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=findings", text: k + " " + n }));
          });
          host.appendChild(h("div", { class: "panel" },
            h("div", { class: "panel-h" }, h("span", { text: "候选与报告" }), h("span", { class: "sub", text: total + " 条候选" }), h("span", { class: "spacer" }),
              h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=report", text: "查看报告 Markdown" })),
            h("div", { class: "panel-b" }, h("div", { class: "filters" }, links.length ? links : h("span", { class: "sub", text: "报告尚未生成候选（运行中或未完成）。" })))
          ));
        }
        return host;
      }

      async function tabSession() {
        await ensureBase();
        var events = await ensureEvents();
        var nodes = (state.base.graph && state.base.graph.nodes) || [];
        var agents = nodes.filter(function (n) { return n.kind === "agent"; }).slice().sort(function (a, b) {
          if ((a.role === "lead") !== (b.role === "lead")) return a.role === "lead" ? -1 : 1;
          if ((a.depth || 0) !== (b.depth || 0)) return (a.depth || 0) - (b.depth || 0);
          return (a.seq || 0) - (b.seq || 0);
        });
        if (!agents.length) return h("div", { class: "panel" }, h("div", { class: "empty", text: "没有代理记录。" }));
        var byId = {};
        agents.forEach(function (a) { byId[a.id] = a; });
        var lead = agents.filter(function (a) { return a.role === "lead"; })[0] || agents[0];
        if (!state.selectedAgentId || !byId[state.selectedAgentId]) state.selectedAgentId = lead.id;

        var transcript = h("div", { class: "transcript" });
        var head = h("div", { class: "session-head" });
        var agentsList = h("div", { class: "session-agents" });

        function paint() {
          var agent = byId[state.selectedAgentId];
          agentsList.replaceChildren.apply(agentsList, agents.map(function (a) {
            var st = a.state || "";
            var tok = (a.tokens && a.tokens.total) || 0;
            return h("button", {
              type: "button", class: "agent-item " + (a.id === state.selectedAgentId ? "active" : ""),
              onclick: function () { state.selectedAgentId = a.id; paint(); },
            },
              h("span", { class: "agent-dot " + st, title: statusText(st) }),
              h("span", { class: "agent-item-body" },
                h("div", { class: "agent-item-title", text: a.label || (a.role + " · " + a.id) }),
                h("div", { class: "agent-item-sub" },
                  h("span", { class: "agent-role-tag", text: a.role || "agent" }),
                  h("span", { text: statusText(st) }),
                  h("span", { text: "步 " + (a.steps_used != null ? a.steps_used : "—") }),
                  h("span", { text: fmtTokens(tok) })
                )
              )
            );
          }));
          var tok = (agent.tokens && agent.tokens.total) || 0;
          head.replaceChildren(
            h("span", { class: "who", text: agent.label || (agent.role + " · " + agent.id) }),
            pill(agent.role || "agent", agent.role === "lead" ? "violet" : ""),
            pill(statusText(agent.state), statusClassOf(agent.state)),
            h("span", { class: "meta", text: "步 " + (agent.steps_used != null ? agent.steps_used : "—") + " · 工具 " + (agent.tool_calls != null ? agent.tool_calls : "—") + " · " + fmtTokens(tok) + " tok · 深度 " + (agent.depth || 0) }),
            h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=events", text: "原始事件" })
          );
          renderTranscript(transcript, agent, events);
        }
        function statusClassOf(st) { return statusCls(st); }

        var layout = h("div", { class: "session-layout" },
          h("aside", { class: "session-side" },
            h("div", { class: "session-side-head" }, h("h3", { text: "会话代理" }), h("span", { class: "spacer" }), h("span", { class: "sub", text: agents.length + " agents" })),
            agentsList
          ),
          h("section", { class: "session-main" },
            head, transcript,
            h("div", { class: "panel-foot", text: "只读会话账本：步骤来自 append-only 事件图（agent.step / agent.finished），非聊天输入框。" })
          )
        );
        paint();
        return layout;
      }

      async function tabFindings() {
        var host = h("div");
        if (!window.AgentloopFindings) { host.appendChild(h("div", { class: "panel" }, h("div", { class: "empty", text: "发现面板未加载。" }))); return host; }
        var cleanup = await window.AgentloopFindings.mount(host, { runId: runId, embedded: true, ctx: ctx, query: "" });
        if (typeof cleanup === "function") state.cleanups.push(cleanup);
        return host;
      }

      function tabGraph() {
        var mountHost = h("div");
        var host = h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "径向过程图谱" }),
            h("span", { class: "sub", text: "点击节点/代理查看证据抽屉；支持实时与事件账本回放" }),
            h("span", { class: "spacer" }),
            h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=session", text: "会话记录" }),
            h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=findings", text: "候选发现" }),
            h("a", { class: "btn small", href: "#/workbench?run=" + encodeURIComponent(runId) + "&tab=graph", text: "工作台全屏" })
          ),
          h("div", { class: "panel-b" }, mountHost)
        );
        if (!window.AgentloopRadial) { mountHost.appendChild(h("div", { class: "empty", text: "径向图组件未加载。" })); return host; }
        var ctl = window.AgentloopRadial.mount(mountHost, { runId: runId, pollMs: 3000 });
        state.cleanups.push(function () { ctl.destroy(); });
        return host;
      }

      async function tabEvents() {
        var events = await ensureEvents();
        var typeCounts = {};
        events.forEach(function (ev) { typeCounts[ev.type] = (typeCounts[ev.type] || 0) + 1; });
        var currentType = "";
        var host = h("div");
        var sel = h("select", { "aria-label": "事件类型" });
        var rows = [];
        var tableHost = h("div", { class: "panel-b flush" });
        var countEl = h("span", { class: "sub" });
        function paint() {
          var list = events.filter(function (ev) { return !currentType || ev.type === currentType; }).slice().reverse().slice(0, 250);
          countEl.textContent = "显示 " + list.length + " / " + events.length + " 条（最新在前）";
          if (!list.length) { tableHost.replaceChildren(h("div", { class: "tbl-empty", text: "没有事件。" })); return; }
          tableHost.replaceChildren(h("div", { class: "tbl-wrap" },
            h("table", { class: "tbl" },
              h("thead", {}, h("tr", {}, h("th", { text: "seq" }), h("th", { text: "类型" }), h("th", { text: "时间" }), h("th", { text: "代理" }), h("th", { text: "摘要" }))),
              h("tbody", {}, list.map(function (ev) {
                var p = ev.payload || {};
                return h("tr", {},
                  h("td", { class: "mono", text: String(ev.seq) }),
                  h("td", {}, h("span", { class: "pill mono", text: ev.type })),
                  h("td", { class: "muted", style: "white-space:nowrap", text: fmtTime(ev.created_at) }),
                  h("td", { class: "mono muted", text: p.agent_id || (p.node && p.node.id) || "—" }),
                  h("td", { class: "cell-clamp", text: summarizeEvent(ev) })
                );
              }))
            )
          ));
        }
        sel.replaceChildren.apply(sel, [h("option", { value: "", text: "全部类型 " + events.length })].concat(
          Object.keys(typeCounts).sort().map(function (t) { return h("option", { value: t, text: t + " " + typeCounts[t] }); })
        ));
        sel.addEventListener("change", function () { currentType = sel.value; paint(); });
        host.appendChild(h("div", { class: "panel" },
          h("div", { class: "panel-h" }, h("span", { text: "原始事件账本" }), h("span", { class: "sub", text: "append-only · 触发器禁改删" }), h("span", { class: "spacer" }), countEl),
          h("div", { class: "panel-b" }, h("div", { class: "filters" }, sel)),
          tableHost
        ));
        paint();
        return host;
      }

      async function tabReport() {
        var report = await ensureReport();
        if (!report) return h("div", { class: "panel" }, h("div", { class: "empty", text: "报告尚未生成（运行中或未完成）。" }));
        var buckets = report.findings || {};
        var counts = {};
        Object.keys(buckets).forEach(function (k) { counts[k] = (buckets[k] || []).length; });
        var md = report.markdown || "";
        var dlBtn = h("button", {
          type: "button", class: "btn small", text: "下载 Markdown",
          onclick: function () {
            var blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
            var url = URL.createObjectURL(blob);
            var a = document.createElement("a");
            a.href = url; a.download = runId + "-report.md";
            document.body.appendChild(a); a.click(); a.remove();
            setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
          },
        });
        return h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "审计报告" }),
            h("span", { class: "sub", text: Object.keys(counts).map(function (k) { return k + " " + counts[k]; }).join(" · ") || "" }),
            h("span", { class: "spacer" }),
            h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=findings", text: "候选发现" }),
            dlBtn
          ),
          h("div", { class: "panel-b" },
            h("pre", { class: "pre-wrap", style: "max-height:72vh;overflow:auto", text: md || JSON.stringify(report, null, 2) })
          )
        );
      }

      async function renderTab() {
        // run per-tab cleanups (e.g. findings listener) before switching
        state.cleanups.forEach(function (fn) { try { fn(); } catch (e) { /* ignore */ } });
        state.cleanups = [];
        contentHost.replaceChildren(h("div", { class: "panel" }, h("div", { class: "empty", text: "加载中…" })));
        await ensureBase();
        state.report = state.report || null;
        renderHero();
        renderTabs();
        var node;
        if (tab === "overview") node = tabOverview();
        else if (tab === "session") node = await tabSession();
        else if (tab === "findings") node = await tabFindings();
        else if (tab === "graph") node = tabGraph();
        else if (tab === "events") node = await tabEvents();
        else if (tab === "report") node = await tabReport();
        else node = tabOverview();
        contentHost.replaceChildren(node);
        ctx.setMeta("运行 " + runId);
        schedulePoll();
      }

      function schedulePoll() {
        if (state.pollTimer) clearTimeout(state.pollTimer);
        state.pollTimer = null;
        var st = runStatus();
        if ((st === "running" || st === "in_progress") && !document.hidden) {
          state.pollTimer = setTimeout(function () {
            if (state.tab === "findings" || state.tab === "graph") { schedulePoll(); return; }
            state.base = null; state.events = null;
            renderTab().catch(function () { schedulePoll(); });
          }, 4000);
        }
      }

      async function reloadAll() {
        state.base = null; state.events = null; state.reportLoaded = false; state.report = null;
        await renderTab();
      }

      var onRefresh = function () { reloadAll().catch(function (e) { A.toast("刷新失败：" + ((e && e.message) || e)); }); };
      window.addEventListener("agentloop:refresh", onRefresh);

      await renderTab();
      return function () {
        window.removeEventListener("agentloop:refresh", onRefresh);
        if (state.pollTimer) clearTimeout(state.pollTimer);
        state.cleanups.forEach(function (fn) { try { fn(); } catch (e) { /* ignore */ } });
      };
    },
  });
})();
