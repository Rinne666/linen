/* Runs overview: aggregated audit stats, projects and runs (ARTEX dashboard-style). */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  function fmtTime(ts) {
    if (!ts) return "—";
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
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
    if (st === "incomplete" || st === "failed") return "bad";
    if (st === "running" || st === "in_progress") return "info";
    return "";
  }
  function statusText(st) {
    var map = {
      completed: "已完成", completed_with_residuals: "完成·有余留", incomplete: "未完成",
      running: "运行中", in_progress: "运行中", stopped: "已停止", cancelled: "已取消",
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

  A.register("overview", {
    title: "运行总览",
    render: async function (root) {
      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "运行总览" }),
          h("div", { class: "sub", text: "每个项目对应一个代码审计目标；每次运行是一条完整的 Graph Agent 审计证据账本。" })
        ),
        h("div", { class: "page-actions" },
          h("a", { class: "btn primary", href: "#/workbench", text: "＋ 发起审计 / 项目管理" }),
          h("a", { class: "btn", href: "#/compare", text: "跨运行对照" })
        )
      );
      var statsHost = h("section", { class: "stat-row" });
      var projectsHost = h("div", { class: "panel" });
      var runsHost = h("div", { class: "panel" });
      root.replaceChildren(pageHead, statsHost, projectsHost, runsHost);

      function renderStats(projects, runs) {
        var t = { confirmed: 0, needs: 0, unverified: 0, rejected: 0, tokens: 0, covSum: 0, covN: 0 };
        projects.forEach(function (p) {
          var s = p.stats || {};
          t.confirmed += Number(s.confirmed || 0);
          t.needs += Number(s.needs_validation || 0);
          t.unverified += Number(s.unverified || 0);
          t.rejected += Number(s.rejected || 0);
          t.tokens += Number(s.tokens || 0);
        });
        (runs || []).forEach(function (r) {
          if (typeof r.coverage_pct === "number") { t.covSum += r.coverage_pct; t.covN += 1; }
        });
        var cov = t.covN ? (t.covSum / t.covN).toFixed(1) + "%" : "—";
        var realProjects = projects.filter(function (p) { return !p.virtual; }).length;
        statsHost.replaceChildren(
          statCard("项目", realProjects, "", "未分组运行是收集箱，不计入项目"),
          statCard("运行", runs.length, "", "全部历史运行"),
          statCard("Agent 已确认", t.confirmed, t.confirmed ? "ok" : "", "全部运行汇总 · 未经人工复核"),
          statCard("待运行时验证", t.needs, t.needs ? "warn" : ""),
          statCard("未核验 / 驳回", t.unverified + t.rejected, (t.unverified + t.rejected) ? "bad" : "", "未核验 " + t.unverified + " · Agent 驳回 " + t.rejected),
          statCard("Tokens", fmtTokens(t.tokens), "mono", "合计 " + (t.tokens ? t.tokens.toLocaleString("en-US") : "0") + " · 平均覆盖率 " + cov)
        );
      }

      function renderProjects(projects) {
        var body;
        if (!projects.length) {
          body = h("div", { class: "tbl-empty", text: "还没有审计项目，到项目工作台新建一个。" });
        } else {
          body = h("div", { class: "tbl-wrap" },
            h("table", { class: "tbl" },
              h("thead", {}, h("tr", {},
                h("th", { text: "项目" }), h("th", { text: "目标目录" }), h("th", { text: "运行" }),
                h("th", { text: "Agent 已确认 / 未核验" }), h("th", { text: "Tokens" }), h("th", { text: "最近状态" }), h("th", { text: "更新时间" })
              )),
              h("tbody", {}, projects.map(function (p) {
                var s = p.stats || {};
                return h("tr", {
                  class: "clickable",
                  onclick: function () { if (p.last_run_id) A.navigate("#/runs/" + encodeURIComponent(p.last_run_id)); },
                },
                  h("td", {}, h("div", { class: "cell-title", text: (p.virtual ? "未分组运行（收集箱）" : (p.title || p.id)) }), h("div", { class: "cell-sub mono", text: p.id })),
                  h("td", { class: "mono muted", text: (p.target_dir || "").split("/").slice(-3).join("/") || "—" }),
                  h("td", { text: String(p.run_count != null ? p.run_count : (p.runs || []).length) }),
                  h("td", {}, pill("Agent 已确认 " + String(s.confirmed || 0), s.confirmed ? "ok" : ""), " ", pill("未核验 " + String(s.unverified || 0), s.unverified ? "bad" : "")),
                  h("td", { class: "mono muted", text: fmtTokens(s.tokens || 0) }),
                  h("td", {}, pill(statusText(p.last_run_status || "—"), statusCls(p.last_run_status))),
                  h("td", { class: "muted", text: fmtTime(p.updated_at || p.created_at) })
                );
              }))
            )
          );
        }
        projectsHost.replaceChildren(
          h("div", { class: "panel-h" }, h("span", { text: "项目 / 收集箱" }), h("span", { class: "sub", text: projects.filter(function (p) { return !p.virtual; }).length + " 个项目 · " + projects.filter(function (p) { return p.virtual; }).length + " 个收集箱" }), h("span", { class: "spacer" }), h("span", { class: "sub", text: "统计口径：该组全部运行汇总 · 点击行进入最近一次运行" })),
          body
        );
      }

      function renderRuns(runs, projectsById) {
        var body;
        if (!runs.length) {
          body = h("div", { class: "tbl-empty", text: "还没有运行记录。在项目工作台里发起第一次审计。" });
        } else {
          body = h("div", { class: "tbl-wrap" },
            h("table", { class: "tbl" },
              h("thead", {}, h("tr", {},
                h("th", { text: "运行" }), h("th", { text: "状态" }), h("th", { text: "项目" }),
                h("th", { text: "后端 / 模型" }), h("th", { text: "代理" }), h("th", { text: "事实" }),
                h("th", { text: "Tokens" }), h("th", { text: "耗时" }), h("th", { text: "覆盖文件" }),
                h("th", { text: "创建时间" }), h("th", { text: "操作" })
              )),
              h("tbody", {}, runs.map(function (r) {
                var proj = projectsById[r.project_id] || {};
                return h("tr", { class: "clickable", onclick: function () { A.navigate("#/runs/" + encodeURIComponent(r.run_id)); } },
                  h("td", { class: "mono", style: "font-weight:650;color:var(--ink)", text: r.run_id }),
                  h("td", {}, pill(statusText(r.status), statusCls(r.status))),
                  h("td", { text: proj.title || r.project_id || "未分组" }),
                  h("td", { class: "mono muted", text: [r.backend, r.model].filter(Boolean).join(" · ") || "—" }),
                  h("td", { text: String(r.agent_count != null ? r.agent_count : "—") }),
                  h("td", { text: String(r.fact_count != null ? r.fact_count : "—") }),
                  h("td", { class: "mono muted", text: r.tokens != null ? fmtTokens(r.tokens) : "—" }),
                  h("td", { class: "muted nowrap", text: fmtDur(r.wall_time_seconds) }),
                  h("td", { class: "mono muted", text: (r.coverage_code_files_read != null && r.coverage_code_files_total != null) ? (r.coverage_code_files_read + " / " + r.coverage_code_files_total) : "—" }),
                  h("td", { class: "muted", text: fmtTime(r.created_at) }),
                  h("td", {}, h("a", {
                    class: "btn small", href: "#/runs/" + encodeURIComponent(r.run_id) + "?tab=session", text: "会话",
                    onclick: function (ev) { ev.stopPropagation(); },
                  }), " ", h("a", {
                    class: "btn small", href: "#/runs/" + encodeURIComponent(r.run_id) + "?tab=findings", text: "发现",
                    onclick: function (ev) { ev.stopPropagation(); },
                  }))
                );
              }))
            )
          );
        }
        runsHost.replaceChildren(
          h("div", { class: "panel-h" }, h("span", { text: "运行记录" }), h("span", { class: "sub", text: runs.length + " 次" }), h("span", { class: "spacer" }), h("span", { class: "sub", text: "点击行打开运行会话与证据" })),
          body
        );
      }

      var lastSig = "";
      async function load(force) {
        var data = await Promise.all([api("/api/projects"), api("/api/runs")]);
        var projects = data[0].projects || [];
        var runs = data[1].runs || [];
        var sig = JSON.stringify({ p: projects, r: runs });
        if (!force && sig === lastSig) return;
        lastSig = sig;
        var byId = {};
        projects.forEach(function (p) { byId[p.id] = p; });
        renderStats(projects, runs);
        renderProjects(projects);
        renderRuns(runs, byId);
        ctx.setMeta("项目 " + projects.filter(function (p) { return !p.virtual; }).length + " · 运行 " + runs.length);
      }

      var onRefresh = function () { load(true).catch(function (e) { A.toast("刷新失败：" + ((e && e.message) || e)); }); };
      window.addEventListener("agentloop:refresh", onRefresh);
      await load(true);
      var timer = setInterval(function () {
        if (document.hidden) return;
        load(false).catch(function () { /* keep last render on transient poll failure */ });
      }, 4000);
      return function () {
        clearInterval(timer);
        window.removeEventListener("agentloop:refresh", onRefresh);
      };
    },
  });
})();
