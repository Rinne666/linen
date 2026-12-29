/* Runs overview: one-sentence conclusion, 4 core KPIs, funnel/severity/trend charts, 6-column recent runs. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;

  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function infoMark(tip) { return h("span", { class: "info-mark", title: tip, "aria-label": tip, text: "ⓘ" }); }
  function statCard(label, value, cls, note, tip) {
    return h("div", { class: "stat-card" },
      h("div", { class: "stat-label" }, label, tip ? infoMark(tip) : null),
      h("div", { class: "stat-value " + (cls || ""), text: String(value) }),
      note ? h("div", { class: "stat-note", text: note }) : null
    );
  }
  function sevMini(sc, total) {
    var order = ["critical", "high", "medium", "low"];
    var bar = h("div", { class: "sev-mini", title: "严重度分布" });
    order.forEach(function (k) {
      var n = Number((sc || {})[k] || 0);
      if (!n || !total) return;
      bar.appendChild(h("span", { class: "sev-seg s-" + k, style: "width:" + (n * 100 / total).toFixed(1) + "%" }));
    });
    if (!bar.childNodes.length) bar.appendChild(h("span", { class: "sev-seg s-empty", style: "width:100%" }));
    return bar;
  }
  function targetLabel(r, byId) {
    var p = byId && byId[r.project_id];
    var proj = p && !p.virtual ? (p.title || p.id) : "未分组";
    return { name: U.targetName(r), sub: proj };
  }

  A.register("overview", {
    title: "运行总览",
    render: async function (root) {
      var state = { projects: [], runs: [] };

      var pageHead = h("div", { class: "page-head" });
      var kpiHost = h("section", { class: "stat-row kpi-row" });
      var stripHost = h("div", { class: "metric-strip" });
      var chartsHost = h("section", { class: "ov-charts" });
      var projectsHost = h("div", { class: "ov-projects" });
      var runsHost = h("div", { class: "panel" });
      root.replaceChildren(pageHead, kpiHost, stripHost, chartsHost, projectsHost, runsHost);

      function totals() {
        var t = {
          runs: state.runs.length, finished: 0, active: 0, failed: 0,
          candidates: 0, confirmed: 0, needs: 0, unverified: 0, rejected: 0,
          runtimeValidated: 0, reviewed: 0, humanConfirmed: 0, humanFalse: 0,
          tokens: 0, covSum: 0, covN: 0,
          sev: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        };
        state.runs.forEach(function (r) {
          if (r.status === "completed" || r.status === "completed_with_residuals") t.finished++;
          else if (r.status === "running" || r.status === "in_progress") t.active++;
          else t.failed++;
          var cc = r.candidate_counts || {};
          t.confirmed += Number(cc.confirmed || 0);
          t.needs += Number(cc.needs_validation || 0);
          t.unverified += Number(cc.unverified || 0);
          t.rejected += Number(cc.rejected || 0);
          var sc = r.severity_counts || {};
          Object.keys(t.sev).forEach(function (k) { t.sev[k] += Number(sc[k] || 0); });
          t.candidates += Object.keys(cc).reduce(function (a, k) { return a + Number(cc[k] || 0); }, 0);
          t.runtimeValidated += Number(r.runtime_validated || 0);
          t.reviewed += Number(r.reviewed || 0);
          t.humanConfirmed += Number(r.human_confirmed || 0);
          t.humanFalse += Number(r.human_false_positive || 0);
          t.tokens += Number(r.tokens || 0);
          if (typeof r.coverage_pct === "number" && r.status !== "running") { t.covSum += r.coverage_pct; t.covN += 1; }
        });
        t.cov = t.covN ? (t.covSum / t.covN).toFixed(1) + "%" : "—";
        t.high = t.sev.critical + t.sev.high;
        t.pending = Math.max(0, t.candidates - t.reviewed);
        t.realProjects = state.projects.filter(function (p) { return !p.virtual; }).length;
        t.collections = state.projects.filter(function (p) { return p.virtual; }).length;
        return t;
      }

      function renderHead(t) {
        var seq = "还没有运行记录。先创建项目、设置审计目标，再发起第一次审计。";
        if (t.runs) {
          var latest = state.runs[0];
          var lc = latest.candidate_counts || {};
          var ls = latest.severity_counts || {};
          var latestTotal = Object.keys(lc).reduce(function (a, k) { return a + Number(lc[k] || 0); }, 0);
          var latestHigh = Number(ls.critical || 0) + Number(ls.high || 0);
          seq = "最近一次审计「" + U.targetName(latest) + "」发现 " + latestTotal + " 条候选，其中 " +
            latestHigh + " 条高危/严重、" + Number(lc.confirmed || 0) + " 条已确认；全部 " +
            t.candidates + " 条候选中仍有 " + t.pending + " 条待人工复核。" +
            (t.pending ? "建议先复核高危与未核验项。" : "建议抽查已复核结论并持续跟踪。");
        }
        var primary = t.realProjects
          ? h("a", { class: "btn primary", href: "#/workbench", text: "＋ 发起审计" })
          : h("a", { class: "btn primary", href: "#/workbench?new=1", text: "＋ 新建项目" });
        pageHead.replaceChildren(
          h("div", { class: "titles" },
            h("h2", { text: "运行总览" }),
            h("div", { class: "ov-conclusion", text: seq })
          ),
          h("div", { class: "page-actions" },
            primary,
            h("a", { class: "btn", href: "#/compare", text: "跨运行对照" })
          )
        );
      }

      function renderKpi(t) {
        kpiHost.replaceChildren(
          statCard("运行", t.runs, "", "已完成 " + t.finished + (t.active ? " · 运行中 " + t.active : "") + (t.failed ? " · 异常/停止 " + t.failed : ""), "运行 = 一次完整的 Graph Agent 审计证据账本"),
          statCard("候选", t.candidates, "", "高危/严重 " + t.high + " · 已确认 " + t.confirmed, "候选 = 所有运行的发现总数（含已确认、待验证、未核验、驳回）"),
          statCard("已确认", t.confirmed, t.confirmed ? "ok" : "", "Agent 双门静态 · 未经人工复核", "已确认 = 初核门与终核门均判 supported 的 Agent 结论，仍需人工复核"),
          statCard("待处理", t.pending, t.pending ? "warn" : "", "待人工复核 · 已复核 " + t.reviewed, "待处理 = 尚未录入人工复核结论的候选")
        );
        stripHost.replaceChildren(
          h("span", { class: "metric-strip-label", text: "次级指标" }),
          h("span", {}, "项目 " + t.realProjects + " · 收集箱 " + t.collections),
          h("span", {}, "待运行时验证 " + t.needs),
          h("span", {}, "未核验 " + t.unverified),
          h("span", {}, "已驳回 " + t.rejected),
          h("span", {}, "运行时验证通过 " + t.runtimeValidated),
          h("span", {}, "令牌用量 " + U.fmtTokens(t.tokens)),
          h("span", {}, "平均覆盖率 " + t.cov)
        );
      }

      function chartCard(title, sub, body) {
        return h("div", { class: "chart-card" },
          h("div", { class: "chart-h" }, h("span", { class: "chart-title", text: title }), sub ? h("span", { class: "sub", text: sub }) : null),
          body
        );
      }

      function renderCharts(t) {
        if (!state.runs.length) {
          chartsHost.replaceChildren(h("div", { class: "panel" }, h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "暂无审计数据" }),
            h("div", { class: "state-desc", text: "发起第一次审计后，这里会显示候选→确认漏斗、严重度分布和最近 5 次运行趋势。" })
          )));
          return;
        }
        var maxF = Math.max(1, t.candidates, t.confirmed, t.runtimeValidated, t.reviewed);
        var funnelSteps = [
          { label: "候选", n: t.candidates, cls: "info" },
          { label: "Agent 确认", n: t.confirmed, cls: "ok" },
          { label: "运行时验证通过", n: t.runtimeValidated, cls: "violet" },
          { label: "人工已复核", n: t.reviewed, cls: "warn" },
        ];
        var funnel = h("div", { class: "funnel" }, funnelSteps.map(function (s) {
          var pct = Math.max(2, s.n * 100 / maxF);
          return h("div", { class: "funnel-row" },
            h("span", { class: "funnel-label", text: s.label }),
            h("div", { class: "funnel-track" }, h("div", { class: "funnel-bar f-" + s.cls, style: "width:" + pct.toFixed(1) + "%" })),
            h("span", { class: "funnel-val mono", text: String(s.n) })
          );
        }));
        var totalSev = t.sev.critical + t.sev.high + t.sev.medium + t.sev.low + t.sev.info;
        var sevBar = h("div", { class: "sev-bar" }, U.SEV_ORDER.map(function (k) {
          var n = t.sev[k];
          if (!n || !totalSev) return null;
          return h("span", { class: "sev-seg s-" + k, style: "width:" + (n * 100 / totalSev).toFixed(1) + "%", title: U.SEV_LABEL[k] + " " + n });
        }));
        var sevLegend = h("div", { class: "sev-legend" }, U.SEV_ORDER.map(function (k) {
          return h("div", { class: "sev-legend-row" },
            h("span", { class: "sev-dot s-" + k }),
            h("span", { class: "sev-name", text: U.SEV_LABEL[k] }),
            h("span", { class: "mono sev-count", text: String(t.sev[k]) })
          );
        }));
        var last5 = state.runs.slice(0, 5).slice().reverse();
        var maxTrend = 1;
        last5.forEach(function (r) {
          var c = Object.keys(r.candidate_counts || {}).reduce(function (a, k) { return a + Number((r.candidate_counts || {})[k] || 0); }, 0);
          if (c > maxTrend) maxTrend = c;
        });
        var trend = h("div", { class: "trend-chart" }, last5.map(function (r, idx) {
          var cc = r.candidate_counts || {};
          var total = Object.keys(cc).reduce(function (a, k) { return a + Number(cc[k] || 0); }, 0);
          var conf = Number(cc.confirmed || 0);
          var ph = Math.max(4, total * 100 / maxTrend);
          var ch = conf ? Math.max(4, conf * 100 / maxTrend) : 0;
          return h("div", { class: "trend-col", title: U.runLabel(r) + "：" + total + " 候选 / " + conf + " 已确认" },
            h("div", { class: "trend-bars" },
              h("div", { class: "trend-bar t-total", style: "height:" + ph.toFixed(1) + "%" }),
              h("div", { class: "trend-bar t-conf", style: "height:" + ch.toFixed(1) + "%" })
            ),
            h("div", { class: "trend-label", text: U.fmtShortTime(r.created_at).split(" ")[0] || ("#" + (idx + 1)) }),
            h("div", { class: "trend-num mono", text: total + "/" + conf })
          );
        }));
        chartsHost.replaceChildren(
          chartCard("候选 → 确认漏斗", "全量运行汇总", funnel),
          chartCard("严重程度分布", "高危 " + t.high + " / 共 " + totalSev + " 条", h("div", {}, sevBar, sevLegend)),
          chartCard("最近 5 次运行趋势", "柱高 = 候选数 / 已确认数", h("div", {}, trend,
            h("div", { class: "trend-legend" },
              h("span", {}, h("i", { class: "t-total" }), "候选"),
              h("span", {}, h("i", { class: "t-conf" }), "已确认")
            )))
        );
      }

      function renderProjects(t) {
        var real = state.projects.filter(function (p) { return !p.virtual; });
        if (!real.length) {
          projectsHost.replaceChildren(h("div", { class: "panel state-panel" }, h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "还没有审计项目（项目数 " + t.realProjects + "）" }),
            h("div", { class: "state-desc", text: "当前 " + t.runs + " 次历史运行暂存在「未分组运行（收集箱）」。创建项目后可按目标归档、设置审计目标并发起新审计。" }),
            h("div", { class: "state-actions" },
              h("a", { class: "btn primary", href: "#/workbench?new=1", text: "＋ 新建项目" }),
              h("a", { class: "btn", href: "#/workbench", text: "打开项目工作台" })
            )
          )));
          return;
        }
        var cards = real.map(function (p) {
          var s = p.stats || {};
          var sc = s.severity_counts || {};
          var total = Object.keys(s).length ? Number(s.candidates || 0) : 0;
          var last = p.last_run_id ? h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(p.last_run_id), text: "最近运行" }) : null;
          return h("div", { class: "panel project-card ov-project-card" },
            h("div", { class: "panel-b" },
              h("div", { class: "project-card-h" },
                h("div", { style: "min-width:0" },
                  h("div", { class: "project-title", text: p.title || p.id }),
                  h("div", { class: "project-sub mono", text: U.basename(p.target_dir) || p.id })
                ),
                pill(U.statusText(p.last_run_status), U.statusCls(p.last_run_status))
              ),
              h("div", { class: "project-goal", text: p.goal || "(未设置审计目标)" }),
              h("div", { class: "project-risk" },
                sevMini(sc, total),
                h("span", { class: "sub", text: "高危/严重 " + (Number(sc.critical || 0) + Number(sc.high || 0)) + " · 候选 " + total + " · 已确认 " + Number(s.confirmed || 0) + " · 未核验 " + Number(s.unverified || 0) })
              ),
              h("div", { class: "project-actions" },
                h("a", { class: "btn small", href: "#/workbench?project=" + encodeURIComponent(p.id), text: "打开项目" }),
                last
              )
            )
          );
        });
        projectsHost.replaceChildren(h("div", { class: "ov-projects-head" },
          h("h3", { text: "项目" }),
          h("span", { class: "sub", text: t.realProjects + " 个项目 · 统计口径：全部运行汇总" })
        ), h("div", { class: "project-grid" }, cards));
      }

      function renderRuns(byId) {
        var runs = state.runs;
        if (!runs.length) {
          runsHost.replaceChildren(h("div", { class: "panel-h" }, h("span", { text: "最近运行" })),
            h("div", { class: "state-box" },
              h("div", { class: "state-title", text: "还没有运行记录" }),
              h("div", { class: "state-desc", text: "新建项目并设置审计目标后，即可发起第一次审计。" }),
              h("div", { class: "state-actions" }, h("a", { class: "btn primary", href: "#/workbench?new=1", text: "＋ 新建项目" }))
            ));
          return;
        }
        var rows = runs.slice(0, 12).map(function (r) {
          var cc = r.candidate_counts || {};
          var sc = r.severity_counts || {};
          var total = Object.keys(cc).reduce(function (a, k) { return a + Number(cc[k] || 0); }, 0);
          var tl = targetLabel(r, byId);
          return h("tr", { class: "clickable", onclick: function () { A.navigate("#/runs/" + encodeURIComponent(r.run_id)); } },
            h("td", { class: "nowrap muted", text: U.fmtTime(r.created_at) }),
            h("td", {},
              h("div", { class: "cell-title cell-ellipsis", title: tl.name, text: tl.name }),
              h("div", { class: "cell-sub", text: tl.sub })
            ),
            h("td", {}, pill(U.statusText(r.status), U.statusCls(r.status))),
            h("td", {},
              h("div", { class: "cand-cell" }, h("span", { class: "mono", text: String(total) }), sevMini(sc, total)),
              h("div", { class: "cell-sub", text: "高危/严重 " + (Number(sc.critical || 0) + Number(sc.high || 0)) })
            ),
            h("td", {},
              h("span", { class: "mono", text: String(Number(cc.confirmed || 0)) }),
              h("div", { class: "cell-sub", text: "未核验 " + Number(cc.unverified || 0) })
            ),
            h("td", { class: "cell-actions" },
              h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(r.run_id), text: "查看", onclick: function (ev) { ev.stopPropagation(); } }),
              h("a", { class: "btn small ghost", href: "#/runs/" + encodeURIComponent(r.run_id) + "?tab=findings", text: "发现", onclick: function (ev) { ev.stopPropagation(); } })
            )
          );
        });
        runsHost.replaceChildren(
          h("div", { class: "panel-h" },
            h("span", { text: "最近运行" }), h("span", { class: "sub", text: runs.length + " 次" }),
            h("span", { class: "spacer" }), h("span", { class: "sub", text: "点击行打开运行详情" })
          ),
          h("div", { class: "tbl-wrap" },
            h("table", { class: "tbl ov-runs-table" },
              h("thead", {}, h("tr", {},
                h("th", { text: "时间" }), h("th", { text: "目标 / 项目" }), h("th", { text: "状态" }),
                h("th", { text: "候选 / 严重度" }), h("th", { text: "已确认" }), h("th", { class: "cell-actions", text: "操作" })
              )),
              h("tbody", {}, rows)
            )
          )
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
        state.projects = projects; state.runs = runs;
        var byId = {};
        projects.forEach(function (p) { byId[p.id] = p; });
        var t = totals();
        renderHead(t);
        renderKpi(t);
        renderCharts(t);
        renderProjects(t);
        renderRuns(byId);
        ctx.setMeta("项目 " + t.realProjects + " · 运行 " + t.runs);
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
