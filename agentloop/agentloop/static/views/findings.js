/* Findings explorer: cross-run vulnerability overview (ARTEX findings-style) backed by real reports. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  var BUCKETS = [
    { key: "confirmed", label: "已确认", cls: "ok" },
    { key: "needs_validation", label: "待运行时验证", cls: "warn" },
    { key: "unverified_candidates", label: "未核验", cls: "info" },
    { key: "rejected", label: "已驳回", cls: "bad" },
  ];
  var SEVS = ["critical", "high", "medium", "low", "info"];

  function bucketMeta(key) {
    for (var i = 0; i < BUCKETS.length; i++) if (BUCKETS[i].key === key) return BUCKETS[i];
    return { key: key, label: key, cls: "" };
  }
  function sevCls(sev) {
    sev = String(sev || "").toLowerCase();
    if (sev === "critical" || sev === "high" || sev === "medium" || sev === "low") return sev;
    return "info";
  }
  function fmtTime(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
  }
  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function firstCitation(item) {
    var c = (item.citations || [])[0];
    if (!c) return "—";
    return (c.file || "?") + ":" + (c.line_start != null ? c.line_start : (c.line || "?")) + (c.line_end && c.line_end !== c.line_start ? "-" + c.line_end : "");
  }
  function csvCell(v) {
    var s = String(v == null ? "" : v).replace(/\r?\n/g, " ").replace(/"/g, '""');
    return '"' + s + '"';
  }

  function openDrawer(item) {
    var drawer = document.getElementById("drawer");
    if (!drawer) return;
    var b = bucketMeta(item._bucket);
    var meta = h("div", { class: "drawer-meta" },
      pill(b.label, b.cls),
      item.severity ? pill(String(item.severity).toUpperCase(), sevCls(item.severity)) : null,
      item.cwe ? pill(item.cwe, "info") : null,
      item.runtime_validated ? pill("runtime validated", "ok") : pill("runtime not validated", ""),
      pill(item._run, "mono"),
      item._model ? pill(item._model, "mono") : null
    );
    var statusLine = h("dl", { class: "kv" },
      h("dt", { text: "fact_id" }), h("dd", { text: item.fact_id || "—" }),
      h("dt", { text: "status" }), h("dd", { text: (item.status || "—") + (item.raw_status && item.raw_status !== item.status ? " (raw: " + item.raw_status + ")" : "") }),
      h("dt", { text: "初核门" }), h("dd", { text: String(item.candidate_gate || "—") }),
      h("dt", { text: "终核门" }), h("dd", { text: String(item.record_gate || "—") }),
      h("dt", { text: "作者代理" }), h("dd", { text: String(item.author_agent_id || "—") }),
      h("dt", { text: "运行" }), h("dd", { text: String(item._runStatus || "—") + " · " + fmtTime(item._created) })
    );
    var sections = [meta, statusLine];
    if (item.verdict != null) {
      sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "裁决" }),
        h("pre", { class: "pre-wrap", text: typeof item.verdict === "string" ? item.verdict : JSON.stringify(item.verdict, null, 2) })));
    }
    if (item.detail) {
      sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "详情" }), h("pre", { class: "pre-wrap", text: item.detail })));
    }
    var cites = item.citations || [];
    var citeBox = h("div", { class: "drawer-section" }, h("h4", { text: "引用（" + cites.length + "）" }));
    if (!cites.length) citeBox.appendChild(h("div", { class: "sub", text: "无引用" }));
    cites.forEach(function (c) {
      citeBox.appendChild(h("div", { style: "margin-bottom:8px" },
        h("div", { class: "mono", style: "font-size:12px", text: (c.file || "?") + ":" + (c.line_start != null ? c.line_start : (c.line || "?")) + (c.line_end ? "-" + c.line_end : "") }),
        c.code ? h("pre", { class: "code", text: c.code }) : null
      ));
    });
    sections.push(citeBox);
    var rv = item.runtime_validation;
    if (rv || item.runtime_validated != null) {
      var rvBox = h("div", { class: "drawer-section" }, h("h4", { text: "运行时验证（代码写入）" }),
        h("div", { class: "sub", text: "runtime_validated = " + String(!!item.runtime_validated) }));
      if (rv && typeof rv === "object") {
        Object.keys(rv).forEach(function (k) {
          var v = rv[k];
          if (typeof v === "string" && /^[0-9a-f]{64}$/.test(v)) {
            rvBox.appendChild(h("div", {}, h("span", { class: "mono", style: "font-size:11.5px", text: k + ": " }),
              h("a", { href: "/api/runs/" + encodeURIComponent(item._run) + "/artifact/" + v, target: "_blank", rel: "noopener", class: "mono", style: "font-size:11.5px", text: v.slice(0, 16) + "…" })));
          } else if (v !== null && typeof v !== "object") {
            rvBox.appendChild(h("div", { class: "sub", text: k + ": " + String(v) }));
          }
        });
      }
      sections.push(rvBox);
    }
    var sessionLink = h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(item._run) + "?tab=session", text: "查看运行会话" });
    var closeBtn = h("button", { type: "button", class: "btn small", text: "关闭", onclick: function () { ctx.closeDrawer(); } });
    drawer.replaceChildren(
      h("div", { class: "drawer-head" },
        h("h3", { text: item.title || item.fact_id || "候选详情" }),
        h("div", { class: "filters" }, sessionLink, closeBtn)
      ),
      h("div", { class: "drawer-body" }, sections)
    );
    drawer.hidden = false;
  }

  async function mount(host, opts) {
    opts = opts || {};
    var embedded = !!opts.embedded;
    var state = {
      runId: opts.runId || "all", bucket: "all", severity: "all",
      q: String(opts.query || "").trim().toLowerCase(), group: "flat",
    };
    var items = [];
    var runs = [];

    var statsHost = h("section", { class: "stat-row" });
    var panel = h("div", { class: "panel" });
    var toolbar = h("div", { class: "panel-b" });
    var chipsHost = h("div", { class: "filters", style: "margin-bottom:8px" });
    var tableHost = h("div", { class: "panel-b flush" });
    toolbar.append(chipsHost, h("div", { style: "height:8px" }));

    var runSel = h("select", { "aria-label": "选择运行" });
    var sevSel = h("select", { "aria-label": "严重度筛选" });
    var searchInput = h("input", { type: "text", placeholder: "搜索标题 / CWE / 文件 / fact_id", "aria-label": "搜索候选", style: "min-width:220px;flex:1 1 220px" });
    var countEl = h("span", { class: "sub", style: "margin-left:auto" });
    var groupChips = h("div", { class: "chips" });
    var exportBtn = h("button", { type: "button", class: "btn small", text: "导出 CSV", onclick: exportCsv });
    var filterRow = h("div", { class: "filters" });
    if (!embedded && !opts.runId) filterRow.appendChild(runSel);
    filterRow.append(sevSel, h("div", { class: "top-search", style: "flex:1 1 220px;height:32px" },
      h("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, h("path", { d: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4" })),
      searchInput
    ), groupChips, countEl, exportBtn);
    toolbar.appendChild(filterRow);
    panel.append(h("div", { class: "panel-h" },
      h("span", { text: embedded ? "候选列表" : "全部候选项" }),
      h("span", { class: "spacer" }),
      h("span", { class: "sub", id: "findingsHint", text: "数据来自各运行 report 投影，点击行查看证据" })
    ), toolbar, tableHost);
    searchInput.value = state.q;
    host.append(statsHost, panel);
    runSel.addEventListener("change", function () { state.runId = runSel.value; render(); });
    sevSel.addEventListener("change", function () { state.severity = sevSel.value; render(); });
    searchInput.addEventListener("input", function () { state.q = searchInput.value.trim().toLowerCase(); render(); });

    var GROUP_MODES = [
      { id: "flat", label: "全部发现" },
      { id: "run", label: "按运行" },
      { id: "status", label: "按状态" },
    ];
    function renderGroupChips() {
      groupChips.replaceChildren.apply(groupChips, GROUP_MODES.map(function (m) {
        return h("button", {
          type: "button", class: "chip " + (state.group === m.id ? "active" : ""), text: m.label,
          onclick: function () { state.group = m.id; render(); },
        });
      }));
    }
    renderGroupChips();

    function filtered() {
      return items.filter(function (it) {
        if (state.bucket !== "all" && it._bucket !== state.bucket) return false;
        if (state.severity !== "all" && String(it.severity || "").toLowerCase() !== state.severity) return false;
        if (state.runId !== "all" && it._run !== state.runId) return false;
        if (state.q) {
          var hay = [it.title, it.detail, it.cwe, it.fact_id, firstCitation(it), it._run].join(" ").toLowerCase();
          if (hay.indexOf(state.q) === -1) return false;
        }
        return true;
      });
    }

    function exportCsv() {
      var rows = filtered();
      var header = ["severity", "cwe", "status", "bucket", "runtime_validated", "run", "fact_id", "title", "location"];
      var lines = [header.join(",")];
      rows.forEach(function (it) {
        lines.push([it.severity || "", it.cwe || "", it.status || "", it._bucket, String(!!it.runtime_validated), it._run, it.fact_id || "", it.title || "", firstCitation(it)].map(csvCell).join(","));
      });
      try {
        var blob = new Blob(["\ufeff" + lines.join("\n")], { type: "text/csv;charset=utf-8" });
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url; a.download = "agentloop-findings.csv";
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
        A.toast("已导出 " + rows.length + " 条候选");
      } catch (e) { A.toast("导出失败：" + ((e && e.message) || e)); }
    }

    function statCard(label, value, cls) {
      return h("div", { class: "stat-card" },
        h("div", { class: "stat-label", text: label }),
        h("div", { class: "stat-value " + (cls || ""), text: String(value) })
      );
    }

    function renderStats() {
      var s = { total: items.length, confirmed: 0, needs: 0, unverified: 0, rejected: 0, critical: 0, high: 0, medium: 0, low: 0 };
      items.forEach(function (it) {
        if (it._bucket === "confirmed") s.confirmed++;
        else if (it._bucket === "needs_validation") s.needs++;
        else if (it._bucket === "unverified_candidates") s.unverified++;
        else if (it._bucket === "rejected") s.rejected++;
        var sv = String(it.severity || "").toLowerCase();
        if (sv in s) s[sv]++;
      });
      statsHost.replaceChildren(
        statCard("候选总数", s.total),
        statCard("已确认 confirmed", s.confirmed, s.confirmed ? "ok" : ""),
        statCard("待运行时验证", s.needs, s.needs ? "warn" : ""),
        statCard("未核验", s.unverified, s.unverified ? "info" : ""),
        statCard("Critical", s.critical, s.critical ? "critical" : ""),
        statCard("High", s.high, s.high ? "warn" : "")
      );
    }

    function rowOf(it) {
      var b = bucketMeta(it._bucket);
      return h("tr", { class: "clickable", onclick: function () { openDrawer(it); } },
        h("td", {}, pill(String(it.severity || "—").toUpperCase(), sevCls(it.severity))),
        h("td", {},
          h("div", { class: "cell-title", text: it.title || "(无标题)" }),
          h("div", { class: "cell-sub" },
            (it.cwe ? it.cwe + " · " : "") + (it.fact_id || ""),
            " · 引用 " + ((it.citations || []).length)
          )
        ),
        h("td", { class: "mono muted", text: firstCitation(it) }),
        h("td", {}, pill(b.label, b.cls)),
        h("td", { class: "mono muted", text: it._run }),
        h("td", { class: "muted", style: "white-space:nowrap", text: fmtTime(it._created) }),
        h("td", {}, h("button", {
          type: "button", class: "btn small", text: "查看",
          onclick: function (ev) { ev.stopPropagation(); openDrawer(it); },
        }))
      );
    }

    function tableFor(rows) {
      return h("div", { class: "tbl-wrap" },
        h("table", { class: "tbl" },
          h("thead", {}, h("tr", {},
            h("th", { text: "严重度" }), h("th", { text: "候选 / 漏洞" }), h("th", { text: "位置" }),
            h("th", { text: "状态" }), h("th", { text: "运行" }), h("th", { text: "时间" }), h("th", { text: "操作" })
          )),
          h("tbody", {}, rows.map(rowOf))
        )
      );
    }

    function groupBar(label, count) {
      return h("div", { class: "panel-h", style: "background:var(--surface-2)" }, h("span", { text: label }), h("span", { class: "spacer" }), h("span", { class: "sub", text: count + " 条" }));
    }

    function render() {
      var rows = filtered();
      var counts = {};
      items.forEach(function (it) { counts[it._bucket] = (counts[it._bucket] || 0) + 1; });
      var chipList = [h("button", {
        type: "button", class: "chip " + (state.bucket === "all" ? "active" : ""), text: "全部状态 " + items.length,
        onclick: function () { state.bucket = "all"; render(); },
      })];
      BUCKETS.concat(Object.keys(counts).filter(function (k) { return !BUCKETS.some(function (b) { return b.key === k; }); }).map(bucketMeta)).forEach(function (b) {
        if (!(counts[b.key] > 0) && state.bucket !== b.key) return;
        chipList.push(h("button", {
          type: "button", class: "chip " + (state.bucket === b.key ? "active" : ""), text: b.label + " " + (counts[b.key] || 0),
          onclick: function () { state.bucket = b.key; render(); },
        }));
      });
      chipsHost.replaceChildren.apply(chipsHost, chipList);
      countEl.textContent = "显示 " + rows.length + " / " + items.length + " 条";
      renderStats();
      renderGroupChips();
      ctx.setMeta("候选 " + items.length + " · 已确认 " + (counts.confirmed || 0));

      if (!rows.length) {
        tableHost.replaceChildren(h("div", { class: "tbl-empty", text: items.length ? "当前筛选没有匹配的候选。试试放宽状态 / 严重度 / 运行筛选。" : "还没有可用的运行报告。先到「项目工作台」发起一次审计。" }));
        return;
      }
      if (state.group === "flat") {
        tableHost.replaceChildren(tableFor(rows));
        return;
      }
      var buckets = state.group === "run" ? ["_run"] : ["_bucket"];
      var keys = [];
      rows.forEach(function (it) {
        var k = it[buckets[0]] || "—";
        if (keys.indexOf(k) === -1) keys.push(k);
      });
      var wrap = h("div");
      keys.forEach(function (k) {
        var groupRows = rows.filter(function (it) { return (it[buckets[0]] || "—") === k; });
        var label = k;
        if (state.group === "run") {
          var run = runs.filter(function (r) { return r.run_id === k; })[0];
          label = k + (run ? " · " + run.status + (run.model ? " · " + run.model : "") : "");
        } else {
          label = bucketMeta(k).label + " (" + k + ")";
        }
        wrap.appendChild(groupBar(label, groupRows.length));
        wrap.appendChild(tableFor(groupRows));
      });
      tableHost.replaceChildren(wrap);
    }

    async function load() {
      var runsRes = await api("/api/runs");
      runs = runsRes.runs || [];
      var runOpts = [h("option", { value: "all", text: "全部运行" })];
      runs.forEach(function (r) { runOpts.push(h("option", { value: r.run_id, text: r.run_id + " · " + r.status + (r.model ? " · " + r.model : "") })); });
      if (state.runId !== "all" && !runs.some(function (r) { return r.run_id === state.runId; })) {
        runOpts.push(h("option", { value: state.runId, text: state.runId }));
      }
      runSel.replaceChildren.apply(runSel, runOpts);
      runSel.value = state.runId;
      var sevOpts = [h("option", { value: "all", text: "全部严重度" })];
      SEVS.forEach(function (s) { sevOpts.push(h("option", { value: s, text: s })); });
      sevSel.replaceChildren.apply(sevSel, sevOpts);
      sevSel.value = state.severity;

      var targets = runs;
      if (opts.runId) {
        targets = runs.filter(function (r) { return r.run_id === opts.runId; });
        if (!targets.length) targets = [{ run_id: opts.runId, status: "unknown", created_at: 0 }];
      } else {
        targets = runs.slice(0, 15);
      }
      var reports = await Promise.allSettled(targets.map(function (r) {
        return api("/api/runs/" + encodeURIComponent(r.run_id) + "/report");
      }));
      var next = [];
      reports.forEach(function (res, idx) {
        if (res.status !== "fulfilled" || !res.value) return;
        var run = targets[idx];
        var findings = res.value.findings || {};
        Object.keys(findings).forEach(function (bucket) {
          var arr = findings[bucket];
          if (!Array.isArray(arr)) return;
          arr.forEach(function (it) {
            next.push(Object.assign({}, it, {
              _bucket: bucket, _run: run.run_id, _runStatus: run.status,
              _model: run.model || "", _created: run.created_at,
            }));
          });
        });
      });
      items = next;
      render();
    }

    var onRefresh = function () { load().catch(function (e) { A.toast("刷新失败：" + ((e && e.message) || e)); }); };
    window.addEventListener("agentloop:refresh", onRefresh);
    await load();
    return function () {
      window.removeEventListener("agentloop:refresh", onRefresh);
    };
  }

  A.register("findings", {
    title: "候选发现",
    render: async function (root, params) {
      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "候选发现" }),
          h("div", { class: "sub", text: "跨运行漏洞候选总览：confirmed 静态双门、待运行时验证、未核验与已驳回分桶，附证据与运行会话入口。" })
        )
      );
      var host = h("div");
      root.replaceChildren(pageHead, host);
      return await mount(host, { runId: params.runId, embedded: false, ctx: ctx, query: params.q || "" });
    },
  });

  window.AgentloopFindings = { mount: mount, openDrawer: openDrawer };
})();
