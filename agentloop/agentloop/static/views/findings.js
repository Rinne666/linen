/* Findings explorer: cross-run candidates backed by real reports + separate human review annotations. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  var BUCKETS = [
    { key: "confirmed", label: "Agent 已确认", full: "Agent 已确认（双门静态，未经人工复核）", cls: "ok" },
    { key: "needs_validation", label: "待运行时验证", full: "Agent 判定：待运行时验证", cls: "warn" },
    { key: "unverified_candidates", label: "未核验", full: "Agent 判定：未核验（未完成独立双门复核）", cls: "info" },
    { key: "rejected", label: "已驳回", full: "Agent 判定：已驳回", cls: "bad" },
    { key: "needs_tiebreak", label: "待仲裁", full: "Agent 判定：同门冲突待仲裁", cls: "warn" },
  ];
  var SEVS = ["critical", "high", "medium", "low", "info"];
  var SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  var REVIEW_VERDICTS = [
    ["confirmed_issue", "确认问题"],
    ["false_positive", "误报"],
    ["needs_review", "待复核"],
    ["needs_repro", "需复现"],
  ];
  var REVIEW_CLS = { confirmed_issue: "ok", false_positive: "bad", needs_review: "info", needs_repro: "warn" };

  function enc(s) { return encodeURIComponent(String(s)); }
  function bucketMeta(key) {
    for (var i = 0; i < BUCKETS.length; i++) if (BUCKETS[i].key === key) return BUCKETS[i];
    return { key: key, label: key, full: key, cls: "" };
  }
  function reviewLabel(v) {
    for (var i = 0; i < REVIEW_VERDICTS.length; i++) if (REVIEW_VERDICTS[i][0] === v) return REVIEW_VERDICTS[i][1];
    return v || "";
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
  function citeLoc(c) {
    if (!c) return "—";
    var s = c.line_start != null ? c.line_start : (c.line != null ? c.line : "?");
    var e = c.line_end != null ? c.line_end : null;
    return (c.file || "?") + ":" + s + (e && e !== s ? "-" + e : "");
  }
  function firstCitation(item) { return citeLoc((item.citations || [])[0]); }
  function allCitationsText(item) {
    return (item.citations || []).map(citeLoc).join("; ");
  }
  function gateText(gate, which) {
    if (!gate) return "";
    if (typeof gate === "string") return gate;
    if (typeof gate === "object") {
      var d = gate.decision != null ? String(gate.decision) : "";
      var detail = gate.detail != null ? String(gate.detail) : "";
      return (which ? which + ": " : "") + d + (detail ? " — " + detail : "");
    }
    return String(gate);
  }
  function csvCell(v) {
    var s = String(v == null ? "" : v).replace(/\r?\n/g, " ").replace(/"/g, '""');
    return '"' + s + '"';
  }
  function download(filename, text, mime) {
    var blob = new Blob([text], { type: mime || "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
  }

  var currentRerender = null;
  var reviewStore = {};

  function gateBlock(title, gate) {
    if (!gate) return h("div", { class: "gate-block" }, h("h4", { text: title }), h("div", { class: "sub", text: "未记录" }));
    if (typeof gate !== "object") {
      return h("div", { class: "gate-block" }, h("h4", { text: title }), h("div", { class: "sub", text: String(gate) }));
    }
    var decision = String(gate.decision || "—");
    var cls = decision === "supported" ? "ok" : (decision === "rejected" ? "bad" : (decision === "unresolved" ? "warn" : "info"));
    return h("div", { class: "gate-block" },
      h("h4", {}, title, " ", pill(decision, cls), gate.fact_id ? h("span", { class: "mono muted gate-fid", text: gate.fact_id }) : null),
      h("details", { class: "gate-detail", open: true },
        h("summary", { text: "独立复核人裁决理由" }),
        h("pre", { class: "pre-wrap", text: gate.detail || "（无详细理由）" })
      )
    );
  }

  function openDrawer(item) {
    var drawer = document.getElementById("drawer");
    if (!drawer) return;
    var b = bucketMeta(item._bucket);
    var human = (reviewStore[item._run] || {})[item.fact_id] || null;
    var meta = h("div", { class: "drawer-meta" },
      pill("Agent · " + b.label, b.cls),
      item.severity ? pill(String(item.severity).toUpperCase(), sevCls(item.severity)) : null,
      item.cwe ? pill(item.cwe, "info") : null,
      item.runtime_validated ? pill("runtime validated", "ok") : null,
      item._run ? pill(item._run, "mono") : null,
      item._model ? pill(item._model, "mono") : null,
      human ? pill("人工：" + reviewLabel(human.verdict), REVIEW_CLS[human.verdict] || "") : null
    );
    var digest = item._sourceDigest || "";
    var statusLine = h("dl", { class: "kv" },
      h("dt", { text: "fact_id" }), h("dd", { text: item.fact_id || "—" }),
      h("dt", { text: "Agent 判定桶" }), h("dd", { text: b.full + "（未经人工复核）" }),
      h("dt", { text: "status" }), h("dd", { text: (item.status || "—") + (item.raw_status && item.raw_status !== item.status ? " (raw: " + item.raw_status + ")" : "") }),
      h("dt", { text: "作者代理" }), h("dd", { text: String(item.author_agent_id || "—") }),
      h("dt", { text: "运行" }), h("dd", { text: String(item._runStatus || "—") + " · " + fmtTime(item._created) }),
      h("dt", { text: "source_digest" }), h("dd", { class: "mono", title: digest, text: digest ? digest.slice(0, 16) + "…" : "—" })
    );
    var sections = [meta, statusLine];
    sections.push(gateBlock("初核门 candidate_review", item.candidate_gate));
    sections.push(gateBlock("终核门 record_review", item.record_gate));
    if (item.verdict) {
      sections.push(gateBlock("最新裁决 verdict", item.verdict));
    }
    if (item.detail) {
      sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "候选详情" }), h("pre", { class: "pre-wrap", text: item.detail })));
    }
    var cites = item.citations || [];
    var citeBox = h("div", { class: "drawer-section" }, h("h4", { text: "引用（" + cites.length + "）· 来自冻结快照" }));
    if (!cites.length) citeBox.appendChild(h("div", { class: "sub", text: "无引用" }));
    cites.forEach(function (c, idx) {
      var loc = citeLoc(c);
      var srcHost = h("div", { class: "source-preview" });
      var viewBtn = h("button", {
        type: "button", class: "btn small", text: "查看快照源码位置",
        onclick: async function () {
          srcHost.replaceChildren(h("div", { class: "sub", text: "加载冻结快照片段…" }));
          try {
            var line = c.line_start != null ? c.line_start : (c.line != null ? c.line : 1);
            var end = c.line_end != null ? c.line_end : (line + 5);
            var q = "/api/runs/" + enc(item._run) + "/source?file=" + enc(c.file || "") + "&line=" + enc(line) + "&end=" + enc(end);
            var res = await api(q);
            var sl = res.start_line != null ? res.start_line : res.line_start;
            var el = res.end_line != null ? res.end_line : res.line_end;
            var pathText = (res.absolute_path || (res.snapshot_dir + "/" + res.file)) + ":" + sl + (el ? "-" + el : "");
            var copyBtn = h("button", {
              type: "button", class: "btn small", text: "复制路径+行号",
              onclick: function () {
                var txt = pathText;
                if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(function () { A.toast("已复制 " + txt); }).catch(function () { window.prompt("复制路径与行号", txt); });
                else window.prompt("复制路径与行号", txt);
              },
            });
            srcHost.replaceChildren(
              h("div", { class: "notice-box", text: "冻结快照 source_digest " + String(res.source_digest || digest || "").slice(0, 16) + "…（不是工作区当前文件）" }),
              h("div", { class: "filters source-path" }, h("span", { class: "mono", text: pathText }), copyBtn),
              h("pre", { class: "code", text: (res.lines || []).map(function (r) { return String(r.no).padStart(4) + " " + r.code; }).join("\n") })
            );
          } catch (err) {
            srcHost.replaceChildren(h("div", { class: "form-err", text: "读取快照失败：" + ((err && err.message) || err) }));
          }
        },
      });
      citeBox.appendChild(h("div", { class: "cite-item" },
        h("div", { class: "filters" }, h("span", { class: "mono cite-loc", text: loc }), viewBtn),
        c.code ? h("pre", { class: "code", text: c.code }) : null,
        srcHost
      ));
    });
    sections.push(citeBox);
    var rv = item.runtime_validation;
    if ((rv && typeof rv === "object") || item.runtime_validated === true) {
      var rvBox = h("div", { class: "drawer-section" }, h("h4", { text: "运行时验证（代码写入）" }),
        h("div", { class: "sub", text: "runtime_validated = " + String(!!item.runtime_validated) }));
      if (rv && typeof rv === "object") {
        Object.keys(rv).forEach(function (k) {
          var v = rv[k];
          if (typeof v === "string" && /^[0-9a-f]{64}$/.test(v)) {
            rvBox.appendChild(h("div", {}, h("span", { class: "mono", text: k + ": " }),
              h("a", { href: "/api/runs/" + enc(item._run) + "/artifact/" + v, target: "_blank", rel: "noopener", class: "mono", text: v.slice(0, 16) + "…" })));
          } else if (v !== null && typeof v !== "object") {
            rvBox.appendChild(h("div", { class: "sub", text: k + ": " + String(v) }));
          }
        });
      }
      sections.push(rvBox);
    }

    // Human review editor (separate file, never touches agent graph/report)
    var verdictSel = h("select", { "aria-label": "人工判定" }, [h("option", { value: "", text: "未判定" })].concat(
      REVIEW_VERDICTS.map(function (p) { return h("option", { value: p[0], text: p[1] }); })
    ));
    verdictSel.value = human ? human.verdict : "";
    var noteInput = h("textarea", { rows: "3", placeholder: "人工备注（可选）" });
    noteInput.value = human ? (human.note || "") : "";
    var hrMsg = h("div", { class: "sub" });
    if (human && human.updated_at) hrMsg.textContent = "上次更新 " + fmtTime(human.updated_at);
    var saveHr = h("button", {
      type: "button", class: "btn small primary", text: "保存人工判定",
      onclick: async function () {
        if (!verdictSel.value) { hrMsg.textContent = "请选择人工判定；清除请用右侧按钮。"; return; }
        saveHr.disabled = true;
        try {
          var res = await api("/api/runs/" + enc(item._run) + "/reviews/" + enc(item.fact_id), { method: "PUT", body: { verdict: verdictSel.value, note: noteInput.value } });
          reviewStore[item._run] = reviewStore[item._run] || {};
          reviewStore[item._run][item.fact_id] = res.review;
          item._human = res.review;
          A.toast("已保存人工判定：" + reviewLabel(res.review.verdict));
          if (typeof currentRerender === "function") currentRerender();
          openDrawer(item);
        } catch (err) {
          hrMsg.textContent = "保存失败：" + ((err && err.message) || err);
          saveHr.disabled = false;
        }
      },
    });
    var clearHr = h("button", {
      type: "button", class: "btn small", text: "清除人工判定", disabled: !human,
      onclick: async function () {
        try {
          await api("/api/runs/" + enc(item._run) + "/reviews/" + enc(item.fact_id), { method: "DELETE" });
          if (reviewStore[item._run]) delete reviewStore[item._run][item.fact_id];
          item._human = null;
          A.toast("已清除人工判定");
          if (typeof currentRerender === "function") currentRerender();
          openDrawer(item);
        } catch (err) { hrMsg.textContent = "清除失败：" + ((err && err.message) || err); }
      },
    });
    sections.push(h("div", { class: "drawer-section human-review-box" },
      h("h4", { text: "人工判定（独立于 Agent 账本，不修改报告）" }),
      h("div", { class: "field" }, h("label", { text: "我的判定" }), verdictSel),
      h("div", { class: "field" }, h("label", { text: "备注" }), noteInput),
      h("div", { class: "filters" }, saveHr, clearHr, hrMsg)
    ));

    var sessionLink = h("a", { class: "btn small", href: "#/runs/" + enc(item._run) + "?tab=session", text: "查看运行会话" });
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
      runId: opts.runId || "all", bucket: "all", severity: "all", cwe: "all", file: "all",
      gate: "all", author: "all", review: "all", q: String(opts.query || "").trim().toLowerCase(),
      group: "flat", sort: "severity",
    };
    var items = [];
    var runs = [];
    reviewStore = {};

    var statsHost = h("section", { class: "stat-row" });
    var panel = h("div", { class: "panel" });
    var toolbar = h("div", { class: "panel-b" });
    var chipsHost = h("div", { class: "filters" });
    var tableHost = h("div", { class: "panel-b flush" });
    toolbar.append(chipsHost);

    var runSel = h("select", { "aria-label": "选择运行" });
    var sevSel = h("select", { "aria-label": "严重度筛选" });
    var cweSel = h("select", { "aria-label": "CWE 筛选" });
    var fileSel = h("select", { "aria-label": "文件筛选" });
    var gateSel = h("select", { "aria-label": "门禁筛选" });
    var authorSel = h("select", { "aria-label": "作者代理筛选" });
    var reviewSel = h("select", { "aria-label": "人工判定筛选" });
    var sortSel = h("select", { "aria-label": "排序方式" });
    var searchInput = h("input", { type: "text", placeholder: "搜索标题 / CWE / 文件 / fact_id / 详情", "aria-label": "搜索候选" });
    var countEl = h("span", { class: "sub result-count" });
    var groupChips = h("div", { class: "chips" });
    var exportBtn = h("button", { type: "button", class: "btn small", text: "导出 CSV", onclick: exportCsv });
    var exportMd = h("button", { type: "button", class: "btn small", text: "导出汇总 Markdown", onclick: exportMarkdown });
    var filterRow = h("div", { class: "filters findings-filters" });
    if (!embedded && !opts.runId) filterRow.appendChild(runSel);
    filterRow.append(
      h("div", { class: "search-box" },
        h("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, h("path", { d: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4" })),
        searchInput
      ),
      sevSel, cweSel, fileSel, gateSel, authorSel, reviewSel, sortSel, groupChips, countEl, exportBtn, exportMd
    );
    toolbar.appendChild(filterRow);
    panel.append(h("div", { class: "panel-h" },
      h("span", { text: embedded ? "候选列表" : "全部候选项" }),
      h("span", { class: "sub", text: "Agent 桶来自 report.findings（未经人工复核）· 人工判定独立保存" }),
      h("span", { class: "spacer" }),
      h("span", { class: "sub", id: "findingsHint", text: "数据来自真实运行报告 · 点击行查看证据" })
    ), toolbar, tableHost);
    searchInput.value = state.q;
    host.append(statsHost, panel);
    var reload = null;
    runSel.addEventListener("change", function () { state.runId = runSel.value; render(); });
    sevSel.addEventListener("change", function () { state.severity = sevSel.value; render(); });
    cweSel.addEventListener("change", function () { state.cwe = cweSel.value; render(); });
    fileSel.addEventListener("change", function () { state.file = fileSel.value; render(); });
    gateSel.addEventListener("change", function () { state.gate = gateSel.value; render(); });
    authorSel.addEventListener("change", function () { state.author = authorSel.value; render(); });
    reviewSel.addEventListener("change", function () { state.review = reviewSel.value; render(); });
    sortSel.addEventListener("change", function () { state.sort = sortSel.value; render(); });
    searchInput.addEventListener("input", function () { state.q = searchInput.value.trim().toLowerCase(); render(); });

    var GROUP_MODES = [
      { id: "flat", label: "全部发现" },
      { id: "issue", label: "按问题" },
      { id: "run", label: "按运行" },
      { id: "bucket", label: "按 Agent 桶" },
    ];
    function renderGroupChips() {
      groupChips.replaceChildren.apply(groupChips, GROUP_MODES.map(function (m) {
        return h("button", {
          type: "button", class: "chip " + (state.group === m.id ? "active" : ""), text: m.label,
          onclick: function () { state.group = m.id; render(); },
        });
      }));
    }
    function options(sel, pairs) {
      sel.replaceChildren.apply(sel, pairs.map(function (p) { return h("option", { value: p[0], text: p[1] }); }));
    }
    function humanOf(it) { return (reviewStore[it._run] || {})[it.fact_id] || null; }
    function gateStateOf(it) {
      var g = it.candidate_gate, r = it.record_gate;
      var gd = g && typeof g === "object" ? g.decision : (typeof g === "string" ? g : null);
      var rd = r && typeof r === "object" ? r.decision : (typeof r === "string" ? r : null);
      if (gd === "supported" && rd === "supported") return "dual_supported";
      if (gd === "rejected" || rd === "rejected") return "rejected";
      if (gd === "unresolved" || rd === "unresolved") return "unresolved";
      if (gd === "supported") return "candidate_only";
      if (!g && !r) return "none";
      return "other";
    }
    function issueKey(it) {
      var cwe = String(it.cwe || "无CWE").toUpperCase();
      var cs = it.citations || [];
      var f = cs.length ? String(cs[0].file || "") : "无文件";
      return cwe + "|" + f;
    }
    function filtered() {
      var out = items.filter(function (it) {
        if (state.bucket !== "all" && it._bucket !== state.bucket) return false;
        if (state.severity !== "all" && String(it.severity || "").toLowerCase() !== state.severity) return false;
        if (state.cwe !== "all" && String(it.cwe || "") !== state.cwe) return false;
        if (state.file !== "all" && String(firstCitation(it)).split(":")[0] !== state.file) return false;
        if (state.gate !== "all" && gateStateOf(it) !== state.gate) return false;
        if (state.author !== "all" && String(it.author_agent_id || "") !== state.author) return false;
        var hr = humanOf(it);
        if (state.review === "unreviewed") { if (hr) return false; }
        else if (state.review !== "all") { if (!hr || hr.verdict !== state.review) return false; }
        if (state.q) {
          var hay = [it.title, it.detail, it.cwe, it.fact_id, allCitationsText(it), it._run, it.author_agent_id, hr ? (hr.note + " " + reviewLabel(hr.verdict)) : ""].join(" ").toLowerCase();
          if (hay.indexOf(state.q) === -1) return false;
        }
        return true;
      });
      out.sort(function (a, b) {
        if (state.sort === "time") return Number(b._created || 0) - Number(a._created || 0);
        if (state.sort === "title") return String(a.title || "").localeCompare(String(b.title || ""));
        var d = (SEV_RANK[String(b.severity || "").toLowerCase()] || 0) - (SEV_RANK[String(a.severity || "").toLowerCase()] || 0);
        if (d) return d;
        return Number(b._created || 0) - Number(a._created || 0);
      });
      return out;
    }

    function exportCsv() {
      var rows = filtered();
      var header = ["severity", "cwe", "status", "agent_bucket", "agent_bucket_label", "runtime_validated", "run", "fact_id", "title", "detail", "first_location", "all_citations", "candidate_gate_decision", "candidate_gate_detail", "record_gate_decision", "record_gate_detail", "verdict_decision", "verdict_detail", "author_agent_id", "human_verdict", "human_verdict_label", "human_note", "human_updated_at"];
      var lines = [header.join(",")];
      rows.forEach(function (it) {
        var hr = humanOf(it);
        var cg = it.candidate_gate && typeof it.candidate_gate === "object" ? it.candidate_gate : {};
        var rg = it.record_gate && typeof it.record_gate === "object" ? it.record_gate : {};
        var vg = it.verdict && typeof it.verdict === "object" ? it.verdict : {};
        lines.push([
          it.severity || "", it.cwe || "", it.status || "", it._bucket, bucketMeta(it._bucket).label,
          String(!!it.runtime_validated), it._run, it.fact_id || "", it.title || "", it.detail || "",
          firstCitation(it), allCitationsText(it),
          cg.decision || "", cg.detail || "", rg.decision || "", rg.detail || "", vg.decision || "", vg.detail || "",
          it.author_agent_id || "", hr ? hr.verdict : "", hr ? reviewLabel(hr.verdict) : "", hr ? (hr.note || "") : "",
          hr && hr.updated_at ? new Date(hr.updated_at * 1000).toISOString() : "",
        ].map(csvCell).join(","));
      });
      try {
        download("agentloop-findings.csv", "\ufeff" + lines.join("\n"), "text/csv;charset=utf-8");
        A.toast("已导出 " + rows.length + " 条候选");
      } catch (e) { A.toast("导出失败：" + ((e && e.message) || e)); }
    }

    function exportMarkdown() {
      var rows = filtered();
      var byRun = {};
      rows.forEach(function (it) { (byRun[it._run] = byRun[it._run] || []).push(it); });
      var out = ["# Cairn 候选发现汇总", "", "- 导出筛选后候选数：" + rows.length + " / " + items.length, "- 口径：Agent 桶未经人工复核；人工判定独立保存在各运行 `.human_reviews.json`。", ""];
      Object.keys(byRun).sort().forEach(function (rid) {
        out.push("## 运行 `" + rid + "`（" + byRun[rid].length + " 条）", "");
        byRun[rid].forEach(function (it) {
          var hr = humanOf(it);
          var b = bucketMeta(it._bucket);
          out.push("### " + (it.title || it.fact_id) + "（" + (it.severity || "—") + " · " + (it.cwe || "—") + "）");
          out.push("- fact_id: `" + it.fact_id + "`");
          out.push("- Agent 桶: " + b.full + "；status=" + (it.status || "—"));
          out.push("- 位置: " + allCitationsText(it) + "；引用数 " + (it.citations || []).length);
          out.push("- 作者代理: " + (it.author_agent_id || "—"));
          out.push("- 初核门: " + (gateText(it.candidate_gate) || "未记录"));
          out.push("- 终核门: " + (gateText(it.record_gate) || "未记录"));
          if (it.verdict) out.push("- 最新裁决: " + gateText(it.verdict));
          if (hr) out.push("- 人工判定: " + reviewLabel(hr.verdict) + (hr.note ? " — " + hr.note : ""));
          else out.push("- 人工判定: 未判定");
          out.push("- 详情: " + (it.detail || "—"));
          out.push("");
        });
      });
      try {
        download("agentloop-findings-summary.md", out.join("\n"), "text/markdown;charset=utf-8");
        A.toast("已导出汇总 Markdown");
      } catch (e) { A.toast("导出失败：" + ((e && e.message) || e)); }
    }

    function statCard(label, value, cls, note) {
      return h("div", { class: "stat-card" },
        h("div", { class: "stat-label", text: label }),
        h("div", { class: "stat-value " + (cls || ""), text: String(value) }),
        note ? h("div", { class: "stat-note", text: note }) : null
      );
    }

    function renderStats() {
      var s = { total: items.length, confirmed: 0, needs: 0, unverified: 0, rejected: 0, critical: 0, high: 0, reviewed: 0, hConfirm: 0, hFalse: 0 };
      items.forEach(function (it) {
        if (it._bucket === "confirmed") s.confirmed++;
        else if (it._bucket === "needs_validation") s.needs++;
        else if (it._bucket === "unverified_candidates") s.unverified++;
        else if (it._bucket === "rejected") s.rejected++;
        var sv = String(it.severity || "").toLowerCase();
        if (sv in s) s[sv]++;
        var hr = humanOf(it);
        if (hr) { s.reviewed++; if (hr.verdict === "confirmed_issue") s.hConfirm++; if (hr.verdict === "false_positive") s.hFalse++; }
      });
      statsHost.replaceChildren(
        statCard("候选总数", s.total),
        statCard("Agent 已确认", s.confirmed, s.confirmed ? "ok" : "", "双门静态 · 未经人工复核"),
        statCard("待运行时验证", s.needs, s.needs ? "warn" : ""),
        statCard("未核验", s.unverified, s.unverified ? "info" : ""),
        statCard("Agent 已驳回", s.rejected, s.rejected ? "bad" : ""),
        statCard("Critical", s.critical, s.critical ? "critical" : ""),
        statCard("High", s.high, s.high ? "warn" : ""),
        statCard("人工已判", s.reviewed, s.reviewed ? "ok" : "", "确认问题 " + s.hConfirm + " · 误报 " + s.hFalse)
      );
    }

    function rowOf(it) {
      var b = bucketMeta(it._bucket);
      var hr = humanOf(it);
      var cites = it.citations || [];
      var citeDetails = h("details", { class: "inline-cites", onclick: function (ev) { ev.stopPropagation(); } },
        h("summary", { text: "引用 " + cites.length }),
        h("div", { class: "inline-cites-list" }, cites.length ? cites.map(function (c) { return h("div", { class: "mono", text: citeLoc(c) }); }) : [h("div", { class: "sub", text: "无引用" })])
      );
      return h("tr", { class: "clickable", onclick: function () { openDrawer(it); } },
        h("td", {}, pill(String(it.severity || "—").toUpperCase(), sevCls(it.severity))),
        h("td", {},
          h("div", { class: "cell-title", text: it.title || "(无标题)" }),
          h("div", { class: "cell-sub" }, (it.cwe ? it.cwe + " · " : "") + (it.fact_id || "")),
          citeDetails
        ),
        h("td", { class: "mono muted", text: firstCitation(it) }),
        h("td", {}, pill("Agent · " + b.label, b.cls), hr ? h("span", {}, " ", pill("人工·" + reviewLabel(hr.verdict), REVIEW_CLS[hr.verdict] || "")) : null),
        h("td", { class: "mono muted", text: it._run }),
        h("td", { class: "muted nowrap", text: fmtTime(it._created) }),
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
            h("th", { text: "严重度" }), h("th", { text: "候选 / 漏洞与引用" }), h("th", { text: "位置" }),
            h("th", { text: "Agent 判定 / 人工判定" }), h("th", { text: "运行" }), h("th", { text: "时间" }), h("th", { text: "操作" })
          )),
          h("tbody", {}, rows.map(rowOf))
        )
      );
    }

    function groupBar(label, count) {
      return h("div", { class: "panel-h group-bar" }, h("span", { text: label }), h("span", { class: "spacer" }), h("span", { class: "sub", text: count + " 条" }));
    }

    function render() {
      var rows = filtered();
      var counts = {};
      items.forEach(function (it) { counts[it._bucket] = (counts[it._bucket] || 0) + 1; });
      var chipList = [h("button", {
        type: "button", class: "chip " + (state.bucket === "all" ? "active" : ""), text: "全部状态 " + items.length,
        onclick: function () { state.bucket = "all"; render(); },
      })];
      BUCKETS.forEach(function (b) {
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
      ctx.setMeta("候选 " + items.length + " · Agent 已确认 " + (counts.confirmed || 0));

      if (!rows.length) {
        tableHost.replaceChildren(h("div", { class: "tbl-empty", text: items.length ? "当前筛选没有匹配的候选。试试放宽状态 / 严重度 / 运行筛选。" : "还没有可用的运行报告。先到「项目工作台」发起一次审计。" }));
        return;
      }
      if (state.group === "flat") {
        tableHost.replaceChildren(tableFor(rows));
        return;
      }
      var keyFn = state.group === "run" ? function (it) { return it._run || "—"; }
        : (state.group === "bucket" ? function (it) { return it._bucket || "—"; }
          : function (it) { return issueKey(it); });
      var keys = [];
      rows.forEach(function (it) { var k = keyFn(it); if (keys.indexOf(k) === -1) keys.push(k); });
      var wrap = h("div");
      keys.forEach(function (k) {
        var groupRows = rows.filter(function (it) { return keyFn(it) === k; });
        var label = k;
        if (state.group === "run") {
          var run = runs.filter(function (r) { return r.run_id === k; })[0];
          label = k + (run ? " · " + run.status + (run.model ? " · " + run.model : "") : "");
        } else if (state.group === "bucket") {
          label = bucketMeta(k).full;
        } else {
          label = "同一问题指纹（CWE + 首处引用文件）：" + k.replace("|", " · ");
        }
        wrap.appendChild(groupBar(label, groupRows.length));
        wrap.appendChild(tableFor(groupRows));
      });
      tableHost.replaceChildren(wrap);
    }

    async function load() {
      var runsRes = await api("/api/runs");
      runs = runsRes.runs || [];
      var runOpts = [h("option", { value: "all", text: "全部运行 (" + runs.length + ")" })];
      runs.forEach(function (r) { runOpts.push(h("option", { value: r.run_id, text: r.run_id + " · " + r.status + (r.model ? " · " + r.model : "") })); });
      if (state.runId !== "all" && !runs.some(function (r) { return r.run_id === state.runId; })) {
        runOpts.push(h("option", { value: state.runId, text: state.runId }));
      }
      runSel.replaceChildren.apply(runSel, runOpts);
      runSel.value = state.runId;
      options(sevSel, [["all", "全部严重度"]].concat(SEVS.map(function (s) { return [s, s]; })));
      sevSel.value = state.severity;
      options(sortSel, [["severity", "按严重度"], ["time", "按时间（新→旧）"], ["title", "按标题"]]);
      sortSel.value = state.sort;

      var targets = runs;
      if (opts.runId) {
        targets = runs.filter(function (r) { return r.run_id === opts.runId; });
        if (!targets.length) targets = [{ run_id: opts.runId, status: "unknown", created_at: 0 }];
      }
      // Fetch EVERY run report (no 15-run silent cap) plus per-run human review annotations.
      var reports = await Promise.allSettled(targets.map(function (r) {
        return api("/api/runs/" + encodeURIComponent(r.run_id) + "/report");
      }));
      var reviewCalls = await Promise.allSettled(targets.map(function (r) {
        return api("/api/runs/" + encodeURIComponent(r.run_id) + "/reviews");
      }));
      reviewCalls.forEach(function (res, idx) {
        if (res.status === "fulfilled" && res.value) reviewStore[targets[idx].run_id] = res.value.reviews || {};
      });
      var next = [];
      var cwes = {}, files = {}, authors = {}, gateStates = {};
      reports.forEach(function (res, idx) {
        if (res.status !== "fulfilled" || !res.value) return;
        var run = targets[idx];
        var rep = res.value;
        var findings = rep.findings || {};
        Object.keys(findings).forEach(function (bucket) {
          var arr = findings[bucket];
          if (!Array.isArray(arr)) return;
          arr.forEach(function (it) {
            var full = Object.assign({}, it, {
              _bucket: bucket, _run: run.run_id, _runStatus: run.status,
              _model: run.model || "", _created: run.created_at,
              _sourceDigest: rep.source_digest || "",
            });
            next.push(full);
            if (it.cwe) cwes[it.cwe] = true;
            var f0 = String(firstCitation(full)).split(":")[0];
            if (f0 && f0 !== "—") files[f0] = true;
            if (it.author_agent_id) authors[it.author_agent_id] = true;
            gateStates[gateStateOf(full)] = true;
          });
        });
      });
      items = next;
      if (state.cwe !== "all" && !cwes[state.cwe]) state.cwe = "all";
      if (state.file !== "all" && !files[state.file]) state.file = "all";
      if (state.author !== "all" && !authors[state.author]) state.author = "all";
      options(cweSel, [["all", "全部 CWE"]].concat(Object.keys(cwes).sort().map(function (c) { return [c, c]; })));
      cweSel.value = state.cwe;
      options(fileSel, [["all", "全部文件"]].concat(Object.keys(files).sort().map(function (f) { return [f, f]; })));
      fileSel.value = state.file;
      options(authorSel, [["all", "全部作者代理"]].concat(Object.keys(authors).sort().map(function (a) { return [a, a]; })));
      authorSel.value = state.author;
      options(gateSel, [
        ["all", "全部门禁结果"], ["dual_supported", "双门 supported"], ["candidate_only", "仅初核 supported"],
        ["unresolved", "存在 unresolved"], ["rejected", "存在 rejected"], ["none", "无门禁记录"], ["other", "其他"],
      ]);
      gateSel.value = state.gate;
      options(reviewSel, [["all", "全部人工判定"], ["unreviewed", "未人工判定"]].concat(REVIEW_VERDICTS.map(function (v) { return [v[0], "人工：" + v[1]]; })));
      reviewSel.value = state.review;
      render();
      if (opts.openFactId) {
        var target = items.filter(function (x) { return x.fact_id === opts.openFactId; })[0];
        if (target) openDrawer(target);
      }
    }
    currentRerender = render;
    // expose reload for drawer changes? render enough; no refetch needed.
    reload = load;

    var onRefresh = function () { load().catch(function (e) { A.toast("刷新失败：" + ((e && e.message) || e)); }); };
    window.addEventListener("agentloop:refresh", onRefresh);
    await load();
    return function () {
      window.removeEventListener("agentloop:refresh", onRefresh);
      currentRerender = null;
    };
  }

  A.register("findings", {
    title: "候选发现",
    render: async function (root, params) {
      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "候选发现" }),
          h("div", { class: "sub", text: "跨运行候选总览：Agent 判定桶来自 report.findings（未经人工复核）；人工判定独立保存并可筛选、导出。" })
        )
      );
      var host = h("div");
      root.replaceChildren(pageHead, host);
      return await mount(host, { runId: params.runId, embedded: false, ctx: ctx, query: params.q || "", openFactId: params.fact || "" });
    },
  });

  window.AgentloopFindings = { mount: mount, openDrawer: openDrawer, reviewStore: reviewStore };
})();
