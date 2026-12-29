/* Cross-run comparison: align findings of two runs by CWE/file/line/title heuristics. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  function enc(s) { return encodeURIComponent(String(s)); }
  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  var BUCKET_CLS = { confirmed: "ok", needs_validation: "warn", unverified_candidates: "info", rejected: "bad", needs_tiebreak: "warn" };

  function citeText(it) {
    return (it.citations || []).map(function (c) {
      return c.file + ":" + c.line_start + (c.line_end && c.line_end !== c.line_start ? "-" + c.line_end : "");
    }).join("; ") || "—";
  }
  function sideItems(items, runId, label) {
    if (!items || !items.length) return h("div", { class: "cmp-side empty-side" }, h("div", { class: "sub", text: "该侧无匹配候选" }));
    return h("div", { class: "cmp-side" }, items.map(function (it) {
      return h("div", { class: "cmp-item" },
        h("div", { class: "filters" },
          pill(label, "mono"),
          it.severity ? pill(String(it.severity).toUpperCase(), String(it.severity).toLowerCase()) : null,
          pill(it._bucket_label || it._bucket || "", BUCKET_CLS[it._bucket] || ""),
          it.cwe ? pill(it.cwe, "info") : null
        ),
        h("div", { class: "cmp-title", text: it.title || it.fact_id || "(无标题)" }),
        h("div", { class: "sub mono", text: citeText(it) }),
        h("a", { class: "btn small", href: "#/runs/" + enc(runId) + "?tab=findings&fact=" + enc(it.fact_id || ""), text: "查看候选" })
      );
    }));
  }

  A.register("compare", {
    title: "跨运行对照",
    render: async function (root) {
      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "跨运行对照" }),
          h("div", { class: "sub", text: "选择两次运行，按 CWE / 引用文件与行区间 / 标题相似度对齐同一问题，标出两次都报、仅 A 报、仅 B 报与 Agent 桶变化。启发式参考，不改写任何报告。" })
        )
      );
      var controls = h("div", { class: "panel" }, h("div", { class: "panel-b" }, h("div", { class: "filters" })));
      var statsHost = h("section", { class: "stat-row" });
      var resultHost = h("div");
      root.replaceChildren(pageHead, controls, statsHost, resultHost);
      var bar = controls.querySelector(".filters");
      var selA = h("select", { "aria-label": "运行 A" });
      var selB = h("select", { "aria-label": "运行 B" });
      var runBtn = h("button", { type: "button", class: "btn primary small", text: "开始对照" });
      bar.append(h("span", { class: "sub", text: "运行 A（基线）" }), selA, h("span", { class: "sub", text: "运行 B（对比）" }), selB, runBtn);

      var cache = { runs: [] };
      function statCard(label, value, cls, note) {
        return h("div", { class: "stat-card" },
          h("div", { class: "stat-label", text: label }),
          h("div", { class: "stat-value " + (cls || ""), text: String(value) }),
          note ? h("div", { class: "stat-note", text: note }) : null);
      }
      async function runCompare() {
        var a = selA.value, b = selB.value;
        if (!a || !b) { A.toast("请选择两次运行"); return; }
        if (a === b) { A.toast("请选择两次不同的运行（同一运行没有对照意义）"); return; }
        resultHost.replaceChildren(h("div", { class: "panel" }, h("div", { class: "empty", text: "正在对照两次运行的报告…" })));
        try {
          var res = await api("/api/compare?run_a=" + enc(a) + "&run_b=" + enc(b));
          renderResult(res);
        } catch (err) {
          resultHost.replaceChildren(h("div", { class: "panel error-panel" }, h("div", { class: "panel-b" }, h("h3", { text: "对照失败" }), h("p", { text: (err && err.message) || String(err) }))));
        }
      }
      function renderResult(res) {
        var s = res.summary || {};
        statsHost.replaceChildren(
          statCard("运行 A 候选", s.a_total, "", res.run_a),
          statCard("运行 B 候选", s.b_total, "", res.run_b),
          statCard("两次都报", s.both, s.both ? "ok" : "", "匹配组数"),
          statCard("仅 A 报", s.only_a, s.only_a ? "warn" : ""),
          statCard("仅 B 报", s.only_b, s.only_b ? "info" : ""),
          statCard("桶变化", s.bucket_changes, s.bucket_changes ? "warn" : "", "同一问题在两次运行中的 Agent 桶不同")
        );
        var groups = res.groups || [];
        var panel = h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "对照结果" }), h("span", { class: "sub", text: groups.length + " 组（两次都报 " + s.both + "）" }),
            h("span", { class: "spacer" }), h("span", { class: "sub", text: res.note || "" })
          )
        );
        var body = h("div", { class: "panel-b cmp-list" });
        if (!groups.length) body.appendChild(h("div", { class: "tbl-empty", text: "未找到可对照的候选。" }));
        groups.forEach(function (g, idx) {
          var cls = g.status === "both" ? "ok" : (g.status === "only_a" ? "warn" : "info");
          var lab = g.status === "both" ? "两次都报" : (g.status === "only_a" ? "仅 A 报" : "仅 B 报");
          var head = h("div", { class: "cmp-head" },
            h("span", { class: "mono muted", text: "#" + (idx + 1) }),
            pill(lab, cls),
            g.cwe ? pill(g.cwe, "info") : null,
            h("span", { class: "cmp-title", text: g.title || "" }),
            h("span", { class: "spacer" }),
            g.status === "both" && g.match_reason ? h("span", { class: "sub", text: g.match_reason + " · score " + g.match_score }) : null,
            g.bucket_change ? pill("桶变化：" + g.bucket_change, "warn") : null
          );
          body.appendChild(h("div", { class: "cmp-group" }, head,
            h("div", { class: "cmp-sides" }, sideItems(g.a, res.run_a, "A · " + res.run_a), sideItems(g.b, res.run_b, "B · " + res.run_b))
          ));
        });
        panel.appendChild(body);
        resultHost.replaceChildren(panel);
      }
      var runsRes = await api("/api/runs");
      cache.runs = runsRes.runs || [];
      function fill(sel, prefer) {
        sel.replaceChildren.apply(sel, cache.runs.map(function (r) {
          return h("option", { value: r.run_id, text: r.run_id + " · " + r.status + (r.model ? " · " + r.model : "") });
        }));
        if (prefer && cache.runs.some(function (r) { return r.run_id === prefer; })) sel.value = prefer;
      }
      fill(selA, cache.runs[1] ? cache.runs[1].run_id : "");
      fill(selB, cache.runs[0] ? cache.runs[0].run_id : "");
      runBtn.addEventListener("click", runCompare);
      ctx.setMeta("跨运行对照 · " + cache.runs.length + " 次运行");
      if (cache.runs.length >= 2) await runCompare();
      else resultHost.replaceChildren(h("div", { class: "panel" }, h("div", { class: "empty", text: "至少需要两次运行才能对照。" })));
    },
  });
})();
