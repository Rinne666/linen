/* Cross-run comparison: two picker cards, plain-language verdict, and a new/removed/persisting diff table. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;

  function enc(s) { return encodeURIComponent(String(s)); }
  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  var BUCKET_CLS = { confirmed: "ok", needs_validation: "warn", unverified_candidates: "info", rejected: "bad", needs_tiebreak: "warn" };

  function candCount(r) {
    var cc = (r && r.candidate_counts) || {};
    return Object.keys(cc).reduce(function (a, k) { return a + Number(cc[k] || 0); }, 0);
  }
  function highCount(r) {
    var sc = (r && r.severity_counts) || {};
    return Number(sc.critical || 0) + Number(sc.high || 0);
  }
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
          it.severity ? pill(U.sevLabel(it.severity), U.sevCls(it.severity)) : null,
          pill(it._bucket_label || it._bucket || "", BUCKET_CLS[it._bucket] || ""),
          it.cwe ? h("span", { class: "raw-tag", text: it.cwe }) : null
        ),
        h("div", { class: "cmp-title", text: it.title || "(无标题)" }),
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
          h("div", { class: "sub", text: "选择两次运行，按 CWE / 引用文件与行区间 / 标题相似度对齐同一问题；只读对照，不改写任何报告。" })
        )
      );
      var pickerHost = h("div", { class: "cmp-pickers" });
      var statsHost = h("section", { class: "stat-row kpi-row" });
      var resultHost = h("div");
      var actionsHost = h("div", { class: "page-actions", style: "margin:6px 0 14px" });
      root.replaceChildren(pageHead, pickerHost, actionsHost, statsHost, resultHost);

      var cache = { runs: [] };
      var selA = h("select", { "aria-label": "基线运行 A" });
      var selB = h("select", { "aria-label": "对比运行 B" });
      var runBtn = h("button", { type: "button", class: "btn primary small", text: "开始对照" });
      var swapBtn = h("button", { type: "button", class: "btn small", text: "⇄ 交换 A / B" });
      actionsHost.append(runBtn, swapBtn);

      function runById(id) { return cache.runs.filter(function (r) { return r.run_id === id; })[0] || null; }
      function fill(sel, prefer) {
        sel.replaceChildren.apply(sel, cache.runs.map(function (r) {
          return h("option", { value: r.run_id, text: U.runLabel(r) });
        }));
        if (prefer && cache.runs.some(function (r) { return r.run_id === prefer; })) sel.value = prefer;
      }
      function pickerCard(roleTitle, tip, sel) {
        var info = h("div", { class: "cmp-info" });
        function paint() {
          var r = runById(sel.value);
          if (!r) { info.replaceChildren(h("div", { class: "sub", text: "未选择运行" })); return; }
          info.replaceChildren(
            h("div", { class: "cmp-info-goal", title: r.goal || "", text: r.goal || "(未设置审计目标)" }),
            h("div", { class: "cmp-info-grid" },
              h("span", {}, "时间：", h("b", { text: U.fmtTime(r.created_at) })),
              h("span", {}, "目标：", h("b", { text: U.targetName(r) })),
              h("span", {}, "候选：", h("b", { class: "mono", text: String(candCount(r)) })),
              h("span", {}, "已确认：", h("b", { class: "mono", text: String(Number((r.candidate_counts || {}).confirmed || 0)) })),
              h("span", {}, "高危/严重：", h("b", { class: "mono", text: String(highCount(r)) })),
              h("span", {}, "状态：", h("b", { text: U.statusText(r.status) }))
            )
          );
        }
        sel.addEventListener("change", paint);
        return { node: h("div", { class: "panel cmp-picker" },
          h("div", { class: "cmp-picker-h" }, h("span", { class: "cmp-role " + (roleTitle.indexOf("A") >= 0 ? "role-a" : "role-b"), text: roleTitle }), h("span", { class: "sub", text: tip })),
          h("div", { class: "panel-b" }, h("div", { class: "field", style: "margin-bottom:8px" }, h("label", { text: "选择运行" }), sel), info)
        ), paint: paint };
      }
      var cardA = pickerCard("基线 A", "对照前", selA);
      var cardB = pickerCard("对比 B", "对照后", selB);
      pickerHost.append(cardA.node, cardB.node);

      function statCard(label, value, cls, note) {
        return h("div", { class: "stat-card" },
          h("div", { class: "stat-label", text: label }),
          h("div", { class: "stat-value " + (cls || ""), text: String(value) }),
          note ? h("div", { class: "stat-note", text: note }) : null
        );
      }

      async function runCompare() {
        var a = selA.value, b = selB.value;
        if (!a || !b) { A.toast("请选择两次运行"); return; }
        if (a === b) { A.toast("请选择两次不同的运行（同一运行没有对照意义）"); return; }
        resultHost.replaceChildren(h("div", { class: "panel state-panel" }, h("div", { class: "state-box" },
          h("div", { class: "state-title", text: "正在对照两次运行…" }),
          h("div", { class: "state-desc", text: "对齐候选并计算新增、消失、持续与状态变化。" })
        )));
        try {
          var res = await api("/api/compare?run_a=" + enc(a) + "&run_b=" + enc(b));
          renderResult(res);
        } catch (err) {
          resultHost.replaceChildren(h("div", { class: "panel error-panel" }, h("div", { class: "panel-b" },
            h("h3", { text: "对照失败" }), h("p", { text: (err && err.message) || String(err) }))));
        }
      }

      function changePills(g) {
        var out = [];
        if (g.bucket_change) out.push(pill("状态：" + g.bucket_change, "warn"));
        if (g.severity_change) out.push(pill("严重程度：" + g.severity_change, "info"));
        return out;
      }

      function renderResult(res) {
        var s = res.summary || {};
        var groups = res.groups || [];
        var identical = !!s.identical || (Number(s.only_a || 0) === 0 && Number(s.only_b || 0) === 0 && Number(s.bucket_changes || 0) === 0 && Number(s.severity_changes || 0) === 0);
        var changes = Number(s.bucket_changes || 0) + Number(s.severity_changes || 0);
        statsHost.replaceChildren(
          statCard("持续问题", s.both, s.both ? "ok" : "", "两次都出现的同一问题"),
          statCard("新增（仅 B）", s.only_b, s.only_b ? "info" : "", "B 报出、A 未报"),
          statCard("消失（仅 A）", s.only_a, s.only_a ? "warn" : "", "A 报出、B 未再报"),
          statCard("状态 / 严重度变化", changes, changes ? "warn" : "", "状态变化 " + Number(s.bucket_changes || 0) + " · 严重度变化 " + Number(s.severity_changes || 0))
        );
        var verdictText = identical
          ? "两次结果无差异：" + s.a_total + " 条候选全部对齐，未发现新增、消失、状态或严重度变化。"
          : "对比 B 相对基线 A：新增 " + s.only_b + " 条、消失 " + s.only_a + " 条、持续 " + s.both + " 条；其中 " +
            Number(s.bucket_changes || 0) + " 条状态变化、" + Number(s.severity_changes || 0) + " 条严重度变化。";
        var verdict = h("div", { class: "cmp-verdict " + (identical ? "is-same" : "is-diff") },
          h("div", { class: "cmp-verdict-title", text: identical ? "两次结果无差异" : "发现差异" }),
          h("div", { class: "cmp-verdict-text", text: verdictText }),
          h("div", { class: "sub", text: "基线 A：" + (runById(res.run_a) ? U.runLabel(runById(res.run_a)) : res.run_a) + " · 对比 B：" + (runById(res.run_b) ? U.runLabel(runById(res.run_b)) : res.run_b) })
        );

        var TYPE_LABEL = { both: "持续", only_a: "消失", only_b: "新增" };
        var TYPE_CLS = { both: "ok", only_a: "warn", only_b: "info" };
        var rows = groups.map(function (g) {
          var aIt = (g.a || [])[0] || null;
          var bIt = (g.b || [])[0] || null;
          var it = bIt || aIt || {};
          var sev = U.sevKey((bIt || aIt || {}).severity);
          var aBucket = aIt ? U.bucketMeta(aIt._bucket).label : "—";
          var bBucket = bIt ? U.bucketMeta(bIt._bucket).label : "—";
          var targetRun = bIt ? res.run_b : res.run_a;
          var fid = it.fact_id || "";
          return h("tr", {},
            h("td", {}, pill(TYPE_LABEL[g.status] || g.status, TYPE_CLS[g.status] || "")),
            h("td", { class: "nowrap" }, pill(U.sevLabel(it.severity), sev)),
            h("td", { class: "col-main" },
              h("div", { class: "cell-title cell-ellipsis", title: g.title || "", text: g.title || "(无标题)" }),
              h("div", { class: "cell-sub" }, (g.cwe || "") + (g.location ? " · " + g.location : "")),
              g.status === "both" && g.match_reason ? h("div", { class: "cell-sub", text: "匹配依据：" + g.match_reason + " · 相似度 " + g.match_score }) : null,
              changePills(g).length ? h("div", { class: "filters", style: "margin-top:4px" }, changePills(g)) : null
            ),
            h("td", { class: "nowrap", text: aBucket }),
            h("td", { class: "nowrap", text: bBucket }),
            h("td", { class: "cell-actions sticky-actions" },
              fid ? h("a", { class: "btn small", href: "#/runs/" + enc(targetRun) + "?tab=findings&fact=" + enc(fid), text: "查看" }) : h("span", { class: "sub", text: "—" })
            )
          );
        });
        var tablePanel = h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "差异明细" }), h("span", { class: "sub", text: groups.length + " 组" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "启发式对齐，仅作人工参考" })
          ),
          groups.length ? h("div", { class: "tbl-wrap" },
            h("table", { class: "tbl cmp-table" },
              h("thead", {}, h("tr", {},
                h("th", { text: "类型" }), h("th", { text: "严重程度" }), h("th", { text: "发现" }),
                h("th", { text: "A 状态" }), h("th", { text: "B 状态" }), h("th", { class: "cell-actions sticky-actions", text: "操作" })
              )),
              h("tbody", {}, rows)
            )
          ) : h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "未找到可对照的候选" }),
            h("div", { class: "state-desc", text: "两次运行的报告中没有候选，或尚未完成报告生成。" })
          )
        );

        var detailsBody = h("div", { class: "cmp-list" });
        groups.forEach(function (g, idx) {
          var lab = g.status === "both" ? "持续" : (g.status === "only_a" ? "仅 A 报（消失）" : "仅 B 报（新增）");
          var head = h("div", { class: "cmp-head" },
            h("span", { class: "mono muted", text: "#" + (idx + 1) }),
            pill(lab, TYPE_CLS[g.status] || ""),
            g.cwe ? h("span", { class: "raw-tag", text: g.cwe }) : null,
            h("span", { class: "cmp-title", text: g.title || "" }),
            h("span", { class: "spacer" }),
            g.status === "both" && g.match_reason ? h("span", { class: "sub", text: g.match_reason + " · 相似度 " + g.match_score }) : null,
            g.bucket_change ? pill("状态：" + g.bucket_change, "warn") : null,
            g.severity_change ? pill("严重程度：" + g.severity_change, "info") : null
          );
          detailsBody.appendChild(h("div", { class: "cmp-group" }, head,
            h("div", { class: "cmp-sides" }, sideItems(g.a, res.run_a, "A · 基线"), sideItems(g.b, res.run_b, "B · 对比"))
          ));
        });
        var details = h("details", { class: "cmp-side-details" },
          h("summary", { text: "逐条双侧证据对照（" + groups.length + " 组）" }),
          detailsBody
        );

        resultHost.replaceChildren(verdict, tablePanel, details);
        if (res.note) resultHost.appendChild(h("div", { class: "sub", style: "margin-top:6px", text: res.note }));
      }

      var runsRes = await api("/api/runs");
      cache.runs = runsRes.runs || [];
      fill(selA, cache.runs[1] ? cache.runs[1].run_id : "");
      fill(selB, cache.runs[0] ? cache.runs[0].run_id : "");
      cardA.paint(); cardB.paint();
      selA.addEventListener("change", cardA.paint);
      selB.addEventListener("change", cardB.paint);
      runBtn.addEventListener("click", runCompare);
      swapBtn.addEventListener("click", function () {
        var tmp = selA.value; selA.value = selB.value; selB.value = tmp;
        cardA.paint(); cardB.paint(); runCompare();
      });
      ctx.setMeta("跨运行对照 · " + cache.runs.length + " 次运行");
      if (cache.runs.length >= 2) await runCompare();
      else resultHost.replaceChildren(h("div", { class: "panel state-panel" }, h("div", { class: "state-box" },
        h("div", { class: "state-title", text: "至少需要两次运行才能对照" }),
        h("div", { class: "state-desc", text: "先到项目工作台创建项目并发起审计，产生两次及以上运行后再回来对比。" }),
        h("div", { class: "state-actions" }, h("a", { class: "btn primary", href: "#/workbench?new=1", text: "＋ 新建项目" }))
      )));
    },
  });
})();
