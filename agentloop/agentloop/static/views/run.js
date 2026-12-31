/* Run detail: sticky summary header, 5 tabs (overview/findings/report/process/logs), vertical stage timeline, structured logs. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;

  var TABS = [
    { id: "overview", label: "概览" },
    { id: "findings", label: "发现" },
    { id: "report", label: "报告" },
    { id: "process", label: "过程" },
    { id: "logs", label: "日志" },
  ];
  var TAB_ALIAS = { session: "process", graph: "process", events: "logs" };
  var STAGE_STATE = { recorded: "已完成", running: "进行中", not_recorded: "未记录", skipped: "跳过", pending: "待开始" };
  var KEY_TOOLS = {
    report_fact: true, verify_runtime: true, finish_subagent: true, spawn_subagent: true,
    spawn_subagents: true, spawn_reviewers: true, finish: true,
  };
  var STAGE_ROLES = {
    recon: "侦察", coverage: "侦察 / 主控", hunt: "猎查 / 追踪", critic: "复盘",
    candidate_review: "初核", record_review: "终核 / 终验 / 复现", report: "主控",
  };

  function fmtTime(ts) { return U.fmtTime(ts); }
  function fmtClock(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "";
    return new Date(n * 1000).toLocaleTimeString("zh-CN", { hour12: false });
  }
  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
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
    if (a.needs_final_review != null) parts.push("needs_final_review=" + a.needs_final_review);
    if (a.gate) parts.push("gate=" + a.gate);
    if (a.residual_risk != null) parts.push("residual_risk=" + a.residual_risk);
    if (!parts.length) parts = Object.keys(a).slice(0, 3).map(function (k) { return k + "=" + String(a[k]).slice(0, 26); });
    var s = parts.join(" · ") || "{}";
    return s.length > 112 ? s.slice(0, 110) + "…" : s;
  }
  function summarizeEvent(ev) {
    var p = ev.payload || {};
    if (ev.type === "agent.step") {
      var calls = (p.tool_calls || []).map(function (c) { return c.name; }).join(",");
      return U.kindLabel(p.kind || "step") + (p.step_no != null ? " #" + p.step_no : "") + (calls ? " · " + calls : "") + (p.text ? " · " + String(p.text).slice(0, 400) : "");
    }
    if (ev.type === "agent.progress") {
      var tk = p.tokens && p.tokens.total != null ? p.tokens.total : null;
      return "已用步骤 " + (p.steps_used != null ? p.steps_used : "—") + " · 工具调用 " + (p.tool_calls != null ? p.tool_calls : "—") + (tk != null ? " · 令牌用量 " + tk : "") + (p.files_read_count != null ? " · 已读文件 " + p.files_read_count : "");
    }
    if (ev.type === "agent.spawned") return U.roleLabel(p.node && p.node.role) + " · " + String((p.node && (p.node.mission || p.node.label)) || "").slice(0, 90);
    if (ev.type === "agent.finished") return U.roleLabel(p.role) + " · " + U.statusText(p.state) + " · " + String(p.summary || "").slice(0, 70);
    if (ev.type === "run.created") return "运行已创建 · 模型 " + (p.model || "—") + " · 目标 " + String(p.goal || "").slice(0, 60);
    if (ev.type === "run.finished") return "运行结束：" + U.statusText(p.status) + (p.stop_reason ? " · 原因 " + U.enumLabel(p.stop_reason) : "");
    if (ev.type === "fact.added") {
      var n = p.node || {};
      var label = [U.factTypeLabel(n.fact_type || ""), n.title || n.label || ""].filter(Boolean).join(" · ");
      return label || "新增事实";
    }
    if (ev.type === "fact.rejected") {
      return "引用被拒绝（" + (p.reason || "未知原因") + "）" + (p.detail ? "：" + String(p.detail) : "");
    }
    if (ev.type === "agent.phase") return "阶段推进 · " + (p.phase === "done" ? "已完成" : (p.phase || p.stage || "—")) + (p.detail ? " · " + String(p.detail).slice(0, 70) : "");
    if (ev.type === "agent.checkpoint") return "阶段检查点 · 步骤 " + (p.step_no != null ? p.step_no : "—") + (p.phase ? " · " + (p.phase === "done" ? "已完成" : p.phase) : "");
    if (ev.type === "agent.telemetry") return "运行度量" + (p.tokens && p.tokens.total != null ? " · 令牌 " + p.tokens.total : "");
    if (ev.type === "agent.interrupted") return "代理中断" + (p.reason ? " · " + U.enumLabel(p.reason) : "");
    if (ev.type === "candidate.deduplicated") return "候选去重 · " + (p.title || "与已有候选重复");
    if (ev.type === "injection.resisted") return "注入抵抗" + (p.detail || p.reason ? " · " + String(p.detail || p.reason).slice(0, 70) : "");
    if (ev.type === "memory.recalled") return "召回记忆";
    if (ev.type === "skill.used") return "技能调用 · " + (p.skill || "") + (p.action ? " · " + p.action : "");
    // Unknown internal events stay collapsed: raw fields only behind the "原始 JSON" toggle.
    var keys = Object.keys(p || {});
    return "内部字段已折叠（" + keys.length + " 项），展开「原始 JSON」查看。";
  }
  function eventLevel(ev) {
    var p = ev.payload || {};
    if (p.error) return { label: "错误", cls: "bad", rank: 3 };
    if (ev.type === "run.finished") {
      if (p.status === "incomplete" || p.status === "failed" || p.status === "error") return { label: "错误", cls: "bad", rank: 3 };
      if (p.status === "completed_with_residuals" || p.status === "stopped" || p.status === "cancelled" || p.status === "timeout") return { label: "警告", cls: "warn", rank: 2 };
    }
    if (ev.type === "agent.finished") {
      if (p.state === "failed" || p.state === "error") return { label: "错误", cls: "bad", rank: 3 };
      if (p.state === "cancelled" || p.state === "stopped" || p.state === "timeout") return { label: "警告", cls: "warn", rank: 2 };
    }
    if (/error|failed|rejected/.test(String(ev.type || ""))) return { label: "警告", cls: "warn", rank: 2 };
    return { label: "信息", cls: "info", rank: 1 };
  }
  function eventSource(ev) {
    var p = ev.payload || {};
    if (p.role) return { label: U.roleLabel(p.role), raw: String(p.role) };
    if (p.agent_id) return { label: "子代理", raw: String(p.agent_id) };
    if (p.node && (p.node.id || p.node.role)) {
      if (p.node.role) return { label: U.roleLabel(p.node.role), raw: String(p.node.role) };
      return { label: "子代理", raw: String(p.node.id) };
    }
    if (ev.type === "run.created" || ev.type === "run.finished") return { label: "系统", raw: "system" };
    return { label: p.author ? String(p.author) : "系统", raw: String(p.author || "system") };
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

  async function mountEventView(host, opts) {
    opts = opts || {};
    var events = await loadAllEvents(opts.runId);
    var logs = events.map(function (ev) {
      var level = eventLevel(ev);
      var payload = ev.payload || {};
      var raw = "";
      try { raw = JSON.stringify(payload, null, 2); } catch (e) { raw = String(payload); }
      return {
        seq: ev.seq, ts: ev.created_at, type: ev.type, level: level, source: eventSource(ev),
        message: U.maskEnums(summarizeEvent(ev)), full: U.maskEnums(summarizeEvent(ev)), raw: raw,
      };    });
    var state = { level: "all", q: "" };
    var expandedSeqs = {};
    var levelSel = h("select", { "aria-label": "日志级别" },
      h("option", { value: "all", text: "全部级别" }),
      h("option", { value: "错误", text: "错误" }),
      h("option", { value: "警告", text: "警告" }),
      h("option", { value: "信息", text: "信息" })
    );
    var searchInput = h("input", { type: "text", "aria-label": "搜索日志", placeholder: "搜索消息 / 来源 / 事件类型 / JSON" });
    var countEl = h("span", { class: "sub result-count" });
    var tableHost = h("div", { class: "panel-b flush" });
    var LEVEL_ORDER = { "错误": 3, "警告": 2, "信息": 1 };

    function paint() {
      var q = state.q;
      var list = logs.filter(function (lg) {
        if (state.level !== "all" && lg.level.label !== state.level) return false;
        if (q && ([lg.message, lg.source.label, lg.source.raw, lg.type, lg.level.label, lg.raw].join(" ").toLowerCase().indexOf(q) === -1)) return false;
        return true;
      }).slice().reverse().slice(0, 400);
      var hasFilter = state.level !== "all" || !!q;
      countEl.textContent = (hasFilter ? "显示 " + list.length : "共 " + logs.length) + " 条（最新在前）";
      if (!list.length) {
        tableHost.replaceChildren(h("div", { class: "state-box" },
          h("div", { class: "state-title", text: logs.length ? "当前筛选没有匹配日志" : "这次运行还没有日志事件" }),
          h("div", { class: "state-desc", text: logs.length ? "试试放宽级别或清空搜索关键词。" : "运行开始后会按事件账本记录每一步。" })
        ));
        return;
      }
      var tbody = h("tbody");
      list.forEach(function (lg) {
        var detailRow = null;
        var toggle = h("button", {
          type: "button",
          class: "link-btn json-toggle",
          "aria-expanded": expandedSeqs[lg.seq] ? "true" : "false",
          text: expandedSeqs[lg.seq] ? "收起" : "展开",
          onclick: function () {
            if (detailRow && detailRow.parentNode) {
              detailRow.parentNode.removeChild(detailRow);
              detailRow = null;
              delete expandedSeqs[lg.seq];
              toggle.textContent = "展开";
              toggle.setAttribute("aria-expanded", "false");
            } else {
              detailRow = h("tr", { class: "log-json-row" },
                h("td", { colspan: 6 },
                  h("div", { class: "log-msg-full" },
                    h("b", { text: "消息全文：" }),
                    h("div", { text: lg.full || lg.message })
                  ),
                  h("pre", { class: "code log-json-pre", text: lg.raw })
                )
              );
              tr.parentNode.insertBefore(detailRow, tr.nextSibling);
              expandedSeqs[lg.seq] = true;
              toggle.textContent = "收起";
              toggle.setAttribute("aria-expanded", "true");
            }
          },
        });
        var tr = h("tr", {},
          h("td", { class: "muted log-time", title: "seq " + lg.seq, text: fmtTime(lg.ts) }),
          h("td", {}, pill(lg.level.label, lg.level.cls)),
          h("td", { class: "muted" }, h("div", { class: "cell-ellipsis", title: lg.source.raw, text: lg.source.label })),
          h("td", { class: "muted" }, h("div", { class: "cell-ellipsis", title: lg.type, text: U.eventTypeLabel(lg.type) })),
          h("td", {}, h("div", { class: "cell-ellipsis log-msg", title: lg.full || lg.message, text: lg.message })),
          h("td", { class: "sticky-actions log-json-cell" }, toggle)
        );
        tbody.appendChild(tr);
        if (expandedSeqs[lg.seq]) {
          detailRow = h("tr", { class: "log-json-row" },
            h("td", { colspan: 6 },
              h("div", { class: "log-msg-full" },
                h("b", { text: "消息全文：" }),
                h("div", { text: lg.full || lg.message })
              ),
              h("pre", { class: "code log-json-pre", text: lg.raw })
            )
          );
          tbody.appendChild(detailRow);
        }
      });
      tableHost.replaceChildren(h("div", { class: "tbl-wrap" },
        h("table", { class: "tbl log-table" },
          h("thead", {}, h("tr", {},
            h("th", { text: "时间" }), h("th", { text: "级别" }), h("th", { text: "来源" }),
            h("th", { text: "事件" }), h("th", { text: "消息" }),
            h("th", { class: "sticky-actions log-json-cell", title: "原始 JSON（技术字段）", text: "原始 JSON" })
          )),
          tbody
        )
      ));
    }
    levelSel.addEventListener("change", function () { state.level = levelSel.value; paint(); });
    searchInput.addEventListener("input", function () { state.q = searchInput.value.trim().toLowerCase(); paint(); });
    host.replaceChildren(h("div", { class: "panel" },
      h("div", { class: "panel-h" }, h("span", { text: "事件日志", title: "append-only 事件账本 · 触发器禁改删" }), h("span", { class: "spacer" }), countEl),
      h("div", { class: "panel-b" }, h("div", { class: "filters findings-filters" },
        h("div", { class: "search-box" }, h("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, h("path", { d: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4" })), searchInput),
        levelSel
      )),
      tableHost
    ));
    paint();
    return function () {};
  }
  window.AgentloopEventView = { mount: mountEventView };

  // ---------- Safe Markdown renderer (no innerHTML) ----------
  function appendInline(parent, text) {
    var s = String(text || "");
    var re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
    var last = 0, m;
    while ((m = re.exec(s))) {
      if (m.index > last) parent.appendChild(document.createTextNode(s.slice(last, m.index)));
      var tok = m[0];
      if (tok.charAt(0) === "`") parent.appendChild(h("code", { text: tok.slice(1, -1) }));
      else parent.appendChild(h("strong", { text: tok.slice(2, -2) }));
      last = m.index + tok.length;
    }
    if (last < s.length) parent.appendChild(document.createTextNode(s.slice(last)));
  }
  function renderBlocks(lines) {
    var frag = document.createDocumentFragment();
    var i = 0;
    while (i < lines.length) {
      var line = lines[i];
      if (!line.trim()) { i++; continue; }
      if (/^```/.test(line.trim())) {
        var code = [];
        i++;
        while (i < lines.length && !/^```/.test(lines[i].trim())) { code.push(lines[i]); i++; }
        i++;
        frag.appendChild(h("pre", { class: "code", text: code.join("\n") }));
        continue;
      }
      var hm = /^(#{1,4})\s+(.*)$/.exec(line);
      if (hm) {
        var lvl = hm[1].length;
        var tag = lvl <= 1 ? "h2" : (lvl === 2 ? "h2" : (lvl === 3 ? "h3" : "h4"));
        var hd = h(tag, { class: "md-h" });
        appendInline(hd, hm[2]);
        frag.appendChild(hd);
        i++;
        continue;
      }
      if (/^\s*[-*]\s+/.test(line)) {
        var ul = h("ul", { class: "md-list" });
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          var li = h("li", {});
          appendInline(li, lines[i].replace(/^\s*[-*]\s+/, ""));
          ul.appendChild(li);
          i++;
        }
        frag.appendChild(ul);
        continue;
      }
      if (/^\s*\d+[.)]\s+/.test(line)) {
        var ol = h("ol", { class: "md-list" });
        while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
          var li2 = h("li", {});
          appendInline(li2, lines[i].replace(/^\s*\d+[.)]\s+/, ""));
          ol.appendChild(li2);
          i++;
        }
        frag.appendChild(ol);
        continue;
      }
      var para = [];
      while (i < lines.length && lines[i].trim() && !/^```/.test(lines[i].trim()) && !/^#{1,4}\s+/.test(lines[i]) && !/^\s*[-*]\s+/.test(lines[i]) && !/^\s*\d+[.)]\s+/.test(lines[i])) {
        para.push(lines[i]);
        i++;
      }
      var p = h("p", { class: "md-p" });
      appendInline(p, para.join(" "));
      frag.appendChild(p);
    }
    return frag;
  }
  function friendlyTitle(title) {
    var t = String(title || "");
    if (t.indexOf("双重复核确认") === 0) return "已确认（双重复核）";
    if (t.indexOf("复核未决") === 0) return "待运行时验证（复核未决）";
    if (t.indexOf("未完成独立双门复核") === 0) return "未核验（未完成双门复核）";
    if (t.indexOf("已被独立复核驳回") === 0) return "已驳回（误报排除）";
    if (t.indexOf("边界与限制") === 0) return "边界与限制";
    return t.replace(/\s*（[^（）]*[A-Za-z_=]+[^（）]*）/g, "").trim() || t;
  }
  function renderReportMarkdown(md, runId) {
    var lines = String(md || "").split("\n");
    var sections = [];
    var cur = null;
    var preamble = [];
    lines.forEach(function (line) {
      var hm = /^(##|###)\s+(.*)$/.exec(line);
      if (hm && (hm[1] === "##" || !sections.length)) {
        cur = { title: hm[2], lines: [] };
        sections.push(cur);
      } else if (cur) cur.lines.push(line);
      else preamble.push(line);
    });
    var toc = h("div", { class: "md-toc" }, h("div", { class: "md-toc-title", text: "目录" }));
    var body = h("div", { class: "md-view" });
    if (preamble.join("").trim()) {
      var intro = h("div", { class: "md-intro" }, renderBlocks(preamble));
      body.appendChild(intro);
    }
    sections.forEach(function (sec, idx) {
      var sid = "md-sec-" + idx;
      var text = sec.lines.join("\n");
      var facts = [];
      var re = /`(f_[0-9a-f]{6,})`/g, m;
      while ((m = re.exec(text))) { if (facts.indexOf(m[1]) === -1) facts.push(m[1]); }
      var countM = /（(\d+)）\s*$/.exec(sec.title);
      var display = friendlyTitle(sec.title);
      if (countM) display = display.replace(/（\d+）\s*$/, "").trim();
      var tocBtn = h("button", {
        type: "button", class: "link-btn md-toc-link",
        text: (idx + 1) + ". " + display + (countM ? "（" + countM[1] + "）" : ""),
        onclick: function () {
          var target = document.getElementById(sid);
          if (target) { target.open = true; target.scrollIntoView({ behavior: "smooth", block: "start" }); }
        },
      });
      toc.appendChild(tocBtn);
      var det = h("details", { class: "md-section", id: sid, open: idx === 0 || sections.length <= 2 },
        h("summary", {},
          h("span", { class: "md-sec-title", text: display }),
          countM ? pill(countM[1] + " 条", Number(countM[1]) ? "info" : "") : null,
          facts.length ? h("span", { class: "md-fact-links" }, facts.slice(0, 6).map(function (fid) {
            return h("a", { class: "btn small md-jump", href: "#/runs/" + encodeURIComponent(runId) + "?tab=findings&fact=" + encodeURIComponent(fid), text: "候选 " + fid.slice(0, 10), onclick: function (ev) { ev.stopPropagation(); } });
          })) : null
        ),
        h("div", { class: "md-section-body" }, renderBlocks(sec.lines))
      );
      body.appendChild(det);
    });
    if (!sections.length) body.appendChild(renderBlocks(lines));
    return { toc: toc, body: body };
  }

  function phasePills(brief) {
    var defs = [
      { key: "recon", label: "侦察" },
      { key: "critic", label: "覆盖复盘" },
      { key: "final_verify", label: "独立终验" },
    ];
    return defs.map(function (d) {
      var st = brief ? brief[d.key] : "open";
      var vac = d.key === "final_verify" && st === "met" && Number(brief.final_verify_required_count || 0) === 0;
      var label = vac ? "无需终验" : (st === "met" ? "已完成" : "待完成");
      var cls = vac ? "info" : (st === "met" ? "ok" : "warn");
      var tip = d.key === "final_verify"
        ? ("已终验 " + Number(brief.final_verify_verified_count || 0) + " / " + Number(brief.final_verify_required_count || 0) + " 条 confirmed 候选" + (brief.final_verify_missing_count ? " · 缺 " + brief.final_verify_missing_count + " 条" : ""))
        : U.phaseStatusLabel(st);
      return h("span", { class: "pill " + cls, title: tip, text: d.label + " · " + label });
    });
  }
  function phaseBriefText(brief) {
    if (!brief) return "未记录阶段义务";
    var missing = brief.open_phases || [];
    if (!missing.length) return "全部阶段义务已满足（侦察 / 覆盖复盘 / 独立终验）";
    return "待补阶段：" + missing.map(function (p) { return U.phaseLabel(p); }).join("、");
  }
  function phasePanel(brief, compact) {
    if (!brief) return null;
    var openN = (brief.open_phases || []).length;
    return h("div", { class: "panel phase-panel" },
      h("div", { class: "panel-h" },
        h("span", { text: "阶段义务" }),
        h("span", { class: "sub", text: "phase_obligations · 由代码从图证据推导，finish 前必须满足" }),
        h("span", { class: "spacer" }),
        pill(brief.all_met ? "全部满足" : "未完成 " + openN + " 项", brief.all_met ? "ok" : "warn")
      ),
      h("div", { class: "panel-b" },
        h("div", { class: "filters" },
          phasePills(brief),
          h("span", { class: "sub", text: phaseBriefText(brief) }),
          brief.final_verify_required_count != null
            ? h("span", { class: "sub", text: "独立终验 " + Number(brief.final_verify_verified_count || 0) + " / " + Number(brief.final_verify_required_count || 0) + " · 待终验 " + Number(brief.final_verify_missing_count || 0) })
            : null
        )
      )
    );
  }
  function stageTimeline(stages, compact) {
    var list = h("div", { class: "v-timeline" + (compact ? " compact" : "") });
    if (!stages.length) return h("div", { class: "state-box" }, h("div", { class: "state-title", text: "尚未记录阶段状态" }), h("div", { class: "state-desc", text: "运行开始后按八阶段逐步记录。" }));
    stages.forEach(function (stg, idx) {
      var cls = stg.state === "recorded" ? "done" : (stg.state === "running" ? "active" : (stg.state === "skipped" ? "skipped" : "pending"));
      var fc = (stg.counts && stg.counts.facts != null) ? stg.counts.facts : (stg.fact_ids || []).length;
      var tc = (stg.counts && stg.counts.tasks != null) ? stg.counts.tasks : (stg.intent_ids || []).length;
      list.appendChild(h("div", { class: "vt-item " + cls },
        h("div", { class: "vt-marker", text: "0" + (idx + 1) }),
        h("div", { class: "vt-card" },
          h("div", { class: "vt-head" },
            h("span", { class: "vt-title", text: stg.title || stg.id }),
            pill(STAGE_STATE[stg.state] || U.statusText(stg.state), cls === "done" ? "ok" : (cls === "active" ? "info" : ""))
          ),
          h("div", { class: "vt-meta" },
            h("span", { text: "事实 " + fc }),
            compact ? null : h("span", { text: "任务 " + tc }),
            STAGE_ROLES[stg.id] ? h("span", { text: "负责角色：" + STAGE_ROLES[stg.id] }) : null
          )
        )
      ));
    });
    return list;
  }

  function renderTranscript(host, agent, events, stageLabel) {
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
        stageLabel ? h("span", { class: "stage-tag", text: stageLabel }) : null,
        h("span", { class: "step", text: "步骤 " + (p.step_no != null ? "#" + p.step_no : "?") }),
        h("span", { text: p.kind || "step" }),
        h("span", { text: fmtClock(ev.created_at) }),
        h("span", { class: "mono muted", text: "seq " + ev.seq })
      );
      var bubbleChildren = [];
      if (p.text) bubbleChildren.push(h("div", { text: String(p.text) }));
      if (p.error) bubbleChildren.push(h("div", { style: "color:var(--bad)", text: String(p.error) }));
      (p.tool_calls || []).forEach(function (c) {
        var key = !!KEY_TOOLS[c.name];
        bubbleChildren.push(h("span", { class: "tool-call" + (key ? " key-call" : "") },
          h("span", { text: (key ? "◆ " : "∇ ") + c.name }),
          h("span", { class: "muted", text: summarizeArgs(c.name, c.arguments) })
        ));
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
      host.appendChild(h("div", { class: "session-summary", style: "margin:6px 0 0" },
        h("h4", { text: "代理收尾摘要 · " + U.statusText((finished[0] && finished[0].payload && finished[0].payload.state) || agent.state) }),
        h("pre", { class: "pre-wrap", text: summaryText || "(无摘要)" })));
    }
  }

  function download(filename, text, mime) {
    var blob = new Blob([text], { type: mime || "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
  }

  A.register("run", {
    title: "运行详情",
    render: async function (root, params) {
      var runId = params.runId;
      var rawTab = TABS.some(function (t) { return t.id === params.tab; }) ? params.tab : (TAB_ALIAS[params.tab] || "overview");
      var tab = rawTab;
      var state = {
        runId: runId, tab: tab,
        base: null, events: null, report: null, reportLoaded: false,
        selectedAgentId: params.agent || null,
        cleanups: [],
        pollTimer: null,
      };

      var heroHost = h("div", { class: "sticky-summary" });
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
      function targetLabel() {
        var d = state.base && state.base.detail;
        if (d && d.target_dir) return U.basename(d.target_dir);
        if (state.base && state.base.process && state.base.process.project && state.base.process.project.project) {
          var pr = state.base.process.project.project;
          if (pr.title && pr.title !== "proj") return pr.title;
        }
        return goalText() ? "审计运行" : "未命名目标";
      }
      function stopReasonText() {
        var d = state.base && state.base.detail;
        if (d && d.stop_reason) return U.enumLabel(d.stop_reason);
        if (state.report && state.report.stop_reason) return U.enumLabel(state.report.stop_reason);
        return "";
      }
      function backendText() {
        var r = state.base && state.base.graph && state.base.graph.run;
        if (r) return [r.backend, r.model].filter(Boolean).join(" · ");
        if (state.report) return [state.report.backend, state.report.model].filter(Boolean).join(" · ");
        return "";
      }
      function findingCounts() {
        var rep = state.report;
        if (!rep || !rep.findings) return { total: 0, confirmed: 0, high: 0, sev: {} };
        var total = 0, confirmed = 0, high = 0;
        var sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        Object.keys(rep.findings).forEach(function (k) {
          var arr = rep.findings[k] || [];
          total += arr.length;
          if (k === "confirmed") confirmed += arr.length;
          arr.forEach(function (it) {
            var sk = U.sevKey(it.severity);
            sev[sk]++;
            if (sk === "critical" || sk === "high") high++;
          });
        });
        return { total: total, confirmed: confirmed, high: high, sev: sev };
      }

      function renderHero() {
        var st = runStatus();
        var goal = goalText();
        var created = state.base && state.base.graph && state.base.graph.run && state.base.graph.run.created_at;
        var running = st === "running" || st === "in_progress";
        var fc = findingCounts();
        var actions = [];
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
          actions.push(stopBtn);
        }
        var menuItems = [];
        if (!running) {
          if (st === "incomplete" || st === "stopped" || st === "timeout" || st === "failed" || st === "error") {
            menuItems.push({
              label: "续跑（从主控检查点继续）", onClick: async function () {
                try {
                  await api("/api/runs/" + encodeURIComponent(runId) + "/resume", { method: "POST", body: {} });
                  A.toast("已请求续跑");
                  await reloadAll();
                } catch (e) { A.toast("续跑失败：" + ((e && e.message) || e)); }
              },
            });
          }
          menuItems.push({
            label: "按上次配置重跑", onClick: async function () {
              try {
                var res = await api("/api/runs/" + encodeURIComponent(runId) + "/rerun", { method: "POST", body: {} });
                A.toast("已按上次配置重跑：" + res.run_id);
                ctx.navigate("#/runs/" + encodeURIComponent(res.run_id));
              } catch (e) { A.toast("重跑失败：" + ((e && e.message) || e)); }
            },
          });
        }
        menuItems.push({
          label: "导出报告 JSON（新窗口）", onClick: function () { window.open("/api/runs/" + encodeURIComponent(runId) + "/report", "_blank", "noopener"); },
        });
        if (!running) {
          menuItems.push({
            label: "删除运行", danger: true, onClick: async function () {
              if (!window.confirm("确定删除本次运行？目录会移入 _trash，报告与事件不再出现在界面。")) return;
              try {
                await api("/api/runs/" + encodeURIComponent(runId), { method: "DELETE" });
                A.toast("运行已移入 _trash");
                ctx.navigate("#/runs");
              } catch (e) { A.toast("删除失败：" + ((e && e.message) || e)); }
            },
          });
        }
        actions.push(h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=findings", text: "候选发现" }));
        actions.push(U.moreMenu(menuItems));
        heroHost.replaceChildren(h("div", { class: "run-hero" },
          h("a", { class: "btn small back-btn", href: "#/runs", title: "返回运行总览", text: "←" }),
          h("div", { class: "titles" },
            h("h2", { text: targetLabel() }),
            h("div", { class: "goal", text: goal || "（未设置审计目标）", title: goal }),
            h("div", { class: "chips-row" },
              pill(U.statusText(st || "未知"), U.statusCls(st))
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
          api("/api/runs/" + encodeURIComponent(runId)),
        ]);
        var process = r[0].status === "fulfilled" ? r[0].value : null;
        var graph = r[1].status === "fulfilled" ? r[1].value : null;
        var report = r[2].status === "fulfilled" ? r[2].value : null;
        var detail = r[3].status === "fulfilled" && r[3].value ? (r[3].value.run || null) : null;
        if (!process && !graph && !report) throw new Error("运行 " + runId + " 不存在或尚未就绪");
        state.base = { process: process, graph: graph, detail: detail };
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

      async function tabOverview() {
        var b = state.base, proc = b.process, graph = b.graph, report = state.report, detail = b.detail || {};
        var metrics = (report && report.metrics) || {};
        var cfg = detail.config || {};
        var cc = (proc && proc.auditProcess) || {};
        var agents = graph ? (graph.nodes || []).filter(function (n) { return n.kind === "agent"; }) : [];
        var stages = cc.stages || [];
        var counts = (graph && graph.counts) || {};
        var candCounts = metrics.candidate_counts || {};
        var confirmed = candCounts.confirmed != null ? candCounts.confirmed : 0;
        var needVal = candCounts.needs_validation != null ? candCounts.needs_validation : 0;
        var unverified = candCounts.unverified != null ? candCounts.unverified : 0;
        var rejected = candCounts.rejected != null ? candCounts.rejected : 0;
        var candTotal = confirmed + needVal + unverified + rejected + (candCounts.needs_tiebreak || 0);
        var fc = findingCounts();
        if (!candTotal && fc.total) candTotal = fc.total;
        var tokens = (metrics.tokens && metrics.tokens.total) || agents.reduce(function (acc, a) { return acc + Number((a.tokens || {}).total || 0); }, 0);
        var toolCalls = agents.reduce(function (acc, a) { return acc + Number(a.tool_calls || 0); }, 0);
        var steps = agents.reduce(function (acc, a) { return acc + Number(a.steps_used || 0); }, 0);
        var st = runStatus();
        var running = st === "running" || st === "in_progress";
        var created = detail.created_at || (graph && graph.run && graph.run.created_at) || 0;
        var finished = detail.finished_at || (graph && graph.run && graph.run.finished_at) || 0;
        var elapsed = metrics.wall_time_seconds != null && metrics.wall_time_seconds > 0 ? Number(metrics.wall_time_seconds) : (created ? Math.max(0, (running ? Date.now() / 1000 : (finished || Date.now() / 1000)) - created) : 0);
        var completedStages = stages.filter(function (s) { return s.state === "recorded" || s.state === "skipped"; }).length;
        var activeStage = stages.filter(function (s) { return s.state === "running" || s.state === "pending"; })[0] || null;
        var etaText = "";
        if (running) {
          if (completedStages > 0 && stages.length) {
            var eta = elapsed * Math.max(0, stages.length - completedStages) / completedStages;
            etaText = "粗略预计剩余 " + U.fmtDur(eta) + "（按已完成阶段线性估算）";
          } else etaText = "粗略预计剩余时间待阶段完成后估算";
        }
        var cov = metrics.coverage || {};
        var covRead = cov.code_files_read != null ? cov.code_files_read : null;
        var covTotal = cov.code_files_total != null ? cov.code_files_total : null;
        var covPct = cov.coverage_pct != null ? cov.coverage_pct : null;
        var unreadFiles = Array.isArray(cov.unread_code_files) ? cov.unread_code_files : [];
        var readFiles = Array.isArray(cov.read_code_files) ? cov.read_code_files : [];
        var ledger = null;
        try { ledger = await api("/api/runs/" + encodeURIComponent(runId) + "/coverage-ledger"); } catch (e) { ledger = null; }
        var lsum = (ledger && ledger.summary) || {};
        var lval = (ledger && ledger.validation) || {};
        var ledgerValid = ledger ? !!lval.valid : null;
        var ledgerStatusText = ledger
          ? (ledgerValid ? (lsum.complete ? "通过 · 覆盖完整" : "通过 · " + Number(lsum.gap_count || 0) + " 个缺口") : "未通过 · " + Number(lsum.error_count != null ? lsum.error_count : (lval.errors || []).length) + " 项不一致")
          : "未记录";
        var rvCount = (metrics.runtime_verifications && metrics.runtime_verifications.runtime_validated_candidates) || 0;
        var phaseBrief = (report && report.phase_obligations) || cc.phase_obligations || null;
        var host = h("div");

        var labelMap = { confirmed: "已确认", needs_validation: "待运行时验证", unverified_candidates: "未核验", rejected: "已驳回", needs_tiebreak: "待仲裁" };
        var links = [
          h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=findings", text: "高危/严重 " + fc.high }),
        ];
        Object.keys(labelMap).forEach(function (k) {
          var n = report && report.findings ? (report.findings[k] || []).length : 0;
          links.push(h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=findings", text: labelMap[k] + " " + n }));
        });
        host.appendChild(h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "候选与报告" }), h("span", { class: "sub", text: "共 " + candTotal + " 条" }), h("span", { class: "spacer" }),
            h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=report", text: "查看报告" })),
          h("div", { class: "panel-b" }, h("div", { class: "filters" }, links))
        ));
        var phaseBox = phasePanel(phaseBrief, true);
        if (phaseBox) host.appendChild(phaseBox);

        var progressBar = running ? h("div", { class: "stage-progress" },
          h("div", { class: "sub" },
            "当前阶段：" + (activeStage ? (activeStage.title || activeStage.id) : "等待记录") + " · " + etaText
          )
        ) : null;
        var stagesPanel = h("div", { class: "panel" },
          h("div", { class: "panel-h" }, h("span", { text: "阶段时间线" }), h("span", { class: "sub", text: "已完成 " + completedStages + " / " + stages.length + " 阶段" }), h("span", { class: "spacer" }),
            h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=process", text: "过程与会话" })),
          h("div", { class: "panel-b" }, stages.length ? h("div", {}, progressBar, stageTimeline(stages, true)) : h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "尚未记录阶段状态" }),
            h("div", { class: "state-desc", text: "运行开始后会按八阶段逐步记录。" })
          ))
        );
        var cfgLabels = [
          ["max_depth", "配置最大深度"], ["max_agents", "最大代理数"], ["timeout_seconds", "总时长上限（秒）"],
          ["agent_timeout_seconds", "单代理时长上限（秒）"], ["max_tokens_total", "令牌用量上限"],
          ["max_tokens_per_agent", "单代理令牌上限"], ["max_runtime_verifications", "运行时验证上限"],
          ["require_record_review", "终核门开关"],
          ["require_phase_obligations", "阶段义务开关"],
        ];
        var cfgGrid = h("div", { class: "cfg-grid" }, cfgLabels.map(function (r) {
          return h("div", { class: "cfg-item" }, h("span", { class: "cfg-k", text: r[1] }), h("span", { class: "cfg-v mono", text: cfg[r[0]] == null ? "—" : String(cfg[r[0]]) }));
        }));
        var ledgerBox = null;
        if (ledger) {
          var ledErrors = lval.errors || [];
          var ledWarnings = lval.warnings || [];
          var ledGaps = ledger.gaps || [];
          ledgerBox = h("div", { class: "cov-ledger" },
            h("div", { class: "filters" },
              pill(ledgerValid ? "账本校验通过" : "账本校验未通过", ledgerValid ? "ok" : "bad"),
              pill(lsum.complete ? "覆盖完整" : "覆盖有缺口", lsum.complete ? "ok" : "warn"),
              h("span", { class: "sub", text: "代码文件 " + Number(lsum.code_files_total || 0) + " · 已精读 " + Number(lsum.read_files || 0) + " · 仅检索 " + Number(lsum.grep_only_files || 0) + " · 未读 " + Number(lsum.unread_files || 0) + " · 猎查声明 " + Number(lsum.hunter_claims || 0) + " 条（不支持 " + Number(lsum.unsupported_claims || 0) + "）" })
            ),
            ledErrors.length ? h("div", { class: "ledger-errors" }, ledErrors.slice(0, 8).map(function (e) {
              return h("div", { class: "ledger-err", text: (e.code || "error") + " · " + (e.detail || "") });
            })) : null,
            ledWarnings.length ? h("div", { class: "sub", text: "警告 " + ledWarnings.length + " 项：" + ledWarnings.slice(0, 3).map(function (w) { return (w.code || "") + " · " + (w.detail || ""); }).join("；") }) : null,
            ledGaps.length ? h("div", {}, h("h4", { text: "覆盖缺口（" + ledGaps.length + "）" }), h("ul", { class: "plain-list mono cov-gap-list" }, ledGaps.slice(0, 50).map(function (g) {
              return h("li", { text: (g.code === "grep_only_file" ? "[仅检索] " : "[未读] ") + (g.path || "") });
            }))) : null,
            h("div", {}, h("a", { class: "btn small", href: "/api/runs/" + encodeURIComponent(runId) + "/coverage-ledger", target: "_blank", rel: "noopener", text: "查看覆盖账本 JSON" }))
          );
        }
        var covDetails = h("details", { class: "cov-details" },
          h("summary", { text: "覆盖账本与文件清单" }),
          ledgerBox,
          h("div", { class: "cov-cols" },
            h("div", {}, h("h4", { text: "已读代码文件" }), readFiles.length ? h("ul", { class: "plain-list mono" }, readFiles.map(function (f) { return h("li", { text: f }); })) : h("div", { class: "sub", text: "报告未记录已读文件清单" })),
            h("div", {}, h("h4", { text: "未读代码文件" }), unreadFiles.length ? h("ul", { class: "plain-list mono" }, unreadFiles.map(function (f) { return h("li", { text: f }); })) : h("div", { class: "sub", text: "无" }))
          )
        );
        var infoPanel = h("div", { class: "panel" },
          h("div", { class: "panel-h" }, h("span", { text: "运行信息与生效配置" })),
          h("div", { class: "panel-b" },
            kvList([
              ["后端 / 模型", backendText() || "—"],
              ["创建时间", fmtTime(created)],
              ["结束时间", fmtTime(finished)],
              ["停止原因", stopReasonText() || "—"],
              ["代理数", String(agents.length)],
              ["步骤 / 工具", steps + " / " + toolCalls],
              ["令牌用量", U.fmtTokens(tokens)],
              ["耗时", U.fmtDur(elapsed)],
              ["运行时验证", String(rvCount)],
              ["覆盖文件", covRead != null && covTotal != null ? covRead + " / " + covTotal : "未记录"],
              ["覆盖率", covPct != null ? covPct + "%" : "未记录"],
              ["覆盖账本校验", ledgerStatusText],
              ["阶段义务", phaseBriefText(phaseBrief)],
              ["实际最大委派深度", metrics.max_depth != null ? String(metrics.max_depth) + "（运行期记录）" : "未记录"],
              ["主控摘要", (report && report.lead_summary) || "—"],
            ]),
            h("h4", { class: "sub-section", text: "生效运行配置" }),
            cfgGrid,
            covDetails,
            h("details", { class: "raw-meta" },
              h("summary", { text: "技术字段（引用校验与摘要）" }),
              kvList([
                ["引用拒绝次数", metrics.citation_rejections != null ? String(metrics.citation_rejections) : "未记录"],
                ["source_digest", detail.source_digest || (report && report.source_digest) || "—"],
                ["假设空间", metrics.assumption_space_exhaustiveness || "—"],
              ])
            )
          )
        );
        host.appendChild(h("div", { class: "split" }, stagesPanel, infoPanel));

        // Project assignment
        try {
          var projs = (await api("/api/projects")).projects || [];
          var sel = h("select", { "aria-label": "移动运行到项目", title: "未分组运行是收集箱，不是项目" });
          projs.forEach(function (p) {
            sel.appendChild(h("option", { value: p.virtual ? "ungrouped" : p.id, text: (p.virtual ? "未分组运行（收集箱）" : (p.title || p.id)) }));
          });
          var curPid = detail.project_id && detail.project_id !== "ungrouped" ? detail.project_id : "ungrouped";
          if (projs.some(function (p) { return (p.virtual ? "ungrouped" : p.id) === curPid; })) sel.value = curPid;
          var moveBtn = h("button", {
            type: "button", class: "btn small", text: "移动到项目",
            onclick: async function () {
              try {
                var res = await api("/api/runs/" + encodeURIComponent(runId) + "/assign", { method: "POST", body: { project_id: sel.value } });
                A.toast("已移动到 " + (res.project_id === "ungrouped" ? "未分组收集箱" : res.project_id));
                if (state.base && state.base.detail) state.base.detail.project_id = res.project_id;
              } catch (e) { A.toast("移动失败：" + ((e && e.message) || e)); }
            },
          });
          host.appendChild(h("div", { class: "panel" },
            h("div", { class: "panel-h" }, h("span", { text: "运行归属" })),
            h("div", { class: "panel-b" }, h("div", { class: "filters" }, h("span", { class: "sub", text: "所属项目" }), sel, moveBtn))
          ));
        } catch (e) { /* non-fatal */ }

        // Skills attribution
        var sk = (proc && proc.skills) || { loaded: [], used: [] };
        if ((sk.loaded || []).length || (sk.used || []).length) {
          var skRows = (sk.used || []).map(function (u) {
            return h("tr", {},
              h("td", { class: "mono", text: u.name }), h("td", { text: String(u.calls || 0) }),
              h("td", { text: "正文 " + (u.reads || 0) + " · 附件 " + (u.files || 0) }),
              h("td", { class: "mono muted", text: (u.agents || []).join(", ") || "—" }),
              h("td", { class: "muted", text: fmtTime(u.last_used) })
            );
          });
          var loadedNames = (sk.loaded || []).map(function (x) { return x.name + "（" + U.sourceLabel(x.source || "project") + "）"; }).join("、");
          host.appendChild(h("div", { class: "panel" },
            h("div", { class: "panel-h" }, h("span", { text: "技能归因" }), h("span", { class: "sub", text: "加载 " + (sk.loaded || []).length + " · 使用 " + (sk.used || []).length }), h("span", { class: "spacer" }),
              h("a", { class: "btn small", href: "#/settings/skills", text: "技能库" })),
            h("div", { class: "panel-b" },
              h("div", { class: "sub", text: "本次加载：" + (loadedNames || "未记录（历史运行无 skills_attribution.json）") }),
              skRows.length ? h("div", { class: "tbl-wrap" }, h("table", { class: "tbl" },
                h("thead", {}, h("tr", {}, h("th", { text: "技能" }), h("th", { text: "调用次数" }), h("th", { text: "正文 / 附件" }), h("th", { text: "使用代理" }), h("th", { text: "最近使用" }))),
                h("tbody", {}, skRows)
              )) : h("div", { class: "sub", text: "本次运行没有调用 read_skill / read_skill_file。" })
            )
          ));
        }

        return host;
      }

      async function tabProcess() {
        await ensureBase();
        var events = await ensureEvents();
        var host = h("div");
        var cc = (state.base.process && state.base.process.auditProcess) || {};
        var stages = cc.stages || [];
        var subs = (state.base.process && state.base.process.project && state.base.process.project.subagents) || [];
        var stageById = {};
        stages.forEach(function (s) { stageById[s.id] = s; });
        var completed = stages.filter(function (s) { return s.state === "recorded" || s.state === "skipped"; }).length;
        var phaseBoxProc = phasePanel(cc.phase_obligations || null, false);
        if (phaseBoxProc) host.appendChild(phaseBoxProc);

        var timelinePanel = h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "阶段时间线" }), h("span", { class: "sub", text: "已完成 " + completed + " / " + stages.length + " 阶段" })
          ),
          h("div", { class: "panel-b" }, stageTimeline(stages, false))
        );
        // The radial graph has a single home (the process graph page); this tab only links to it.
        var graphLink = h("div", { class: "panel graph-optional" },
          h("div", { class: "panel-b filters" },
            h("span", { class: "sub", text: "径向过程图谱是审计过程的主展示入口：按项目 → 运行查看阶段、代理与发现的关系。" }),
            h("a", { class: "btn small primary", href: "#/graph?run=" + encodeURIComponent(runId), text: "在过程图谱中打开 →" })
          )
        );
        host.appendChild(timelinePanel);
        host.appendChild(graphLink);

        // Sessions grouped by stage
        var nodes = (state.base.graph && state.base.graph.nodes) || [];
        var agents = nodes.filter(function (n) { return n.kind === "agent"; }).slice();
        var subsById = {};
        subs.forEach(function (s) { subsById[s.id] = s; });
        agents.forEach(function (a) {
          if (!a.stage_id && subsById[a.id]) a.stage_id = subsById[a.id].stage_id;
        });
        if (!agents.length) {
          host.appendChild(h("div", { class: "panel" }, h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "没有代理会话记录" }),
            h("div", { class: "state-desc", text: "这次运行尚未记录代理步骤事件。" })
          )));
          return host;
        }
        var STAGE_ORDER = ["snapshot", "recon", "coverage", "hunt", "critic", "candidate_review", "record_review", "report"];
        function stageRank(a) {
          if (a.role === "lead") return -1;
          var sid = a.stage_id || "";
          var i = STAGE_ORDER.indexOf(sid);
          return i < 0 ? 98 : i;
        }
        agents.sort(function (a, b) {
          var d = stageRank(a) - stageRank(b);
          if (d) return d;
          if ((a.depth || 0) !== (b.depth || 0)) return (a.depth || 0) - (b.depth || 0);
          return (a.seq || 0) - (b.seq || 0);
        });
        var byId = {};
        agents.forEach(function (a) { byId[a.id] = a; });
        var lead = agents.filter(function (a) { return a.role === "lead"; })[0] || agents[0];
        if (!state.selectedAgentId || !byId[state.selectedAgentId]) state.selectedAgentId = lead.id;

        var transcript = h("div", { class: "transcript" });
        var head = h("div", { class: "session-head" });
        var agentsList = h("div", { class: "session-agents" });
        var agentFilter = h("input", { type: "text", placeholder: "筛选代理（角色 / ID / 任务）", "aria-label": "筛选会话代理" });
        var agentCountEl = h("span", { class: "sub" });
        function stageLabelOf(a) {
          if (a.stage_id && stageById[a.stage_id]) return stageById[a.stage_id].title || a.stage_id;
          if (a.role === "lead") return "主控编排";
          return a.stage_id || "其他";
        }
        function visibleAgents() {
          var q = agentFilter.value.trim().toLowerCase();
          if (!q) return agents;
          return agents.filter(function (a) {
            return [a.label, a.role, a.id, a.mission, a.summary, a.state, stageLabelOf(a)].join(" ").toLowerCase().indexOf(q) !== -1;
          });
        }
        function paint() {
          var agent = byId[state.selectedAgentId];
          var shown = visibleAgents();
          agentCountEl.textContent = shown.length === agents.length ? (agents.length + " 个代理") : ("匹配 " + shown.length + " 个代理");
          var children = [];
          var lastStage = null;
          shown.forEach(function (a) {
            var sl = stageLabelOf(a);
            if (sl !== lastStage) {
              lastStage = sl;
              children.push(h("div", { class: "agent-stage-head", text: sl }));
            }
            var st = a.state || "";
            var tok = (a.tokens && a.tokens.total) || 0;
            children.push(h("button", {
              type: "button", class: "agent-item " + (a.id === state.selectedAgentId ? "active" : ""),
              onclick: function () { state.selectedAgentId = a.id; paint(); },
            },
              h("span", { class: "agent-dot " + st, title: U.statusText(st) }),
              h("span", { class: "agent-item-body" },
                h("div", { class: "agent-item-title", text: a.label || ((a.role || "agent") + " · " + a.id) }),
                h("div", { class: "agent-item-sub" },
                  h("span", { class: "agent-role-tag", text: U.roleLabel(a.role), title: a.role || "" }),
                  h("span", { text: U.statusText(st) })
                )
              )
            ));
          });
          agentsList.replaceChildren.apply(agentsList, children);
          var tok = (agent.tokens && agent.tokens.total) || 0;
          head.replaceChildren(
            h("span", { class: "who", text: agent.label || ((agent.role || "agent") + " · " + agent.id) }),
            pill(stageLabelOf(agent), "violet"),
            h("span", { class: "pill " + (agent.role === "lead" ? "violet" : "info"), title: agent.role || "", text: U.roleLabel(agent.role) }),
            pill(U.statusText(agent.state), U.statusCls(agent.state)),
            h("span", { class: "meta", text: "步 " + (agent.steps_used != null ? agent.steps_used : "—") + " · 工具 " + (agent.tool_calls != null ? agent.tool_calls : "—") + " · " + fmtTokens(tok) + " 令牌 · 深度 " + (agent.depth || 0) }),
            h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=logs", text: "原始日志" })
          );
          renderTranscript(transcript, agent, events, stageLabelOf(agent));
        }
        function fmtTokens(n) {
          n = Number(n || 0);
          if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
          if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
          return String(n);
        }

        var layout = h("div", { class: "session-layout" },
          h("aside", { class: "session-side" },
            h("div", { class: "session-side-head" }, h("h3", { text: "会话代理" }), h("span", { class: "spacer" }), agentCountEl),
            h("div", { class: "session-agent-filter" }, agentFilter),
            agentsList
          ),
          h("section", { class: "session-main" }, head, transcript)
        );
        agentFilter.addEventListener("input", paint);
        paint();
        host.appendChild(layout);
        host.appendChild(U.notesFold(["只读会话账本：步骤来自 append-only 事件图，◆ 标记为关键节点（落事实 / 复核 / 复现 / 派发 / 收尾）。"]));
        return host;
      }

      async function tabFindings() {
        var host = h("div");
        if (!window.AgentloopFindings) { host.appendChild(h("div", { class: "panel" }, h("div", { class: "empty", text: "候选面板未加载。" }))); return host; }
        var cleanup = await window.AgentloopFindings.mount(host, { runId: runId, embedded: true, ctx: ctx, query: "", openFactId: params.fact || "" });
        if (typeof cleanup === "function") state.cleanups.push(cleanup);
        return host;
      }

      async function tabReport() {
        var report = await ensureReport();
        if (!report) {
          return h("div", { class: "panel" }, h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "报告尚未生成" }),
            h("div", { class: "state-desc", text: "运行仍在进行或未完成，结束后会生成报告。" })
          ));
        }
        var buckets = report.findings || {};
        var labelMap = { confirmed: "已确认", needs_validation: "待运行时验证", unverified_candidates: "未核验", rejected: "已驳回", needs_tiebreak: "待仲裁" };
        var counts = {};
        var sev = { critical: 0, high: 0, medium: 0, low: 0 };
        var all = [];
        Object.keys(buckets).forEach(function (k) {
          counts[k] = (buckets[k] || []).length;
          (buckets[k] || []).forEach(function (it) {
            all.push(it);
            var sk = U.sevKey(it.severity);
            if (sk in sev) sev[sk]++;
          });
        });
        var total = all.length;
        var topHigh = all.filter(function (it) { var k = U.sevKey(it.severity); return k === "critical" || k === "high"; }).length;
        var md = report.markdown || "";
        var conclusion = h("div", { class: "report-summary" },
          h("div", { class: "report-summary-main" },
            h("div", { class: "report-summary-title", text: topHigh ? "本次审计发现 " + topHigh + " 个高危/严重问题" : (total ? "本次审计未发现高危问题" : "本次审计没有候选") })
          ),
          h("div", { class: "report-sev" },
            ["critical", "high", "medium", "low"].map(function (k) {
              return h("div", { class: "report-sev-item" }, pill(U.SEV_LABEL[k], k), h("b", { class: "mono", text: String(sev[k]) }));
            })
          )
        );
        var copyBtn = h("button", {
          type: "button", class: "btn small", text: "复制全文",
          onclick: function () {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText(md).then(function () { A.toast("报告全文已复制"); }).catch(function () { A.toast("复制失败，请使用下载"); });
            } else { A.toast("浏览器剪贴板不可用，请使用下载"); }
          },
        });
        var dlBtn = h("button", {
          type: "button", class: "btn small", text: "下载 Markdown",
          onclick: function () { download(runId + "-report.md", md, "text/markdown;charset=utf-8"); },
        });
        var pdfBtn = h("button", {
          type: "button", class: "btn small", text: "导出 PDF",
          onclick: function () {
            var opened = [];
            root.querySelectorAll(".md-section").forEach(function (d) { opened.push([d, d.open]); d.open = true; });
            var restore = function () {
              opened.forEach(function (pair) { pair[0].open = pair[1]; });
              window.removeEventListener("afterprint", restore);
            };
            window.addEventListener("afterprint", restore);
            window.print();
            setTimeout(restore, 1500);
          },
        });
        var rendered = renderReportMarkdown(md || "", runId);
        return h("div", { class: "panel report-panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "审计报告" }),
            h("span", { class: "spacer report-actions" }),
            h("a", { class: "btn small", href: "#/runs/" + encodeURIComponent(runId) + "?tab=findings", text: "候选发现" }),
            copyBtn, dlBtn, pdfBtn
          ),
          h("div", { class: "panel-b" }, conclusion, h("div", { class: "report-layout" }, rendered.toc, rendered.body))
        );
      }

      async function renderTab() {
        state.cleanups.forEach(function (fn) { try { fn(); } catch (e) { /* ignore */ } });
        state.cleanups = [];
        contentHost.replaceChildren(h("div", { class: "panel state-panel" }, h("div", { class: "state-box" },
          h("div", { class: "state-title", text: "正在加载运行详情…" }),
          h("div", { class: "state-desc", text: "读取运行配置、阶段过程与报告。" })
        )));
        await ensureBase();
        renderHero();
        renderTabs();
        var node;
        if (tab === "overview") node = await tabOverview();
        else if (tab === "process") node = await tabProcess();
        else if (tab === "findings") node = await tabFindings();
        else if (tab === "logs") { node = h("div"); await mountEventView(node, { runId: runId }); }
        else if (tab === "report") node = await tabReport();
        else node = await tabOverview();
        contentHost.replaceChildren(node);
        schedulePoll();
      }

      function schedulePoll() {
        if (state.pollTimer) clearTimeout(state.pollTimer);
        state.pollTimer = null;
        var st = runStatus();
        if ((st === "running" || st === "in_progress") && !document.hidden) {
          state.pollTimer = setTimeout(function () {
            if (tab === "findings" || tab === "logs") { schedulePoll(); return; }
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
