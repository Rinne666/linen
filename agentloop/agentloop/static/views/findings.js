/* Findings explorer: cross-run candidates with conclusion-first drawer, pipeline state and human review. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;

  var SEVS = U.SEV_ORDER;
  var REVIEW_VERDICTS = [
    ["confirmed_issue", "确认问题"],
    ["false_positive", "误报"],
    ["needs_review", "待复核"],
    ["needs_repro", "需复现"],
  ];
  var REVIEW_CLS = { confirmed_issue: "ok", false_positive: "bad", needs_review: "info", needs_repro: "warn" };
  var CWE_ZH = {
    "CWE-22": "路径穿越", "CWE-23": "相对路径穿越", "CWE-36": "绝对路径穿越", "CWE-89": "SQL 注入",
    "CWE-78": "命令注入", "CWE-79": "跨站脚本（XSS）", "CWE-862": "缺失授权", "CWE-863": "错误授权",
    "CWE-840": "业务逻辑错误", "CWE-367": "竞态条件（TOCTOU）", "CWE-918": "SSRF（服务端请求伪造）",
    "CWE-502": "pickle 等不安全反序列化", "CWE-798": "硬编码凭证", "CWE-327": "弱加密算法",
    "CWE-200": "敏感信息泄露", "CWE-352": "跨站请求伪造（CSRF）", "CWE-434": "危险文件上传",
    "CWE-611": "XML 外部实体注入（XXE）", "CWE-94": "代码注入", "CWE-287": "认证缺陷",
    "CWE-639": "越权访问（IDOR）", "CWE-732": "权限配置错误", "CWE-400": "资源耗尽",
  };
  var FIX_BY_CWE = {
    "CWE-22": "对用户可控路径做规范化（realpath/abspath）并校验必须位于允许目录内，拒绝绝对路径、.. 与空字节；优先使用 basename 白名单。",
    "CWE-23": "对路径参数做规范化与目录前缀校验，拒绝 .. 穿越序列。",
    "CWE-36": "拒绝以分隔符或盘符开头的绝对路径，或将输入限制为枚举 ID。",
    "CWE-78": "避免拼接 shell 字符串；改用参数数组传参，并对输入做严格白名单校验。",
    "CWE-89": "使用参数化查询/预编译语句，禁止将输入拼接进 SQL；对排序字段等结构性参数使用白名单映射。",
    "CWE-79": "按输出上下文做 HTML/属性/JS 转义，优先使用自动转义模板并配置 CSP。",
    "CWE-862": "在所有数据访问入口统一执行授权校验（校验租户与用户归属），默认拒绝；补充越权回归用例。",
    "CWE-863": "使用统一的授权谓词同时校验租户、用户与对象归属，避免手写不完整的条件判断。",
    "CWE-367": "将余额检查与扣减放入同一临界区（锁/事务/CAS），避免在两者之间执行可阻塞操作。",
    "CWE-840": "以服务端可信目录与状态为准做业务校验，禁止信任客户端传入的价格、数量或权限字段。",
    "CWE-918": "对目标地址做协议与主机白名单校验，禁止访问内网/回环地址，并禁止将凭证转发到不同源。",
    "CWE-502": "禁止对不可信输入使用 pickle；改用 JSON 等无代码执行能力的数据格式并做 schema 校验。",
    "CWE-798": "移除代码中的硬编码密钥，改用环境变量或密钥管理服务，并轮换已泄露凭证。",
    "CWE-327": "改用标准强加密/哈希算法（AES-GCM、SHA-256+ 等），并安全生成与存储密钥。",
    "CWE-200": "收敛返回字段与错误信息，避免向调用方泄露内部路径、堆栈或敏感数据。",
    "CWE-352": "为状态变更请求增加 CSRF token 或 SameSite Cookie 校验。",
    "CWE-434": "限制上传类型与大小、重命名存储并放到不可执行目录，上传后按内容重新校验。",
    "CWE-611": "禁用外部实体解析（如 XMLParser resolve_entities=False），或改用不解析实体的解析器。",
    "CWE-94": "禁止将输入拼接为可执行代码；使用结构化 API 或严格白名单。",
    "CWE-287": "统一认证入口并校验凭证有效性、会话过期与失败限速。",
    "CWE-639": "按当前主体重新校验对象归属，禁止仅凭客户端提供的对象 ID 访问数据。",
    "CWE-732": "按最小权限收敛文件/目录与接口权限，默认拒绝未授权访问。",
    "CWE-400": "增加输入规模、并发与频率限制，并设置超时与资源配额。",
  };

  function enc(s) { return encodeURIComponent(String(s)); }
  function bucketMeta(key) { return U.bucketMeta(key); }
  function reviewLabel(v) { return U.reviewLabel(v); }
  function fmtTime(ts) { return U.fmtTime(ts); }
  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function citeLoc(c) {
    if (!c) return "—";
    var s = c.line_start != null ? c.line_start : (c.line != null ? c.line : "?");
    var e = c.line_end != null ? c.line_end : null;
    return (c.file || "?") + ":" + s + (e && e !== s ? "-" + e : "");
  }
  function firstCitation(item) { return citeLoc((item.citations || [])[0]); }
  function allCitationsText(item) { return (item.citations || []).map(citeLoc).join("; "); }
  function cweText(cwe) {
    var k = String(cwe || "").trim().toUpperCase();
    if (!k) return "未标注 CWE";
    var zh = CWE_ZH[k];
    return zh ? k + " · " + zh : k;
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
  function finalVerificationOf(it) {
    var fv = it && it.final_verification;
    if (!fv) return { decision: "", detail: "", fact_id: "", title: "" };
    if (typeof fv === "string") return { decision: fv, detail: "", fact_id: "", title: "" };
    return {
      decision: fv.decision != null ? String(fv.decision) : "",
      detail: fv.detail != null ? String(fv.detail) : "",
      fact_id: fv.fact_id != null ? String(fv.fact_id) : "",
      title: fv.title != null ? String(fv.title) : "",
    };
  }
  function finalPill(it) {
    if (!it || it._bucket !== "confirmed") return null;
    var fv = finalVerificationOf(it);
    var d = fv.decision;
    if (d === "supported") return pill("终验通过", "ok");
    if (d === "rejected") return pill("终验驳回", "bad");
    if (d === "unresolved") return pill("终验未决", "warn");
    return pill("待终验", "warn");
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

  function humanOf(it) {
    return (reviewStore[it._run] || {})[it.fact_id] || it._human || null;
  }
  function conclusionText(it, human) {
    if (human) {
      if (human.verdict === "false_positive") return "人工复核判定为误报：该候选不成立。";
      if (human.verdict === "confirmed_issue") return "人工复核已确认：该问题成立，进入修复跟踪。";
      if (human.verdict === "needs_repro") return "人工复核要求先复现：暂不作为已确认结论。";
      return "人工复核标记为待复核：尚无最终人工结论。";
    }
    switch (it._bucket) {
      case "confirmed": {
        var fv = finalVerificationOf(it);
        if (fv.decision === "supported") return "Agent 双门静态确认、独立终验通过（尚未人工复核）。";
        if (fv.decision === "rejected") return "Agent 双门静态确认，但独立终验驳回（尚未人工复核）；请先核对终验理由。";
        if (fv.decision === "unresolved") return "Agent 双门静态确认，独立终验未决（尚未人工复核）。";
        return "Agent 双门静态确认该问题成立（尚未独立终验、尚未人工复核）。";
      }
      case "needs_validation": return "Agent 判定需要运行时或可达性证据，尚未验证。";
      case "unverified_candidates": return "候选尚未完成独立双门复核，不能视作已确认。";
      case "rejected": return "Agent 复核判定为误报或防护成立。";
      case "needs_tiebreak": return "初核与终核结论冲突，等待仲裁。";
      default: return "候选状态未知。";
    }
  }
  function adviceText(it, human) {
    var sev = U.sevKey(it.severity);
    var highRisk = sev === "critical" || sev === "high";
    if (human && human.verdict === "false_positive") return "归档为误报；如代码或契约变更，后续运行可再次核对。";
    if (human && human.verdict === "confirmed_issue") {
      return highRisk ? "优先安排修复；修复后重跑同类审计并核对本条结论。" : "安排修复并补充回归用例。";
    }
    if (human && human.verdict === "needs_repro") return "先构造最小复现（或补充运行时验证），再决定修复优先级。";
    if (it._bucket === "rejected") return "保留驳回理由；如后续代码变更可重跑对照。";
    if (it._bucket === "needs_validation" || it._bucket === "unverified_candidates") {
      return highRisk ? "先补充运行时验证与人工复核；确认成立后优先修复。" : "补充运行时验证或人工复核；未复核前不要计入已确认结论。";
    }
    if (it._bucket === "confirmed" && it.runtime_validated !== true) {
      return highRisk ? "先人工复核确认影响范围，并补一次运行时复现；随后安排修复。" : "人工复核确认后安排修复。";
    }
    if (!(it.citations || []).length) return "证据缺少源码引用，建议补充引用后再复核。";
    return "人工复核后安排修复，并补充回归验证。";
  }
  function fixAdvice(it) {
    var cwe = String(it.cwe || "").trim().toUpperCase();
    if (FIX_BY_CWE[cwe]) return FIX_BY_CWE[cwe];
    return "结合引用代码确定根因：在信任边界处做输入校验与授权检查，并补充覆盖该路径的回归用例。（通用建议，需结合代码确认）";
  }
  function pipelineSteps(it, human) {
    var b = it._bucket;
    var agentDone = b === "confirmed" || b === "needs_validation";
    var rejected = b === "rejected";
    var runtimeDone = it.runtime_validated === true;
    var humanDone = !!human;
    var fv = finalVerificationOf(it);
    var fvDone = b === "confirmed" && fv.decision === "supported";
    var fvRejected = b === "confirmed" && fv.decision === "rejected";
    var fvUnresolved = b === "confirmed" && fv.decision === "unresolved";
    var fvPending = b === "confirmed" && !fv.decision;
    var fvNote = fvDone ? "独立终验通过（final_review=supported）"
      : (fvRejected ? "终验驳回（final_review=rejected）"
        : (fvUnresolved ? "终验未决（final_review=unresolved）"
          : (fvPending ? "等待独立终验（final_review）" : "仅对已确认候选执行独立终验")));
    var steps = [
      { key: "candidate", label: "候选", state: "done", note: "已记录 " + (it.citations || []).length + " 处源码引用" },
      {
        key: "agent", label: "Agent 双门", state: agentDone ? "done" : (rejected ? "failed" : "current"),
        note: agentDone ? "初核与终核均已给出结论" : (rejected ? "复核判定驳回" : "等待独立双门复核"),
      },
      {
        key: "final", label: "独立终验",
        state: fvDone ? "done" : (fvRejected ? "failed" : ((fvUnresolved || fvPending) ? "current" : "pending")),
        note: fvNote,
      },
      {
        key: "runtime", label: "运行时验证",
        state: runtimeDone ? "done" : (humanDone ? "pending" : (b === "needs_validation" ? "current" : "pending")),
        note: runtimeDone ? "已在隔离沙箱中通过差分验证" : (b === "needs_validation" ? "缺少运行时证据（停在运行时验证）" : "尚无运行时复现记录"),
      },
      {
        key: "human", label: "人工复核",
        state: humanDone ? "done" : (agentDone ? "current" : "pending"),
        note: humanDone ? "人工结论：" + reviewLabel(human.verdict) : (agentDone ? "等待人工复核（停在人工复核）" : "尚未进入人工复核"),
      },
    ];
    return steps;
  }
  function pipelineSummary(it, human) {
    if (human) return "人工复核：" + reviewLabel(human.verdict);
    if (it.runtime_validated === true) return "运行时验证通过 · 待人工复核";
    if (it._bucket === "rejected") return "已驳回";
    if (it._bucket === "needs_validation") return "停在：运行时验证";
    if (it._bucket === "unverified_candidates") return "停在：Agent 双门";
    if (it._bucket === "confirmed") {
      var fv = finalVerificationOf(it);
      if (fv.decision === "rejected") return "停在：独立终验（终验驳回）";
      if (fv.decision === "unresolved") return "停在：独立终验（终验未决）";
      if (!fv.decision) return "停在：独立终验";
      return "停在：人工复核";
    }
    return bucketMeta(it._bucket).label;
  }

  function gateBlock(title, gate) {
    if (!gate) return h("div", { class: "gate-block" }, h("h4", { text: title }), h("div", { class: "sub", text: "未记录" }));
    if (typeof gate !== "object") {
      return h("div", { class: "gate-block" }, h("h4", { text: title }), h("div", { class: "sub", text: String(gate) }));
    }
    var decision = String(gate.decision || "—");
    var cls = decision === "supported" ? "ok" : (decision === "rejected" ? "bad" : (decision === "unresolved" ? "warn" : "info"));
    return h("div", { class: "gate-block" },
      h("h4", {}, title, " ", h("span", { class: "pill " + cls, title: decision, text: U.decisionLabel(decision) })),
      h("details", { class: "gate-detail" },
        h("summary", { text: "独立复核人裁决理由" }),
        h("pre", { class: "pre-wrap", text: gate.detail || "（无详细理由）" })
      )
    );
  }

  function openDrawer(item) {
    var drawer = document.getElementById("drawer");
    if (!drawer) return;
    var b = bucketMeta(item._bucket);
    var human = humanOf(item);
    var sev = U.sevKey(item.severity);
    var summary = h("div", { class: "drawer-summary" },
      h("div", { class: "filters" },
        pill(U.sevLabel(item.severity), sev),
        pill(b.label, b.cls),
        finalPill(item),
        human ? pill("人工：" + reviewLabel(human.verdict), REVIEW_CLS[human.verdict] || "") : pill("未人工复核", ""),
        item.cwe ? h("span", { class: "raw-tag", text: cweText(item.cwe) }) : null
      ),
      h("div", { class: "conclusion-line", text: conclusionText(item, human) }),
      h("div", { class: "advice-box" }, h("b", { text: "建议动作：" }), adviceText(item, human))
    );
    var steps = pipelineSteps(item, human);
    var pipeline = h("div", { class: "drawer-section" },
      h("h4", { text: "可信度流水线" }),
      h("div", { class: "pipeline" }, steps.map(function (s, i) {
        return h("div", { class: "pipe-step " + s.state },
          h("span", { class: "pipe-dot", text: s.state === "done" ? "✓" : (s.state === "failed" ? "×" : (s.state === "current" ? "→" : String(i + 1))) }),
          h("div", { class: "pipe-body" },
            h("div", { class: "pipe-label", text: s.label }),
            h("div", { class: "pipe-note", text: s.note })
          )
        );
      }))
    );
    var impact = h("div", { class: "drawer-section" },
      h("h4", { text: "影响" }),
      h("dl", { class: "kv" },
        h("dt", { text: "严重程度" }), h("dd", { text: U.sevLabel(item.severity) }),
        h("dt", { text: "问题类型" }), h("dd", { text: cweText(item.cwe) }),
        h("dt", { text: "受影响位置" }), h("dd", { text: firstCitation(item) })
      )
    );
    var cites = item.citations || [];
    var evidence = h("div", { class: "drawer-section" }, h("h4", { text: "证据（" + cites.length + " 处源码引用 · 来自冻结快照）" }));
    if (!cites.length) evidence.appendChild(h("div", { class: "sub", text: "无源码引用：证据不足，建议补充引用后再复核。" }));
    cites.forEach(function (c) {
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
                if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(pathText).then(function () { A.toast("已复制 " + pathText); }).catch(function () { window.prompt("复制路径与行号", pathText); });
                else window.prompt("复制路径与行号", pathText);
              },
            });
            srcHost.replaceChildren(
              h("div", { class: "notice-box", text: "冻结快照来源（不是工作区当前文件）· digest " + String(res.source_digest || item._sourceDigest || "").slice(0, 12) + "…" }),
              h("div", { class: "filters source-path" }, h("span", { class: "mono", text: pathText }), copyBtn),
              h("pre", { class: "code", text: (res.lines || []).map(function (r) { return String(r.no).padStart(4) + " " + r.code; }).join("\n") })
            );
          } catch (err) {
            srcHost.replaceChildren(h("div", { class: "form-err", text: "读取快照失败：" + ((err && err.message) || err) }));
          }
        },
      });
      evidence.appendChild(h("div", { class: "cite-item" },
        h("div", { class: "filters" }, h("span", { class: "mono cite-loc", text: loc }), viewBtn),
        c.code ? h("pre", { class: "code", text: c.code }) : null,
        srcHost
      ));
    });
    if (item.detail) {
      evidence.appendChild(h("details", { class: "gate-detail detail-analysis" },
        h("summary", { text: "详细分析（Agent 原始发现说明）" }),
        h("pre", { class: "pre-wrap", text: item.detail })
      ));
    }
    evidence.appendChild(gateBlock("初核门", item.candidate_gate));
    evidence.appendChild(gateBlock("终核门", item.record_gate));
    if (item.final_verification) evidence.appendChild(gateBlock("终验门", item.final_verification));
    else if (item._bucket === "confirmed") evidence.appendChild(gateBlock("终验门", null));
    if (item.verdict) evidence.appendChild(gateBlock("最新裁决", item.verdict));

    var repro = h("div", { class: "drawer-section" }, h("h4", { text: "复现步骤" }));
    var rv = item.runtime_validation || item.runtime_verification;
    if (rv && typeof rv === "object") {
      var rvBox = h("div", { class: "repro-box" }, h("div", { class: "sub", text: "运行时验证记录：" }));
      Object.keys(rv).forEach(function (k) {
        var v = rv[k];
        if (typeof v === "string" && /^[0-9a-f]{64}$/.test(v)) {
          rvBox.appendChild(h("div", {}, h("span", { class: "mono", text: k + "：" }),
            h("a", { href: "/api/runs/" + enc(item._run) + "/artifact/" + v, target: "_blank", rel: "noopener", class: "mono", text: v.slice(0, 16) + "…" })));
        } else if (v !== null && typeof v !== "object") {
          rvBox.appendChild(h("div", { class: "sub", text: k + "：" + String(v) }));
        }
      });
      repro.appendChild(rvBox);
    } else if (item.runtime_validated === true) {
      repro.appendChild(h("div", { class: "notice-box", text: "运行时验证通过（代码写入 runtime_validated=true）；详细记录见证据链。" }));
    } else {
      repro.appendChild(h("div", { class: "notice-box", text: "尚无运行时复现记录（当前为静态结论）。" }));
    }
    repro.appendChild(h("div", { class: "sub", style: "margin-top:6px", text: "手工复现思路：以「" + (firstCitation(item) || "引用位置") + "」为入口，构造能到达该代码路径的最小输入，观察是否产生与结论一致的行为；先确认前置条件与可达性。" }));

    var fix = h("div", { class: "drawer-section" },
      h("h4", { text: "修复建议" }),
      h("div", { class: "advice-box" }, h("div", { class: "sub", style: "margin-bottom:4px", text: "基于 " + cweText(item.cwe) + " 的通用建议，需结合代码确认：" }), fixAdvice(item))
    );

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
    var humanBox = h("div", { class: "drawer-section human-review-box" },
      h("h4", { text: "人工复核（独立于 Agent 账本，不修改报告）" }),
      h("div", { class: "field" }, h("label", { text: "我的判定" }), verdictSel),
      h("div", { class: "field" }, h("label", { text: "备注" }), noteInput),
      h("div", { class: "filters" }, saveHr, clearHr, hrMsg)
    );

    var digest = item._sourceDigest || "";
    var raw = h("details", { class: "raw-meta" },
      h("summary", { text: "原始元数据（技术字段）" }),
      h("dl", { class: "kv" },
        h("dt", { text: "fact_id" }), h("dd", { text: item.fact_id || "—" }),
        h("dt", { text: "状态" }), h("dd", { text: (item.status || "—") + (item.raw_status && item.raw_status !== item.status ? "（原始 " + item.raw_status + "）" : "") }),
        h("dt", { text: "作者代理" }), h("dd", { text: String(item.author_agent_id || "—") }),
        h("dt", { text: "运行" }), h("dd", { text: String(item._run || "—") + " · " + fmtTime(item._created) }),
        h("dt", { text: "运行目标" }), h("dd", { text: item._runLabel || "—" }),
        h("dt", { text: "source_digest" }), h("dd", { class: "mono", title: digest, text: digest || "—" }),
        h("dt", { text: "runtime_validated" }), h("dd", { text: String(!!item.runtime_validated) }),
        h("dt", { text: "独立终验" }), h("dd", { text: (finalVerificationOf(item).decision || "未记录") + (finalVerificationOf(item).fact_id ? " · " + finalVerificationOf(item).fact_id : "") })
      )
    );

    var sessionLink = h("a", { class: "btn small", href: "#/runs/" + enc(item._run) + "?tab=process", text: "运行过程" });
    var closeBtn = h("button", { type: "button", class: "btn small", text: "关闭", onclick: function () { ctx.closeDrawer(); } });
    drawer.replaceChildren(
      h("div", { class: "drawer-head" },
        h("h3", { text: item.title || "候选详情" }),
        h("div", { class: "filters" }, sessionLink, closeBtn)
      ),
      h("div", { class: "drawer-body" },
        summary, pipeline, impact, evidence, repro, fix, humanBox,
        h("div", { class: "drawer-section" }, raw)
      )
    );
    drawer.hidden = false;
  }

  async function mount(host, opts) {
    opts = opts || {};
    var embedded = !!opts.embedded;
    var state = {
      runId: opts.runId || "all", projectId: opts.projectId || "",
      q: String(opts.query || "").trim().toLowerCase(),
    };
    var items = [];      // every candidate in scope (all projects when not embedded)
    var scoped = [];     // candidates of the currently selected project
    var runs = [];
    var projects = [];
    var runProject = {}; // run_id -> project id
    var loading = true;  // first paint happens before the reports are loaded
    reviewStore = {};

    var noteHost = h("div");
    var railHost = h("div", { class: "findings-projects" });
    var panel = h("div", { class: "panel" });
    var toolbar = h("div", { class: "panel-b" });
    var tableHost = h("div", { class: "panel-b flush" });

    var runSel = h("select", { "aria-label": "选择运行" });
    var searchInput = h("input", { type: "text", placeholder: "搜索标题 / CWE / 文件", "aria-label": "搜索候选" });
    var countEl = h("span", { class: "sub result-count" });
    var exportBtn = h("button", { type: "button", class: "btn small", text: "导出 CSV", onclick: exportCsv });
    var exportMd = h("button", { type: "button", class: "btn small", text: "导出汇总", onclick: exportMarkdown });
    var filterRow = h("div", { class: "filters findings-filters" });
    if (!embedded && !opts.runId) filterRow.appendChild(runSel);
    filterRow.append(
      h("div", { class: "search-box" },
        h("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, h("path", { d: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4" })),
        searchInput
      ),
      countEl
    );
    toolbar.appendChild(filterRow);
    panel.append(h("div", { class: "panel-h" },
      h("span", { text: embedded ? "本次运行候选" : "候选发现", title: "Agent 结论来自报告，未经人工复核 · 人工复核结论独立保存" }),
      h("span", { class: "spacer" }),
      exportBtn, exportMd
    ), toolbar, tableHost);
    searchInput.value = state.q;
    host.append(railHost, panel, noteHost);
    noteHost.appendChild(U.notesFold([
      "Agent 结论来自报告，未经人工复核；人工复核结论独立保存。",
      "未核验 = 尚未运行时复现或人工复核，不等于不存在。",
    ]));
    var reload = null;
    runSel.addEventListener("change", function () { state.runId = runSel.value; render(); });
    searchInput.addEventListener("input", function () { state.q = searchInput.value.trim().toLowerCase(); render(); });

    function options(sel, pairs) {
      sel.replaceChildren.apply(sel, pairs.map(function (p) { return h("option", { value: p[0], text: p[1] }); }));
    }
    function filtered() {
      var out = scoped.filter(function (it) {
        if (state.runId !== "all" && it._run !== state.runId) return false;
        var hr = humanOf(it);
        if (state.q) {
          var hay = [it.title, it.detail, it.cwe, CWE_ZH[String(it.cwe || "").toUpperCase()], it.fact_id,
            allCitationsText(it), it._runLabel, it._run, it.author_agent_id, U.sevLabel(it.severity),
            bucketMeta(it._bucket).label, hr ? (hr.note + " " + reviewLabel(hr.verdict)) : ""].join(" ").toLowerCase();
          if (hay.indexOf(state.q) === -1) return false;
        }
        return true;
      });
      // Fixed order: severity desc, agent-confirmed first, then newest run first.
      out.sort(function (a, b) {
        var d = (U.SEV_RANK[U.sevKey(b.severity)] || 0) - (U.SEV_RANK[U.sevKey(a.severity)] || 0);
        if (d) return d;
        if (a._bucket === "confirmed" && b._bucket !== "confirmed") return -1;
        if (b._bucket === "confirmed" && a._bucket !== "confirmed") return 1;
        return Number(b._created || 0) - Number(a._created || 0);
      });
      return out;
    }

    function exportCsv() {
      var rows = filtered();
      var header = ["severity", "severity_label", "cwe", "status", "agent_bucket", "agent_bucket_label", "runtime_validated", "run", "run_label", "fact_id", "title", "detail", "first_location", "all_citations", "candidate_gate_decision", "candidate_gate_detail", "record_gate_decision", "record_gate_detail", "final_gate_decision", "final_gate_detail", "verdict_decision", "verdict_detail", "author_agent_id", "human_verdict", "human_verdict_label", "human_note", "human_updated_at"];
      var lines = [header.join(",")];
      rows.forEach(function (it) {
        var hr = humanOf(it);
        var cg = it.candidate_gate && typeof it.candidate_gate === "object" ? it.candidate_gate : {};
        var rg = it.record_gate && typeof it.record_gate === "object" ? it.record_gate : {};
        var vg = it.verdict && typeof it.verdict === "object" ? it.verdict : {};
        var fg = finalVerificationOf(it);
        lines.push([
          U.sevKey(it.severity), U.sevLabel(it.severity), it.cwe || "", it.status || "", it._bucket, bucketMeta(it._bucket).label,
          String(!!it.runtime_validated), it._run, it._runLabel || "", it.fact_id || "", it.title || "", it.detail || "",
          firstCitation(it), allCitationsText(it),
          cg.decision || "", cg.detail || "", rg.decision || "", rg.detail || "",
          fg.decision || "", fg.detail || "", vg.decision || "", vg.detail || "",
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
      rows.forEach(function (it) { (byRun[it._runLabel || it._run] = byRun[it._runLabel || it._run] || []).push(it); });
      var out = ["# Cairn 候选发现汇总", "", "- 导出筛选后候选数：" + rows.length + " / " + scoped.length, "- 口径：Agent 结论未经人工复核；人工判定独立保存在各运行 `.human_reviews.json`。", ""];
      Object.keys(byRun).sort().forEach(function (label) {
        out.push("## " + label + "（" + byRun[label].length + " 条）", "");
        byRun[label].forEach(function (it) {
          var hr = humanOf(it);
          var b = bucketMeta(it._bucket);
          out.push("### " + (it.title || "候选") + "（" + U.sevLabel(it.severity) + " · " + cweText(it.cwe) + "）");
          out.push("- Agent 结论: " + b.full + "；流水线：" + pipelineSummary(it, hr));
          out.push("- 位置: " + allCitationsText(it) + "；引用数 " + (it.citations || []).length);
          out.push("- 作者代理: " + (it.author_agent_id || "—"));
          out.push("- 初核门: " + (gateText(it.candidate_gate) || "未记录"));
          out.push("- 终核门: " + (gateText(it.record_gate) || "未记录"));
          out.push("- 终验门: " + (gateText(it.final_verification) || "未记录"));
          if (it.verdict) out.push("- 最新裁决: " + gateText(it.verdict));
          if (hr) out.push("- 人工复核: " + reviewLabel(hr.verdict) + (hr.note ? " — " + hr.note : ""));
          else out.push("- 人工复核: 未复核");
          out.push("- 结论: " + conclusionText(it, hr));
          out.push("- 建议: " + adviceText(it, hr));
          out.push("- 详情: " + (it.detail || "—"));
          out.push("");
        });
      });
      try {
        download("agentloop-findings-summary.md", out.join("\n"), "text/markdown;charset=utf-8");
        A.toast("已导出候选汇总 Markdown");
      } catch (e) { A.toast("导出失败：" + ((e && e.message) || e)); }
    }

    var lastRvTip = "";

    function updateFilterCounts() {
      var rv = 0;
      scoped.forEach(function (it) {
        if (it.runtime_validated === true) rv++;
      });
      var rvPct = scoped.length ? Math.round(rv * 100 / scoped.length) : 0;
      lastRvTip = "运行时验证通过 " + rv + "（运行时验证覆盖率 " + rvPct + "%）";
    }

    function rowOf(it) {
      var b = bucketMeta(it._bucket);
      var hr = humanOf(it);
      var ps = U.pipelineStage(it, null);
      var cites = it.citations || [];
      var citeDetails = h("details", { class: "inline-cites", onclick: function (ev) { ev.stopPropagation(); } },
        h("summary", { text: "引用 " + cites.length }),
        h("div", { class: "inline-cites-list" }, cites.length ? cites.map(function (c) { return h("div", { class: "mono", text: citeLoc(c) }); }) : [h("div", { class: "sub", text: "无引用" })])
      );
      var sev = U.sevKey(it.severity);
      return h("tr", { class: "clickable", onclick: function () { openDrawer(it); } },
        h("td", { class: "nowrap" }, pill(U.sevLabel(it.severity), sev)),
        h("td", { class: "col-main" },
          h("div", { class: "cell-title cell-ellipsis", title: it.title || "", text: it.title || "(无标题)" }),
          h("div", { class: "cell-sub" }, (it.cwe ? cweText(it.cwe) + " · " : "") + (it._runLabel || "")),
          citeDetails
        ),
        h("td", { class: "mono muted" }, h("div", { class: "cell-ellipsis", title: firstCitation(it), text: firstCitation(it) })),
        h("td", {}, pill(ps.label, ps.cls || b.cls)),
        h("td", {}, hr ? pill(reviewLabel(hr.verdict), REVIEW_CLS[hr.verdict] || "") : h("span", { class: "sub", text: "未复核" })),
        h("td", { class: "cell-actions sticky-actions" },
          h("button", {
            type: "button", class: "btn small", text: "查看",
            onclick: function (ev) { ev.stopPropagation(); openDrawer(it); },
          })
        )
      );
    }

    function tableFor(rows) {
      return h("div", { class: "tbl-wrap" },
        h("table", { class: "tbl findings-table" },
          h("thead", {}, h("tr", {},
            h("th", { text: "严重度" }), h("th", { text: "候选 / 分类" }), h("th", { text: "位置" }),
            h("th", { text: "流水线状态", title: lastRvTip }), h("th", { text: "人工复核" }), h("th", { class: "cell-actions sticky-actions", text: "操作" })
          )),
          h("tbody", {}, rows.map(rowOf))
        )
      );
    }

    // Project rail: one entry per audit project (ungrouped findings last).
    function renderProjectRail() {
      if (embedded) { railHost.replaceChildren(); railHost.hidden = true; return; }
      railHost.hidden = false;
      var list = projects.filter(function (p) { return !p.virtual; });
      var ungrouped = projects.filter(function (p) { return p.virtual; })[0] || null;
      var chips = list.map(function (p) {
        var st = p.stats || {};
        var active = p.id === state.projectId;
        return h("button", {
          type: "button", class: "chip select-chip " + (active ? "is-selected" : ""),
          title: (p.title || p.id) + " · 已确认 " + U.confirmedCount(st) + " · 高危 " + U.highCount(st),
          onclick: function () { selectProject(p.id); },
        },
          h("span", { class: "chip-name", text: p.title || p.id }),
          h("span", { class: "chip-meta", text: "已确认 " + U.confirmedCount(st) + " · 高危 " + U.highCount(st) })
        );
      });
      if (ungrouped) {
        var uActive = ungrouped.id === state.projectId;
        chips.push(h("button", {
          type: "button", class: "chip select-chip " + (uActive ? "is-selected" : ""),
          title: "未归属项目的候选发现",
          onclick: function () { selectProject(ungrouped.id); },
        },
          h("span", { class: "chip-name", text: "未分组" }),
          h("span", { class: "chip-meta", text: (ungrouped.run_count || 0) + " 次运行" })
        ));
      }
      var cur = projects.filter(function (p) { return p.id === state.projectId; })[0];
      if (loading && !chips.length) {
        railHost.replaceChildren(h("div", { class: "findings-project-rail" },
          h("span", { class: "rail-label", text: "项目" }),
          h("div", { class: "chips rail-chips" }, [h("span", { class: "sub", text: "正在读取项目…" })])
        ));
        return;
      }
      railHost.replaceChildren(
        h("div", { class: "findings-project-rail" },
          h("span", { class: "rail-label", text: "项目" }),
          h("div", { class: "chips rail-chips" }, chips)
        ),
        cur ? h("div", { class: "rail-current" },
          h("span", { class: "sub", text: "当前项目：" }),
          h("span", { class: "rail-current-name", text: cur.title || cur.id }),
          h("span", { class: "sub", text: "· 目标 " + (U.basename(cur.target_dir) || "未设置") })
        ) : null
      );
    }

    // Runs of the currently selected project; the picker never exposes raw run ids.
    function projectRunsOf(pid) {
      return runs.filter(function (r) { return runProject[r.run_id] === pid; });
    }
    function refreshRunOptions() {
      var list = embedded ? runs : projectRunsOf(state.projectId);
      var runOpts = [h("option", { value: "all", text: "全部运行" })];
      list.forEach(function (r) { runOpts.push(h("option", { value: r.run_id, text: U.runOptionLabel(r) })); });
      if (state.runId !== "all" && !list.some(function (r) { return r.run_id === state.runId; })) {
        runOpts.push(h("option", { value: state.runId, text: "当前运行" }));
      }
      runSel.replaceChildren.apply(runSel, runOpts);
      runSel.value = state.runId;
    }
    function rescope() {
      scoped = embedded ? items : items.filter(function (it) { return it._project === state.projectId; });
      refreshRunOptions();
    }
    // The URL always carries the current project so a reload lands on the same scope.
    function syncUrl() {
      if (embedded) return;
      try {
        var params = new URLSearchParams((location.hash.split("?")[1] || ""));
        params.set("project", state.projectId);
        var q = params.toString();
        history.replaceState(null, "", "#/findings" + (q ? "?" + q : ""));
      } catch (e) { /* deep link is best effort */ }
    }
    function selectProject(pid) {
      if (state.projectId === pid) return;
      state.projectId = pid;
      state.runId = "all";
      syncUrl();
      rescope();
      render();
    }

    function render() {
      var rows = filtered();
      var hasFilter = !!state.q || state.runId !== "all";
      countEl.textContent = hasFilter ? "匹配 " + rows.length + " 条" : "";
      updateFilterCounts();
      renderProjectRail();

      if (!rows.length && loading) {
        tableHost.replaceChildren(h("div", { class: "state-box" },
          h("div", { class: "state-title", text: "正在读取候选发现…" }),
          h("div", { class: "state-desc", text: "正在按项目汇总各次运行的报告结论。" })
        ));
        return;
      }
      if (!rows.length) {
        tableHost.replaceChildren(h("div", { class: "state-box" },
          h("div", { class: "state-title", text: scoped.length ? "当前筛选没有匹配的候选" : "这个项目还没有候选发现" }),
          h("div", { class: "state-desc", text: scoped.length ? "试试调整搜索条件，或切换项目 / 运行。" : "先到「项目工作台」为该项目发起一次审计。" }),
          scoped.length ? null : h("div", { class: "state-actions" }, h("a", { class: "btn primary", href: "#/workbench", text: "打开项目工作台" }))
        ));
        return;
      }
      tableHost.replaceChildren(tableFor(rows));
    }

    async function load() {
      var res = await Promise.all([api("/api/runs"), api("/api/projects")]);
      runs = res[0].runs || [];
      projects = res[1].projects || [];
      runProject = {};
      projects.forEach(function (p) {
        (p.runs || []).forEach(function (r) { if (r.run_id) runProject[r.run_id] = p.id; });
      });
      runs.forEach(function (r) {
        if (r.run_id && r.project_id && !runProject[r.run_id]) runProject[r.run_id] = r.project_id;
      });
      if (!embedded) {
        var known = projects.some(function (p) { return p.id === state.projectId; });
        if (!known) {
          // Default: the most recently audited project.
          var pick = null;
          projects.forEach(function (p) {
            if (p.virtual) return;
            if (!pick || Number(p.last_run_created_at || 0) > Number(pick.last_run_created_at || 0)) pick = p;
          });
          if (!pick) pick = projects[0] || null;
          state.projectId = pick ? pick.id : "";
        }
      }
      refreshRunOptions();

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
      var cwes = {};
      reports.forEach(function (res, idx) {
        if (res.status !== "fulfilled" || !res.value) return;
        var run = targets[idx];
        var rep = res.value;
        var findings = rep.findings || {};
        var runLabel = run.created_at ? U.runLabel(run) : "未知时间运行";
        Object.keys(findings).forEach(function (bucket) {
          var arr = findings[bucket];
          if (!Array.isArray(arr)) return;
          arr.forEach(function (it) {
            var full = Object.assign({}, it, {
              _bucket: bucket, _run: run.run_id, _runStatus: run.status,
              _runLabel: runLabel, _project: runProject[run.run_id] || "",
              _model: run.model || "", _created: run.created_at,
              _sourceDigest: rep.source_digest || "",
            });
            next.push(full);
            if (it.cwe) cwes[it.cwe] = true;
          });
        });
      });
      items = next;
      rescope();
      syncUrl();
      loading = false;
      render();
      if (opts.openFactId) {
        var target = items.filter(function (x) { return x.fact_id === opts.openFactId; })[0];
        if (target) openDrawer(target);
      }
    }
    currentRerender = render;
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
        h("div", { class: "titles" }, h("h2", { text: "候选发现" }))
      );
      var host = h("div");
      root.replaceChildren(pageHead, host);
      return await mount(host, {
        runId: params.runId, projectId: params.project || "", embedded: false,
        ctx: ctx, query: params.q || "", openFactId: params.fact || "",
      });
    },
  });

  window.AgentloopFindings = { mount: mount, openDrawer: openDrawer, reviewStore: reviewStore, cweText: cweText };
})();
