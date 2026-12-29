/* System settings: providers, agent roles, sandbox doctor, event log, account. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;

  var TABS = [
    { id: "providers", label: "模型与服务", sub: "默认后端、网关预设与环境状态；api_key 只驻留内存，不落盘（只读）。" },
    { id: "agents", label: "Agent 角色", sub: "Agent 角色与系统提示基座（只读，角色与工具策略由代码定义）。" },
    { id: "sandbox", label: "沙箱体检", sub: "Docker 沙盒与主动隔离探针体检（只读）。" },
    { id: "logs", label: "事件日志", sub: "append-only 事件账本最近记录，最新在前。" },
    { id: "account", label: "账户与权限", sub: "登录鉴权状态、会话与管理密码。" },
  ];
  function tabMeta(id) {
    for (var i = 0; i < TABS.length; i++) if (TABS[i].id === id) return TABS[i];
    return TABS[0];
  }

  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function section(title, content) {
    return h("div", { class: "panel" }, h("div", { class: "panel-h" }, h("span", { text: title })), h("div", { class: "panel-b" }, content));
  }
  function kvList(pairs) {
    var dl = h("dl", { class: "kv" });
    pairs.forEach(function (p) {
      dl.appendChild(h("dt", { text: p[0] }));
      dl.appendChild(h("dd", { text: p[1] == null ? "—" : String(p[1]) }));
    });
    return dl;
  }

  async function renderProviders(host) {
    var cfg = await api("/api/config");
    var health = null;
    try { health = await api("/api/providers/health"); } catch (e) { health = null; }
    var backends = cfg.backends || [];
    var effectiveBase = cfg.openai_base_url || "—";
    var isLocalGateway = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/.test(effectiveBase);
    var cards = backends.map(function (b) {
      var keyNote = b.env_key_present ? pill("环境变量 Key 已配置", "ok")
        : (b.id === "openai" && isLocalGateway ? h("span", { class: "sub", text: "未设置环境变量 Key · 本机回环使用内置网关凭证" }) : pill("未检测到环境变量 Key", "info"));
      return h("div", { class: "stat-card" },
        h("div", { class: "stat-label", text: b.id === "openai" ? "OpenAI 兼容接口" : (b.id === "anthropic" ? "Anthropic 接口" : b.id) }),
        h("div", { class: "stat-value provider-label", text: b.label || b.id }),
        h("div", { class: "stat-note", text: b.available ? "可用" : "不可用" }),
        h("div", { class: "provider-key-row" }, keyNote)
      );
    });
    var healthRows = [
      ["生效后端", "OpenAI 兼容接口"],
      ["生效 Base URL", U.maskUrl(effectiveBase)],
      ["生效模型", cfg.default_openai_model || "—"],
      ["网关连通性", health ? (health.reachable ? "可达（HTTP " + health.status + " · " + health.latency_ms + "ms）" : "不可达" + (health.error ? "：" + health.error : "")) : "探测失败"],
      ["网关端点", health ? U.maskUrl(health.gateway_url) : U.maskUrl(String(effectiveBase).replace(/\/$/, "") + "/models")],
    ];
    var sensitive = h("details", { class: "sensitive-box" },
      h("summary", { text: "敏感配置（已脱敏，点击展开查看）" }),
      h("div", { class: "sensitive-body" },
        h("div", { class: "sub", text: "网关地址与预设端点默认脱敏显示；完整值仅在配置文件中维护。" }),
        h("div", { class: "kv" },
          h("span", { class: "mono", text: "OPENAI_BASE_URL：" + U.maskUrl(cfg.openai_base_url) }),
          h("span", { class: "mono", text: "默认模型：" + (cfg.default_openai_model || "—") }),
          h("span", { class: "mono", text: "默认目标目录：" + U.maskUrl(cfg.default_target) })
        )
      )
    );
    var presets = (cfg.model_presets || []).map(function (p) {
      return h("tr", {},
        h("td", { text: p.id }), h("td", { text: p.label || "—" }),
        h("td", { class: "mono", text: p.backend || "—" }), h("td", { class: "mono", text: p.model || "—" }),
        h("td", { class: "mono muted", text: U.maskUrl(p.base_url || "—") })
      );
    });
    host.replaceChildren(
      section("当前生效端点与网关连通性", h("div", {},
        kvList(healthRows),
        h("div", { class: "filters health-line" }, health ? (health.reachable ? pill("网关可达", "ok") : pill("网关不可达", "bad")) : pill("探测失败", "bad"), sensitive)
      )),
      section("后端", h("div", {},
        h("div", { class: "stat-row" }, cards),
        h("p", { class: "sub", text: "API Key 只在本次请求的内存中使用，永不写入项目配置、SQLite、事件或报告；环境变量 Key 不会附带发往不同源的显式 base_url。" })
      )),
      section("模型预设", presets.length ? h("div", { class: "tbl-wrap" },
        h("table", { class: "tbl" },
          h("thead", {}, h("tr", {}, h("th", { text: "ID" }), h("th", { text: "说明" }), h("th", { text: "后端" }), h("th", { text: "模型" }), h("th", { text: "Base URL（已脱敏）" }))),
          h("tbody", {}, presets)
        )
      ) : h("div", { class: "empty", text: "没有模型预设" })),
      section("默认端点", h("div", {}, h("div", { class: "sub", style: "margin-bottom:6px", text: "默认目标目录与网关地址已脱敏；敏感配置统一折叠在上方。「默认端点」保持只读。" }),
        kvList([["OPENAI_BASE_URL", U.maskUrl(cfg.openai_base_url)], ["默认模型", cfg.default_openai_model], ["默认目标目录", U.maskUrl(cfg.default_target)]])))
    );
  }

  var ROLE_STAGE_LABEL = {
    lead: "全流程（编排）", recon: "阶段 2 · 侦察与架构", hunter: "阶段 4 · 分波狩猎", trace: "阶段 4 · 分波狩猎（跨文件追踪）",
    verifier: "阶段 6 · 候选复核", record_verifier: "阶段 7 · 独立记录复核", critic: "阶段 5 · 覆盖复盘", reproducer: "阶段 7 · 运行时复现验证",
  };
  var ROLE_FAILURE = {
    lead: "整次审计无主控：无法派发子代理、收敛或生成报告。",
    recon: "入口与攻击面清单缺失，后续猎查盲区增大。",
    hunter: "候选覆盖不足或误报增多，严重漏洞可能漏报。",
    trace: "跨文件数据流链路不清，候选证据链不完整。",
    verifier: "候选无法通过初核，停在未核验或待复核。",
    record_verifier: "候选无法取得终核结论，不能成为已确认。",
    critic: "覆盖缺口与误报风险未被评估，可能遗漏补查。",
    reproducer: "高危候选无法取得运行时复现证据，只能保持静态结论。",
  };

  async function renderAgents(host) {
    var data = await api("/api/agents");
    var roles = data.roles || [];
    var cards = roles.map(function (r) {
      return h("div", { class: "panel role-card" },
        h("div", { class: "panel-b" },
          h("div", { class: "role-head" },
            h("div", {},
              h("div", { class: "role-name", text: r.role }),
              h("div", { class: "role-stage", text: ROLE_STAGE_LABEL[r.role] || "未映射阶段" })
            ),
            r.spawnable ? pill("可由主控派发", "ok") : pill("运行时绑定", "violet")
          ),
          h("div", { class: "role-desc", text: r.description || "" }),
          h("div", { class: "role-meta" },
            h("div", { class: "role-meta-row" }, h("b", { text: "负责阶段：" }), h("span", { text: ROLE_STAGE_LABEL[r.role] || "—" })),
            h("div", { class: "role-meta-row fail" }, h("b", { text: "失败影响：" }), h("span", { text: ROLE_FAILURE[r.role] || "对应阶段可能停滞或缺少结论。" }))
          )
        )
      );
    });
    host.replaceChildren(
      section("Agent 角色与八阶段对应", h("div", {},
        h("p", { class: "sub", text: data.editable === false ? "角色与工具权限由代码定义，控制台只读展示；每个角色对应八阶段中的固定位置。" : "" }),
        h("div", { class: "role-grid" }, cards)
      )),
      section("系统提示基座（只读）", h("pre", { class: "pre-wrap", text: data.system_base || "" }))
    );
  }

  async function renderSandbox(host) {
    var body = h("div", { class: "panel-b" });
    var panel = h("div", { class: "panel" },
      h("div", { class: "panel-h" }, h("span", { text: "Docker 沙箱体检（fail-closed）" }),
        h("span", { class: "sub", text: "只读检查，不启动审计" })),
      body
    );
    host.replaceChildren(panel);
    function showIdle() {
      body.replaceChildren(h("div", { class: "state-box" },
        h("div", { class: "state-title", text: "尚未体检" }),
        h("div", { class: "state-desc", text: "检查 Docker 守护进程、沙箱运行时与本地镜像是否就绪。沙箱不可用时运行时 fail-closed 记录原因，绝不回退宿主执行。" }),
        h("div", { class: "state-actions" }, h("button", { type: "button", class: "btn primary", text: "运行体检", onclick: runDoctor }))
      ));
    }
    function showLoading() {
      body.replaceChildren(h("div", { class: "state-box" },
        h("div", { class: "state-title", text: "正在检查 Docker 与沙箱镜像…" }),
        h("div", { class: "state-desc", text: "通常需要几秒钟。" })
      ));
    }
    function showResult(rep, err) {
      var ok = rep && rep.ready;
      var checks = (rep && rep.checks) || {};
      var pills = Object.keys(checks).map(function (k) {
        var labels = { daemon: "Docker 守护进程", runtime_available: "沙箱运行时", image_present: "沙箱镜像" };
        return pill((labels[k] || k) + "：" + (checks[k] ? "通过" : "未通过"), checks[k] ? "ok" : "bad");
      });
      var reasons = (rep && rep.reasons) || [];
      var top = err
        ? h("div", { class: "state-box error" },
          h("div", { class: "state-title", text: "体检失败" }),
          h("div", { class: "state-desc", text: (err && err.message) || "未知错误" }),
          h("div", { class: "state-actions" }, h("button", { type: "button", class: "btn primary", text: "重试体检", onclick: runDoctor })))
        : h("div", { class: "state-box " + (ok ? "ok" : "warn") },
          h("div", { class: "state-title", text: ok ? "沙箱已就绪" : "沙箱暂不可用（fail-closed）" }),
          h("div", { class: "state-desc", text: ok ? "可以进行运行时复现；验证在断网、只读快照的加固容器内执行。" : (reasons.join("；") || "请检查 Docker 与镜像配置；运行时将跳过动态验证并如实披露。") }),
          h("div", { class: "filters", style: "justify-content:center" }, pills),
          h("div", { class: "state-actions" }, h("button", { type: "button", class: "btn", text: "重新体检", onclick: runDoctor }))
        );
      var raw = h("details", { class: "raw-meta", style: "margin-top:12px" },
        h("summary", { text: "体检原始结果（JSON）" }),
        h("pre", { class: "pre-wrap", text: JSON.stringify(rep || { error: (err && err.message) || String(err) }, null, 2) })
      );
      body.replaceChildren(top, raw);
    }
    async function runDoctor() {
      showLoading();
      try {
        var rep = await api("/api/sandbox/doctor");
        try { sessionStorage.setItem("agentloop_sandbox_health", JSON.stringify({ ready: !!rep.ready, checks: rep.checks || {} })); } catch (e) { /* ignore */ }
        if (window.AgentloopBadges) window.AgentloopBadges.refresh();
        showResult(rep, null);
      } catch (err) {
        try { sessionStorage.setItem("agentloop_sandbox_health", JSON.stringify({ ready: false, error: (err && err.message) || "error" })); } catch (e2) { /* ignore */ }
        if (window.AgentloopBadges) window.AgentloopBadges.refresh();
        showResult(null, err);
      }
    }
    showIdle();
  }

  function summarizeEvent(ev) {
    var p = ev.payload || {};
    if (ev.type === "agent.step") {
      var calls = (p.tool_calls || []).map(function (c) { return c.name; }).join(",");
      return (p.kind || "step") + (p.agent_id ? " · " + p.agent_id : "") + (calls ? " · " + calls : "") + (p.text ? " · " + String(p.text).slice(0, 80) : "");
    }
    if (ev.type === "fact.recorded" || ev.type === "node.created") {
      return [p.fact_type || p.type || "", p.title || ""].filter(Boolean).join(" · ") || JSON.stringify(p).slice(0, 120);
    }
    var s = "";
    try { s = JSON.stringify(p); } catch (e) { s = String(p); }
    return s.length > 160 ? s.slice(0, 160) + "…" : s;
  }

  async function renderLogs(host) {
    var runsRes = await api("/api/runs");
    var runs = runsRes.runs || [];
    var select = h("select", { "aria-label": "选择运行" });
    runs.forEach(function (r) {
      select.appendChild(h("option", { value: r.run_id, text: U.runLabel(r) + " · " + U.statusText(r.status) }));
    });
    var hostBox = h("div");
    var eventView = h("div");
    async function loadEvents() {
      var rid = select.value;
      if (!rid) { hostBox.replaceChildren(h("div", { class: "empty", text: "还没有运行记录。" })); return; }
      if (window.AgentloopEventView && window.AgentloopEventView.mount) {
        try {
          await window.AgentloopEventView.mount(eventView, { runId: rid });
          hostBox.replaceChildren(eventView);
          return;
        } catch (err) {
          hostBox.replaceChildren(h("div", { class: "empty", text: "加载事件失败：" + ((err && err.message) || "未知错误") }));
          return;
        }
      }
      hostBox.replaceChildren(h("div", { class: "empty", text: "事件视图组件未加载。" }));
    }
    select.addEventListener("change", loadEvents);
    host.replaceChildren(section("事件日志（结构化日志表）", h("div", {},
      h("div", { class: "filters" }, h("span", { class: "sub", text: "选择运行" }), select),
      hostBox
    )));
    await loadEvents();
  }

  async function renderAccount(host) {
    var st = await ctx.refreshStatus();
    var pairs = [
      ["当前身份", st.enabled ? (st.authenticated ? "admin（管理员）" : "未登录") : "本机用户（回环免登录）"],
      ["访问范围", st.enabled ? "需登录会话（127.0.0.1 回环）" : "仅 127.0.0.1 回环可访问"],
      ["认证开关", st.enabled ? "已启用 (AGENTLOOP_AUTH / --auth)" : "未启用（默认仅 127.0.0.1 回环）"],
      ["初始化", st.initialized ? "已完成" : "未完成"],
      ["当前会话", !st.enabled ? "未启用认证（回环免登录）" : (st.authenticated ? "已登录 admin" : "未登录")],
      ["会话令牌有效期", st.token_ttl_seconds ? Math.round(st.token_ttl_seconds / 86400) + " 天" : "—"],
    ];
    var cards = [section("权限状态", kvList(pairs))];
    if (st.enabled && st.authenticated) {
      var cur = h("input", { type: "password", autocomplete: "current-password" });
      var nxt = h("input", { type: "password", autocomplete: "new-password" });
      var cfm = h("input", { type: "password", autocomplete: "new-password" });
      var msg = h("div", { class: "form-err", text: "" });
      var btn = h("button", {
        type: "button", class: "btn primary", text: "修改密码",
        onclick: async function () {
          msg.className = "form-err"; msg.textContent = "";
          if (nxt.value !== cfm.value) { msg.textContent = "两次新密码不一致"; return; }
          btn.disabled = true;
          try {
            await api("/api/auth/change-password", { method: "POST", body: { current_password: cur.value, new_password: nxt.value } });
            cur.value = nxt.value = cfm.value = "";
            msg.className = "form-ok"; msg.textContent = "密码已更新，旧会话已失效。";
            A.toast("密码已更新");
          } catch (err) {
            msg.textContent = (err && err.message) || "修改失败";
          } finally { btn.disabled = false; }
        },
      });
      var logout = h("button", {
        type: "button", class: "btn", text: "退出登录",
        onclick: async function () {
          try { await api("/api/auth/logout", { method: "POST", body: {} }); } catch (e) { /* ignore */ }
          await ctx.refreshStatus();
          A.navigate("#/login");
        },
      });
      cards.push(section("修改管理员密码", h("div", {},
        h("div", { class: "field" }, h("label", { text: "当前密码" }), cur),
        h("div", { class: "field" }, h("label", { text: "新密码（8-72 字节）" }), nxt),
        h("div", { class: "field" }, h("label", { text: "确认新密码" }), cfm),
        msg,
        h("div", { class: "filters" }, btn, logout)
      )));
    } else if (!st.enabled) {
      cards.push(section("如何启用", h("pre", { class: "code", text: "AGENTLOOP_AUTH=1 python3 -m agentloop serve --host 127.0.0.1 --port 8790\n# 或 python3 -m agentloop serve --auth\n# 首次启动把 stderr 打印的 setup token（或 runs_root/_auth/setup-token.txt）填入初始化页面" })));
    } else {
      cards.push(section("登录", h("div", {}, h("a", { class: "btn primary", href: "#/login", text: "去登录" }))));
    }
    host.replaceChildren.apply(host, cards);
  }

  A.register("settings", {
    title: function (params) { return tabMeta((params && params.tab) || "providers").label; },
    render: async function (root, params) {
      var tab = params.tab || "providers";
      if (!TABS.some(function (t) { return t.id === tab; })) tab = "providers";
      var meta = tabMeta(tab);
      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: meta.label }),
          h("div", { class: "sub", text: meta.sub })
        )
      );
      var host = h("div");
      root.replaceChildren(pageHead, host);
      ctx.setMeta(meta.label);
      try {
        if (tab === "providers") await renderProviders(host);
        else if (tab === "agents") await renderAgents(host);
        else if (tab === "sandbox") await renderSandbox(host);
        else if (tab === "logs") await renderLogs(host);
        else if (tab === "account") await renderAccount(host);
      } catch (err) {
        if (err && err.status === 401) return;
        host.replaceChildren(h("div", { class: "panel error-panel" }, h("div", { class: "panel-b" },
          h("h3", { text: "设置加载失败" }), h("p", { text: (err && err.message) || String(err) }))));
      }
    },
  });
})();
