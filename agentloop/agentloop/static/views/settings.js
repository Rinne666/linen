/* System settings: providers, agent roles, sandbox doctor, event log, account. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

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
        : (b.id === "openai" && isLocalGateway ? pill("环境变量 Key 未设置 · 本机回环默认使用内置 magpie 凭证", "info") : pill("未检测到环境变量 Key", "info"));
      return h("div", { class: "stat-card" },
        h("div", { class: "stat-label", text: b.id }),
        h("div", { class: "stat-value provider-label", text: b.label || b.id }),
        h("div", { class: "stat-note", text: b.available ? "可用" : "不可用" }),
        h("div", { class: "provider-key-row" }, keyNote)
      );
    });
    var healthRows = [
      ["生效后端", "openai"],
      ["生效 Base URL", effectiveBase],
      ["生效模型", cfg.default_openai_model || "—"],
      ["网关连通性", health ? (health.reachable ? "可达（HTTP " + health.status + " · " + health.latency_ms + "ms）" : "不可达" + (health.error ? "：" + health.error : "")) : "探测失败"],
      ["网关端点", health ? health.gateway_url : (effectiveBase === "—" ? "—" : effectiveBase.replace(/\/$/, "") + "/models")],
    ];
    var presets = (cfg.model_presets || []).map(function (p) {
      return h("tr", {},
        h("td", { text: p.id }), h("td", { text: p.label || "—" }),
        h("td", { class: "mono", text: p.backend || "—" }), h("td", { class: "mono", text: p.model || "—" }),
        h("td", { class: "mono muted", text: p.base_url || "—" })
      );
    });
    host.replaceChildren(
      section("当前生效端点与网关连通性", h("div", {},
        kvList(healthRows),
        health ? h("div", { class: "filters health-line" }, health.reachable ? pill("网关可达", "ok") : pill("网关不可达", "bad")) : null
      )),
      section("后端", h("div", {},
        h("div", { class: "stat-row" }, cards),
        h("p", { class: "sub", text: "API Key 只在本次请求的内存中使用，永不写入项目配置、SQLite、事件或报告；环境变量 Key 不会附带发往不同源的显式 base_url。" })
      )),
      section("模型预设", presets.length ? h("div", { class: "tbl-wrap" },
        h("table", { class: "tbl" },
          h("thead", {}, h("tr", {}, h("th", { text: "ID" }), h("th", { text: "说明" }), h("th", { text: "后端" }), h("th", { text: "模型" }), h("th", { text: "Base URL" }))),
          h("tbody", {}, presets)
        )
      ) : h("div", { class: "empty", text: "没有模型预设" })),
      section("默认端点", kvList([
        ["OPENAI_BASE_URL", cfg.openai_base_url],
        ["默认模型", cfg.default_openai_model],
        ["默认目标目录", cfg.default_target],
      ]))
    );
  }

  async function renderAgents(host) {
    var data = await api("/api/agents");
    var roles = data.roles || [];
    var tbl = h("table", { class: "tbl" },
      h("thead", {}, h("tr", {}, h("th", { text: "角色" }), h("th", { text: "可派发" }), h("th", { text: "职责（代码定义）" }))),
      h("tbody", {}, roles.map(function (r) {
        return h("tr", {},
          h("td", { class: "mono", text: r.role }),
          h("td", {}, r.spawnable ? pill("spawnable", "ok") : pill("仅由运行时绑定", "")),
          h("td", { text: r.description || "" })
        );
      }))
    );
    host.replaceChildren(
      section("Agent 角色", h("div", {},
        h("p", { class: "sub", text: data.editable === false ? "角色与工具权限在 runtime.py 中由代码定义，控制台只读展示（不学 ARTEX 的 DB 覆盖工具可见性）。" : "" }),
        h("div", { class: "tbl-wrap" }, tbl)
      )),
      section("系统提示基座（只读）", h("pre", { class: "pre-wrap", text: data.system_base || "" }))
    );
  }

  async function renderSandbox(host) {
    var out = h("pre", { class: "pre-wrap", text: "点击「运行体检」调用 /api/sandbox/doctor。" });
    var status = h("div", { class: "filters" });
    var btn = h("button", {
      type: "button", class: "btn primary", text: "运行体检",
      onclick: async function () {
        btn.disabled = true;
        status.replaceChildren(h("span", { class: "sub", text: "正在检查 Docker 与沙箱镜像…" }));
        try {
          var rep = await api("/api/sandbox/doctor");
          var checks = rep.checks || {};
          status.replaceChildren.apply(status, Object.keys(checks).map(function (k) {
            return pill(k + ": " + (checks[k] ? "ok" : "fail"), checks[k] ? "ok" : "bad");
          }));
          out.textContent = JSON.stringify(rep, null, 2);
        } catch (err) {
          status.replaceChildren(h("span", { class: "sub", text: "体检失败：" + ((err && err.message) || "未知错误") }));
          out.textContent = (err && err.data) ? JSON.stringify(err.data, null, 2) : String((err && err.message) || err);
        } finally {
          btn.disabled = false;
        }
      },
    });
    host.replaceChildren(section("Docker 沙箱体检（fail-closed）", h("div", {},
      h("p", { class: "sub", text: "沙箱不可用时运行时 fail-closed 记录原因，绝不回退宿主执行。体检只读，不启动审计。" }),
      h("div", { class: "filters" }, btn, status),
      out
    )));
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
      select.appendChild(h("option", { value: r.run_id, text: r.run_id + " · " + r.status + " · " + (r.backend || "") }));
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
    host.replaceChildren(section("事件日志（复用运行事件视图）", h("div", {},
      h("div", { class: "filters" }, select),
      hostBox
    )));
    await loadEvents();
  }

  async function renderAccount(host) {
    var st = await ctx.refreshStatus();
    var pairs = [
      ["认证开关", st.enabled ? "已启用 (AGENTLOOP_AUTH / --auth)" : "未启用（默认仅 127.0.0.1 回环）"],
      ["初始化", st.initialized ? "已完成" : "未完成"],
      ["当前会话", !st.enabled ? "未启用认证（回环免登录）" : (st.authenticated ? "已登录 admin" : "未登录")],
      ["Token 有效期", st.token_ttl_seconds ? Math.round(st.token_ttl_seconds / 86400) + " 天" : "—"],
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
