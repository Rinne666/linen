/* 扩展能力：Skill 目录（渐进披露）、MCP server 配置概要与插件信任状态（只读，来源 GET /api/extensions）。 */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function statCard(label, value, cls, note) {
    return h("div", { class: "stat-card" },
      h("div", { class: "stat-label", text: label }),
      h("div", { class: "stat-value " + (cls || ""), text: String(value) }),
      note ? h("div", { class: "stat-note", text: note }) : null
    );
  }
  function trustPill(trust) {
    return trust === "full" ? pill("full（可写）", "warn") : pill("read-only", "ok");
  }
  function pluginStatePill(state) {
    if (state === "trusted") return pill("trusted", "ok");
    if (state === "untrusted") return pill("untrusted", "warn");
    if (state === "changed") return pill("changed", "bad");
    return pill(state || "unknown", "bad");
  }
  function shortSha(sha) { return sha ? String(sha).slice(0, 12) : "—"; }

  A.register("extensions", {
    title: "扩展能力",
    render: async function (root) {
      var state = { data: null };

      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "扩展能力" }),
          h("div", { class: "sub", text: "Skill 运行时（渐进披露：名称+描述目录常驻、正文按需读取）、MCP 工具适配与 Plugin 信任状态。本页只读：MCP 定义只在本地 mcp_servers.json（或 AGENTLOOP_MCP_CONFIG），插件信任只用 CLI 签署。" })
        ),
        h("div", { class: "page-actions" },
          h("button", { type: "button", class: "btn", text: "刷新", onclick: function () { load().catch(showErr); } })
        )
      );
      var statsHost = h("section", { class: "stat-row" });
      var skillsHost = h("div", { class: "panel", style: "margin-bottom:16px" });
      var mcpHost = h("div", { class: "panel", style: "margin-bottom:16px" });
      var pluginsHost = h("div", { class: "panel" });
      root.replaceChildren(pageHead, statsHost, skillsHost, mcpHost, pluginsHost);

      function showErr(err) {
        if (err && err.status === 401) return;
        A.toast((err && err.message) || String(err));
      }

      function renderStats() {
        var ext = state.data || {};
        var cat = ((ext.skills || {}).catalog) || [];
        var servers = ((ext.mcp || {}).servers) || [];
        var plugins = ext.plugins || [];
        var trusted = plugins.filter(function (p) { return p.state === "trusted"; }).length;
        statsHost.replaceChildren(
          statCard("技能目录条目", cat.length, "", "常驻 system prompt 的名称+描述"),
          statCard("目录预算", ((ext.skills || {}).brief_chars || 0) + " 字符", "", "上限 1800，正文按需 read_skill"),
          statCard("MCP servers", servers.length, "", "仅 lead/recon/hunter/trace 可用"),
          statCard("已信任插件", trusted + " / " + plugins.length, trusted === plugins.length ? "" : "warn", "整树 SHA-256 信任，变更即失效")
        );
      }

      function renderSkills() {
        var cat = ((state.data || {}).skills || {}).catalog || [];
        var rows = cat.map(function (s) {
          return h("tr", {},
            h("td", {}, h("span", { class: "mono", text: s.name })),
            h("td", {}, s.source === "project" ? pill("project", "info") : pill(s.source || "plugin", "violet")),
            h("td", { text: s.description || "" })
          );
        });
        skillsHost.replaceChildren(
          h("div", { class: "panel-h" },
            h("span", { text: "技能目录（SKILL.md · 渐进披露）" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "read_skill 取正文 · read_skill_file 取附件 · 技能只是方法，不是证据、不授予权限" })
          ),
          cat.length ? h("div", { class: "tbl-wrap" }, h("table", { class: "tbl" },
            h("thead", {}, h("tr", {}, h("th", { text: "技能" }), h("th", { text: "来源" }), h("th", { text: "描述" }))),
            h("tbody", {}, rows)
          )) : h("div", { class: "tbl-empty", text: "尚无技能：在 agentloop/skills/<name>/SKILL.md 添加，或在技能库新建。" })
        );
      }

      function renderMcp() {
        var mcp = (state.data || {}).mcp || {};
        var servers = mcp.servers || [];
        var rows = servers.map(function (s) {
          var target = s.transport === "stdio"
            ? ((s.command || "") + ((s.args && s.args.length) ? " " + s.args.join(" ") : ""))
            : (s.url || "");
          var creds = s.transport === "stdio"
            ? ((s.env_vars || []).join(", ") || "—")
            : (s.bearer_token_env_var || "—");
          return h("tr", {},
            h("td", {}, h("span", { class: "mono", text: s.name })),
            h("td", { class: "mono muted", text: s.transport || "—" }),
            h("td", {}, s.enabled === false ? pill("disabled", "") : pill("enabled", "ok")),
            h("td", {}, trustPill(s.trust)),
            h("td", { class: "mono muted", text: (s.roles || []).join(", ") }),
            h("td", { class: "mono muted", text: String(s.max_tools || "—") }),
            h("td", { class: "sub", text: creds }),
            h("td", { class: "sub", style: "word-break:break-all", text: target || "—" })
          );
        });
        var body = [];
        if (mcp.config_error) {
          body.push(h("div", { class: "tbl-empty", text: "MCP 配置错误：" + mcp.config_error }));
        }
        if (rows.length) {
          body.push(h("div", { class: "tbl-wrap" }, h("table", { class: "tbl" },
            h("thead", {}, h("tr", {}, h("th", { text: "server" }), h("th", { text: "传输" }), h("th", { text: "启用" }),
              h("th", { text: "信任" }), h("th", { text: "可见角色" }), h("th", { text: "工具上限" }),
              h("th", { text: "凭据环境变量" }), h("th", { text: "命令 / URL" }))),
            h("tbody", {}, rows)
          )));
        } else if (!mcp.config_error) {
          body.push(h("div", { class: "tbl-empty", text: "未配置 MCP server：把 agentloop/mcp_servers.example.json 复制为 agentloop/mcp_servers.json（或用 AGENTLOOP_MCP_CONFIG 指定）；默认 trust=read-only。" }));
        }
        body.push(h("div", { class: "panel-b sub", text: "工具暴露为 mcp__<server>__<tool>；默认只暴露 readOnlyHint 工具，写工具须显式 trust=full；工具仅对 lead/recon/hunter/trace 可见，verifier/record_verifier/critic/reproducer 永不获得。诊断：python -m agentloop mcp-probe。" }));
        mcpHost.replaceChildren(
          h("div", { class: "panel-h" },
            h("span", { text: "MCP servers" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "配置只来自本地文件（无 HTTP 写接口）；此页不启动任何进程" })
          ),
          h("div", {}, body)
        );
      }

      function renderPlugins() {
        var plugins = (state.data || {}).plugins || [];
        var rows = plugins.map(function (p) {
          return h("tr", {},
            h("td", {}, h("span", { class: "mono", text: p.name || "—" })),
            h("td", {}, pluginStatePill(p.state)),
            h("td", { class: "mono muted", text: p.version || "—" }),
            h("td", { class: "sub", text: (p.skills || []).join(", ") || "—" }),
            h("td", { class: "sub", text: (p.mcp_servers || []).join(", ") || "—" }),
            h("td", { class: "sub", text: p.description || "—" }),
            h("td", {}, h("span", { class: "mono muted", title: p.sha256 || "", text: shortSha(p.sha256) })),
            h("td", { class: "sub", text: p.error || "—" })
          );
        });
        pluginsHost.replaceChildren(
          h("div", { class: "panel-h" },
            h("span", { text: "插件（plugins/<name>/ · plugin.json + skills/ + mcp.json）" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "信任/撤销用 CLI：python -m agentloop plugins trust|untrust <name>" })
          ),
          plugins.length ? h("div", { class: "tbl-wrap" }, h("table", { class: "tbl" },
            h("thead", {}, h("tr", {}, h("th", { text: "插件" }), h("th", { text: "状态" }), h("th", { text: "版本" }),
              h("th", { text: "技能" }), h("th", { text: "MCP server" }), h("th", { text: "说明" }),
              h("th", { text: "sha256" }), h("th", { text: "错误 / 提示" }))),
            h("tbody", {}, rows)
          )) : h("div", { class: "tbl-empty", text: "尚无插件：在 agentloop/plugins/<name>/ 放 plugin.json（name/version/description），可选 skills/ 与 mcp.json，CLI trust 后生效；未信任、内容变更或无效的插件不会加载任何组件。" })
        );
      }

      function renderAll() {
        renderStats(); renderSkills(); renderMcp(); renderPlugins();
        var ext = state.data || {};
        ctx.setMeta("技能 " + ((((ext.skills || {}).catalog) || []).length) +
          " · MCP " + ((((ext.mcp || {}).servers) || []).length) +
          " · 插件 " + ((ext.plugins || []).length));
      }

      async function load() {
        state.data = await api("/api/extensions");
        renderAll();
      }

      var onRefresh = function () { load().catch(showErr); };
      window.addEventListener("agentloop:refresh", onRefresh);
      await load();
      return function () {
        window.removeEventListener("agentloop:refresh", onRefresh);
        ctx.closeDrawer();
      };
    },
  });
})();
