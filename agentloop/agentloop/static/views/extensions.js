/* 扩展能力：Skill 目录、MCP server 管理与 overlay 编辑（T1）、插件审阅与信任（T2）、变更审计。 */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  var ROLE_OPTS = ["lead", "recon", "hunter", "trace"];

  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function fmtTime(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
  }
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
  function parseList(text) {
    var seen = {}, out = [];
    String(text || "").split(/[\s,]+/).forEach(function (x) {
      x = x.trim();
      if (!x || seen[x]) return;
      seen[x] = true;
      out.push(x);
    });
    return out;
  }
  function field(label, control, hint) {
    return h("div", { class: "field" }, h("label", { text: label }), control, hint ? h("div", { class: "hint", text: hint }) : null);
  }
  function getDrawer() { return document.getElementById("drawer"); }

  A.register("extensions", {
    title: "扩展能力",
    render: async function (root) {
      var state = { data: null, audit: [] };

      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "扩展能力" }),
          h("div", { class: "sub", text: "Skill 运行时（渐进披露：名称+描述目录常驻、正文按需读取）、MCP 工具适配与 Plugin 信任。MCP 定义只在本地 mcp_servers.json（或 AGENTLOOP_MCP_CONFIG）；控制台只能写非执行字段的管理覆盖（mcp_overlay.json），不能新增命令或出口。" })
        ),
        h("div", { class: "page-actions" },
          h("button", { type: "button", class: "btn", text: "刷新", onclick: function () { load().catch(showErr); } })
        )
      );
      var statsHost = h("section", { class: "stat-row" });
      var skillsHost = h("div", { class: "panel", style: "margin-bottom:16px" });
      var mcpHost = h("div", { class: "panel", style: "margin-bottom:16px" });
      var pluginsHost = h("div", { class: "panel", style: "margin-bottom:16px" });
      var auditHost = h("div", { class: "panel" });
      root.replaceChildren(pageHead, statsHost, skillsHost, mcpHost, pluginsHost, auditHost);

      function showErr(err) {
        if (err && err.status === 401) return;
        A.toast((err && err.message) || String(err));
      }
      function writes() {
        return (state.data && state.data.writes) || { mcp_tier1: false, plugin_trust: false, mcp_define: false };
      }

      // ------------------------------------------------------------ overview panels

      function renderStats() {
        var ext = state.data || {};
        var cat = ((ext.skills || {}).catalog) || [];
        var servers = ((ext.mcp || {}).servers) || [];
        var plugins = ext.plugins || [];
        var trusted = plugins.filter(function (p) { return p.state === "trusted"; }).length;
        var overridden = servers.filter(function (s) { return s.overridden; }).length;
        statsHost.replaceChildren(
          statCard("技能目录条目", cat.length, "", "常驻 system prompt 的名称+描述"),
          statCard("目录预算", ((ext.skills || {}).brief_chars || 0) + " 字符", "", "上限 1800，正文按需 read_skill"),
          statCard("MCP servers", servers.length, "", overridden ? ("有 " + overridden + " 个控制台覆盖生效") : "仅 lead/recon/hunter/trace 可用"),
          statCard("已信任插件", trusted + " / " + plugins.length, trusted === plugins.length ? "" : "warn",
            writes().plugin_trust ? "整树 SHA-256 信任，变更即失效" : "信任写入未开启（--auth 或环境开关 / CLI）")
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

      function serverTarget(s) {
        if (s.transport === "stdio") return (s.command || "") + ((s.args && s.args.length) ? " " + s.args.join(" ") : "");
        return s.url || "";
      }
      function serverCreds(s) {
        if (s.transport === "stdio") return (s.env_vars || []).join(", ") || "—";
        return s.bearer_token_env_var || "—";
      }

      function renderMcp() {
        var mcp = (state.data || {}).mcp || {};
        var servers = mcp.servers || [];
        var rows = servers.map(function (s) {
          return h("tr", {},
            h("td", {}, h("span", { class: "mono", text: s.name }),
              s.overridden ? h("span", { style: "margin-left:6px" }, pill("覆盖", "warn")) : null),
            h("td", { class: "mono muted", text: s.transport || "—" }),
            h("td", {}, s.enabled === false ? pill("disabled", "") : pill("enabled", "ok")),
            h("td", {}, trustPill(s.trust)),
            h("td", { class: "mono muted", text: (s.roles || []).join(", ") || "（无角色）" }),
            h("td", { class: "mono muted", text: String(s.max_tools || "—") }),
            h("td", { class: "sub", text: serverCreds(s) }),
            h("td", { class: "sub", style: "word-break:break-all", text: serverTarget(s) || "—" }),
            h("td", {}, h("div", { class: "filters", style: "gap:4px;flex-wrap:nowrap" },
              h("button", { type: "button", class: "btn small", text: "编辑", onclick: function () { openEditServer(s); } }),
              s.overridden ? h("button", { type: "button", class: "btn small ghost", text: "恢复默认", onclick: function () { resetServer(s); } }) : null
            ))
          );
        });
        var body = [];
        if (mcp.config_error) body.push(h("div", { class: "tbl-empty", text: "MCP 配置错误：" + mcp.config_error }));
        (mcp.overlay_errors || []).forEach(function (msg) {
          body.push(h("div", { class: "panel-b sub", text: "覆盖警告：" + msg }));
        });
        if (rows.length) {
          body.push(h("div", { class: "tbl-wrap" }, h("table", { class: "tbl" },
            h("thead", {}, h("tr", {}, h("th", { text: "server" }), h("th", { text: "传输" }), h("th", { text: "启用" }),
              h("th", { text: "信任" }), h("th", { text: "可见角色" }), h("th", { text: "工具上限" }),
              h("th", { text: "凭据环境变量" }), h("th", { text: "命令 / URL" }), h("th", { text: "操作" }))),
            h("tbody", {}, rows)
          )));
        } else if (!mcp.config_error) {
          body.push(h("div", { class: "tbl-empty", text: "未配置 MCP server：把 agentloop/mcp_servers.example.json 复制为 agentloop/mcp_servers.json（或用 AGENTLOOP_MCP_CONFIG 指定）；默认 trust=read-only。" }));
        }
        body.push(h("div", { class: "panel-b sub", text: "编辑只写非执行字段（启用 / trust / 可见角色 / 启停用工具 / 工具上限）到 runs_root/_settings/mcp_overlay.json，对新启动的 run 生效；命令、参数、URL、环境变量名只能在本地文件或插件 mcp.json 中定义。工具暴露为 mcp__<server>__<tool>；默认只暴露 readOnlyHint 工具，写工具须显式 trust=full。诊断：python -m agentloop mcp-probe。" }));
        mcpHost.replaceChildren(
          h("div", { class: "panel-h" },
            h("span", { text: "MCP servers" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "控制台不启动进程；「恢复默认」删除覆盖、恢复文件/插件定义" })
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
            h("td", { class: "sub", text: p.error || "—" }),
            h("td", {}, h("button", { type: "button", class: "btn small", text: "审阅 / 信任", onclick: function () { openPluginReview(p.name); } }))
          );
        });
        var gateNote = writes().plugin_trust
          ? "信任/撤销：先审阅，再把审阅时的 sha256 一并提交（内容变化会被 409 拒绝）"
          : "只读：插件信任写入未开启——用 --auth 启动或设置 AGENTLOOP_ALLOW_EXTENSION_WRITE=1，或用 CLI：python -m agentloop plugins trust|untrust <name>";
        pluginsHost.replaceChildren(
          h("div", { class: "panel-h" },
            h("span", { text: "插件（plugins/<name>/ · plugin.json + skills/ + mcp.json）" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: gateNote })
          ),
          plugins.length ? h("div", { class: "tbl-wrap" }, h("table", { class: "tbl" },
            h("thead", {}, h("tr", {}, h("th", { text: "插件" }), h("th", { text: "状态" }), h("th", { text: "版本" }),
              h("th", { text: "技能" }), h("th", { text: "MCP server" }), h("th", { text: "说明" }),
              h("th", { text: "sha256" }), h("th", { text: "错误 / 提示" }), h("th", { text: "操作" }))),
            h("tbody", {}, rows)
          )) : h("div", { class: "tbl-empty", text: "尚无插件：在 agentloop/plugins/<name>/ 放 plugin.json（name/version/description），可选 skills/ 与 mcp.json；未信任、内容变更或无效的插件不会加载任何组件。" })
        );
      }

      function renderAudit() {
        var rows = state.audit || [];
        auditHost.replaceChildren(
          h("div", { class: "panel-h" },
            h("span", { text: "最近扩展变更（MCP / 插件）" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "来自 append-only 能力审计，最新在前" })
          ),
          rows.length ? h("div", { class: "tbl-wrap", style: "max-height:240px" }, h("table", { class: "tbl" },
            h("thead", {}, h("tr", {}, h("th", { text: "时间" }), h("th", { text: "类别" }), h("th", { text: "对象" }),
              h("th", { text: "动作" }), h("th", { text: "详情" }), h("th", { text: "操作者" }))),
            h("tbody", {}, rows.map(function (ev) {
              return h("tr", {},
                h("td", { class: "mono muted", text: fmtTime(ev.ts) }),
                h("td", {}, pill(ev.kind, "info")),
                h("td", { class: "mono", text: ev.target || "—" }),
                h("td", { text: ev.action || "—" }),
                h("td", { class: "sub", style: "word-break:break-all", text: ev.detail || "—" }),
                h("td", { class: "sub", text: ev.actor || "—" })
              );
            }))
          )) : h("div", { class: "tbl-empty", text: "暂无 MCP / 插件变更记录。" })
        );
      }

      function renderAll() {
        renderStats(); renderSkills(); renderMcp(); renderPlugins(); renderAudit();
        var ext = state.data || {};
        ctx.setMeta("技能 " + ((((ext.skills || {}).catalog) || []).length) +
          " · MCP " + ((((ext.mcp || {}).servers) || []).length) +
          " · 插件 " + ((ext.plugins || []).length));
      }

      // ------------------------------------------------------------ T1: edit MCP overlay

      function openEditServer(server) {
        var drawer = getDrawer();
        if (!drawer) return;
        var enabledSel = h("select", {},
          h("option", { value: "true", text: "enabled（启用）" }),
          h("option", { value: "false", text: "disabled（停用）" }));
        enabledSel.value = server.enabled === false ? "false" : "true";
        var trustSel = h("select", {},
          h("option", { value: "read-only", text: "read-only（只暴露 readOnlyHint 工具）" }),
          h("option", { value: "full", text: "full（暴露全部工具，含写工具）" }));
        trustSel.value = server.trust === "full" ? "full" : "read-only";
        var roleBoxes = {};
        var rolesWrap = h("div", { class: "filters", style: "gap:12px" }, ROLE_OPTS.map(function (r) {
          var cb = h("input", { type: "checkbox" });
          cb.checked = (server.roles || []).indexOf(r) !== -1;
          roleBoxes[r] = cb;
          return h("label", { class: "f-check" }, cb, " " + r);
        }));
        var enabledTools = h("input", { type: "text", placeholder: "留空 = 不限制；逗号或换行分隔" });
        enabledTools.value = (server.enabled_tools || []).join(", ");
        var disabledTools = h("input", { type: "text", placeholder: "例如 slow_tool, write_note" });
        disabledTools.value = (server.disabled_tools || []).join(", ");
        var maxTools = h("input", { type: "number", min: "1", max: "12" });
        maxTools.value = String(server.max_tools || 12);
        var errEl = h("div", { class: "sub" });

        var saveBtn = h("button", { type: "button", class: "btn primary small", text: "保存覆盖", onclick: async function () {
          errEl.textContent = "";
          var payload = {
            enabled: enabledSel.value === "true",
            trust: trustSel.value,
            roles: ROLE_OPTS.filter(function (r) { return roleBoxes[r].checked; }),
            enabled_tools: parseList(enabledTools.value),
            disabled_tools: parseList(disabledTools.value),
            max_tools: Number(maxTools.value),
          };
          if (!isFinite(payload.max_tools) || Math.floor(payload.max_tools) !== payload.max_tools || payload.max_tools < 1 || payload.max_tools > 12) {
            errEl.textContent = "max_tools 必须是 1..12 的整数";
            return;
          }
          saveBtn.disabled = true;
          try {
            await api("/api/extensions/mcp/" + encodeURIComponent(server.name), { method: "PUT", body: payload });
            A.toast("已保存覆盖：" + server.name + "（对新启动的 run 生效）");
            ctx.closeDrawer();
            await load();
          } catch (err) {
            errEl.textContent = (err && err.message) || "保存失败";
            saveBtn.disabled = false;
          }
        } });

        var buttons = [saveBtn,
          h("button", { type: "button", class: "btn small", text: "关闭", onclick: function () { ctx.closeDrawer(); } })];
        if (server.overridden) {
          buttons.unshift(h("button", { type: "button", class: "btn small ghost", text: "恢复默认", onclick: function () { resetServer(server); } }));
        }

        drawer.replaceChildren(
          h("div", { class: "drawer-head" },
            h("h3", { text: "编辑 MCP server · " + server.name }),
            h("div", { class: "drawer-meta" }, trustPill(server.trust), pill("source: " + (server.source || "file"), "info"))
          ),
          h("div", { class: "drawer-body" },
            h("div", { class: "sub", text: "这里只写非执行字段到 runs_root/_settings/mcp_overlay.json（0600）；command/args/url/env 变量名只能在本地文件或受信任插件的 mcp.json 中定义。" }),
            field("启用状态", enabledSel),
            field("信任级别", trustSel, "read-only 默认只暴露 annotations.readOnlyHint=true 的工具；full 才能调用写工具"),
            h("div", { class: "field" }, h("label", { text: "可见角色（仅这四类；全部取消 = 不向任何角色暴露）" }), rolesWrap),
            field("启用工具白名单（enabled_tools）", enabledTools, "留空 = 该 server 暴露的工具都可见"),
            field("停用工具（disabled_tools）", disabledTools),
            field("工具上限（max_tools，1..12）", maxTools),
            errEl,
            h("div", { class: "filters", style: "margin-top:10px" }, buttons)
          )
        );
        drawer.hidden = false;
      }

      async function resetServer(server) {
        try {
          await api("/api/extensions/mcp/" + encodeURIComponent(server.name) + "/reset", { method: "POST", body: {} });
          A.toast("已恢复默认定义：" + server.name);
          ctx.closeDrawer();
          await load();
        } catch (err) {
          showErr(err);
        }
      }

      // ------------------------------------------------------------ T2: plugin review + trust

      async function openPluginReview(name) {
        var detail;
        try {
          detail = await api("/api/extensions/plugins/" + encodeURIComponent(name));
        } catch (err) {
          showErr(err);
          return;
        }
        var drawer = getDrawer();
        if (!drawer) return;
        var canTrust = !!writes().plugin_trust;
        var errEl = h("div", { class: "sub" });

        var sections = [];
        sections.push(h("div", { class: "drawer-meta" },
          pluginStatePill(detail.state),
          pill("version " + (detail.version || "—"), "mono"),
          detail.trusted_sha256 ? pill("已信任 sha: " + shortSha(detail.trusted_sha256), "info") : null
        ));
        sections.push(h("div", { class: "drawer-section" },
          h("h4", { text: "内容指纹（sha256）" }),
          h("div", { class: "mono", style: "font-size:11.5px;word-break:break-all", text: detail.sha256 || "—" }),
          h("div", { class: "sub", text: "信任按整树（plugin.json + mcp.json + skills/ 全部文件）计算；内容任何改动都会使已签信任失效。" })
        ));
        if (detail.description) {
          sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "说明" }), h("div", { text: detail.description })));
        }
        var files = detail.files || [];
        sections.push(h("div", { class: "drawer-section" },
          h("h4", { text: "文件清单（" + files.length + "）" }),
          files.length ? h("div", { class: "tbl-wrap", style: "max-height:200px" }, h("table", { class: "tbl" },
            h("thead", {}, h("tr", {}, h("th", { text: "路径" }), h("th", { text: "大小" }))),
            h("tbody", {}, files.map(function (f) {
              return h("tr", {}, h("td", { class: "mono", text: f.path }), h("td", { class: "mono muted", text: String(f.bytes) + " B" }));
            }))
          )) : h("div", { class: "sub", text: "（无 skills 文件）" })
        ));
        var specs = detail.mcp || [];
        sections.push(h("div", { class: "drawer-section" },
          h("h4", { text: "mcp.json 服务器（" + specs.length + "）" }),
          specs.length ? h("div", { class: "tbl-wrap", style: "max-height:200px" }, h("table", { class: "tbl" },
            h("thead", {}, h("tr", {}, h("th", { text: "server" }), h("th", { text: "传输" }), h("th", { text: "信任" }),
              h("th", { text: "凭据环境变量" }), h("th", { text: "命令 / URL" }))),
            h("tbody", {}, specs.map(function (s) {
              return h("tr", {},
                h("td", { class: "mono", text: s.name }),
                h("td", { class: "mono muted", text: s.transport }),
                h("td", {}, trustPill(s.trust)),
                h("td", { class: "sub", text: serverCreds(s) }),
                h("td", { class: "sub", style: "word-break:break-all", text: serverTarget(s) || "—" })
              );
            }))
          )) : h("div", { class: "sub", text: "（无 MCP server）" })
        ));
        if (detail.error && detail.state === "invalid") {
          sections.push(h("div", { class: "drawer-section" }, h("h4", { text: "错误" }), h("div", { class: "sub", text: detail.error })));
        }
        if (!canTrust) {
          sections.push(h("div", { class: "sub", text: "信任写入未开启：用 --auth 启动控制台或设置 AGENTLOOP_ALLOW_EXTENSION_WRITE=1，或用 CLI：python -m agentloop plugins trust " + (detail.name || name) }));
        }

        var buttons = [];
        if (detail.state === "trusted") {
          var untrustBtn = h("button", { type: "button", class: "btn small danger", text: "撤销信任", disabled: !canTrust, onclick: async function () {
            errEl.textContent = "";
            try {
              await api("/api/extensions/plugins/" + encodeURIComponent(detail.name) + "/untrust", { method: "POST", body: {} });
              A.toast("已撤销信任：" + detail.name);
              ctx.closeDrawer();
              await load();
            } catch (err) { errEl.textContent = (err && err.message) || "撤销失败"; }
          } });
          buttons.push(untrustBtn);
        } else {
          var trustBtn = h("button", { type: "button", class: "btn primary small", text: "已审阅，信任此内容", disabled: !canTrust, onclick: async function () {
            errEl.textContent = "";
            trustBtn.disabled = true;
            try {
              await api("/api/extensions/plugins/" + encodeURIComponent(detail.name) + "/trust", {
                method: "POST", body: { sha256: detail.sha256 },
              });
              A.toast("已信任插件：" + detail.name + "（对新启动的 run 生效）");
              ctx.closeDrawer();
              await load();
            } catch (err) {
              errEl.textContent = (err && err.message) || "信任失败";
              if (err && err.status === 409) {
                // content changed since review: reload audit view so the reviewed hash is refreshed
                load().catch(function () {});
              }
              trustBtn.disabled = !canTrust;
            }
          } });
          buttons.push(trustBtn);
        }
        buttons.push(h("button", { type: "button", class: "btn small", text: "关闭", onclick: function () { ctx.closeDrawer(); } }));
        sections.push(errEl, h("div", { class: "filters", style: "margin-top:4px" }, buttons));

        drawer.replaceChildren(
          h("div", { class: "drawer-head" }, h("h3", { text: "审阅插件 · " + (detail.name || name) })),
          h("div", { class: "drawer-body" }, sections)
        );
        drawer.hidden = false;
      }

      // ------------------------------------------------------------ load

      async function loadAudit() {
        try {
          var data = await api("/api/capabilities/audit?limit=40");
          state.audit = (data.events || []).filter(function (ev) { return ev.kind === "mcp" || ev.kind === "plugin"; }).slice(0, 20);
        } catch (e) {
          state.audit = [];
        }
      }

      async function load() {
        state.data = await api("/api/extensions");
        await loadAudit();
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
