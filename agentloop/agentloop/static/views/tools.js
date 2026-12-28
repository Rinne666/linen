/* Tool catalog: code-owned tool schemas with editable model-facing description + scalar defaults. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function fmtTime(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
  }
  function hasOwn(obj, k) { return Object.prototype.hasOwnProperty.call(obj || {}, k); }
  var SCALAR = { string: true, integer: true, number: true, boolean: true };

  A.register("tools", {
    title: "工具目录",
    render: async function (root) {
      var state = { tools: [], roles: [], audit: [], ext: null, mode: "all", role: "all", q: "" };

      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "工具目录" }),
          h("div", { class: "sub", text: "角色矩阵、handler 与 JSON-Schema 结构由 runtime.py 固定；这里只覆盖发给模型的描述与标量参数默认值，修改对新启动的 run 生效。" })
        ),
        h("div", { class: "page-actions" },
          h("button", { type: "button", class: "btn", text: "刷新", onclick: function () { load().catch(showErr); } })
        )
      );
      var statsHost = h("section", { class: "stat-row" });
      var filterBar = h("div", { class: "panel" }, h("div", { class: "panel-b" },
        h("div", { class: "filters" })
      ));
      var filterRow = filterBar.querySelector(".filters");
      var searchInput = h("input", { type: "text", placeholder: "搜索 key / 描述 / 角色", style: "min-width:220px;flex:1 1 220px" });
      var roleSel = h("select", { "aria-label": "按角色筛选" });
      var modeChips = h("div", { class: "chips" });
      var countEl = h("span", { class: "sub", style: "margin-left:auto" });
      filterRow.append(searchInput, roleSel, modeChips, countEl);
      var gridHost = h("div");
      var auditHost = h("div", { class: "panel" });
      var extHost = h("div", { class: "panel" });
      root.replaceChildren(pageHead, statsHost, filterBar, gridHost, auditHost, extHost);

      function showErr(err) {
        if (err && err.status === 401) return;
        A.toast((err && err.message) || String(err));
      }

      var MODES = [
        { id: "all", label: "全部" },
        { id: "critical", label: "安全关键" },
        { id: "overridden", label: "已有覆盖" },
      ];
      function renderModeChips() {
        modeChips.replaceChildren.apply(modeChips, MODES.map(function (m) {
          return h("button", {
            type: "button", class: "chip " + (state.mode === m.id ? "active" : ""), text: m.label,
            onclick: function () { state.mode = m.id; renderGrid(); },
          });
        }));
      }
      function statCard(label, value, cls, note) {
        return h("div", { class: "stat-card" },
          h("div", { class: "stat-label", text: label }),
          h("div", { class: "stat-value " + (cls || ""), text: String(value) }),
          note ? h("div", { class: "stat-note", text: note }) : null
        );
      }
      function renderStats() {
        var critical = state.tools.filter(function (t) { return t.security_critical; }).length;
        var overridden = state.tools.filter(function (t) { return t.overridden; }).length;
        statsHost.replaceChildren(
          statCard("工具总数", state.tools.length),
          statCard("安全关键工具", critical, critical ? "bad" : "", "handler/角色/门禁不可编辑"),
          statCard("已有覆盖", overridden, overridden ? "warn" : "", "描述或参数默认值"),
          statCard("角色", state.roles.length, "", "lead + 7 子代理角色")
        );
      }
      function renderGrid() {
        var rows = state.tools.filter(function (t) {
          if (state.mode === "critical" && !t.security_critical) return false;
          if (state.mode === "overridden" && !t.overridden) return false;
          if (state.role !== "all" && (t.roles || []).indexOf(state.role) === -1) return false;
          if (state.q) {
            var hay = [t.key, t.description, (t.roles || []).join(" ")].join(" ").toLowerCase();
            if (hay.indexOf(state.q) === -1) return false;
          }
          return true;
        });
        countEl.textContent = "显示 " + rows.length + " / " + state.tools.length;
        renderModeChips();
        if (!rows.length) {
          gridHost.replaceChildren(h("div", { class: "panel" }, h("div", { class: "tbl-empty", text: "没有匹配的工具。" })));
          return;
        }
        gridHost.replaceChildren(h("div", { class: "tool-grid" }, rows.map(function (t) {
          var pcount = Object.keys((t.schema && t.schema.properties) || {}).length;
          return h("div", { class: "panel tool-card", role: "button", tabindex: "0", onclick: function () { openDrawer(t); } },
            h("div", { class: "panel-b" },
              h("div", { class: "tool-card-h" },
                h("span", { class: "mono tool-key", text: t.key }),
                h("span", { class: "chips", style: "display:inline-flex;gap:4px;flex-wrap:wrap;justify-content:flex-end" },
                  t.overridden ? pill("已覆盖", "warn") : null,
                  t.security_critical ? pill("安全关键", "bad") : null
                )
              ),
              h("div", { class: "tool-desc", text: t.description || "(无描述)" }),
              h("div", { class: "tool-foot" },
                h("span", { class: "sub", text: pcount + " 参数" }),
                h("span", { class: "chips", style: "display:inline-flex;gap:4px;flex-wrap:wrap" }, (t.roles || []).map(function (r) {
                  return h("span", { class: "agent-role-tag", text: r });
                }))
              )
            )
          );
        })));
      }

      function renderAudit() {
        var rows = state.audit || [];
        auditHost.replaceChildren(
          h("div", { class: "panel-h" }, h("span", { text: "最近覆盖与能力编辑记录" }), h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "append-only 审计，最新在前" })),
          rows.length ? h("div", { class: "tbl-wrap", style: "max-height:260px" },
            h("table", { class: "tbl" },
              h("thead", {}, h("tr", {}, h("th", { text: "时间" }), h("th", { text: "类别" }), h("th", { text: "对象" }), h("th", { text: "动作" }), h("th", { text: "详情" }))),
              h("tbody", {}, rows.map(function (ev) {
                return h("tr", {},
                  h("td", { class: "muted", style: "white-space:nowrap", text: fmtTime(ev.ts) }),
                  h("td", {}, pill(ev.kind, ev.kind === "tool" ? "info" : "violet")),
                  h("td", { class: "mono", text: ev.target }),
                  h("td", { text: ev.action }),
                  h("td", { class: "sub cell-clamp", text: ev.detail || "—" })
                );
              }))
            )
          ) : h("div", { class: "tbl-empty", text: "还没有覆盖或编辑记录。" })
        );
      }

      async function openDrawer(tool) {
        var drawer = document.getElementById("drawer");
        if (!drawer) return;
        var props = ((tool.schema || {}).properties) || {};
        var baseProps = ((tool.base_schema || {}).properties) || {};
        var required = (tool.schema || {}).required || [];
        var errEl = h("div", { class: "form-err", text: "" });
        var descInput = h("textarea", { rows: "3", placeholder: (baseProps && tool.base_description) || "" });
        descInput.value = tool.description || "";
        var rows = [];
        Object.keys(props).forEach(function (name) {
          var prop = props[name] || {};
          var baseProp = baseProps[name] || {};
          var scalar = !!SCALAR[prop.type];
          var descIn = h("input", { type: "text", placeholder: baseProp.description || "", value: prop.description || "" });
          var entry = { name: name, scalar: scalar, desc: descIn };
          if (scalar) {
            var hasChk = h("input", { type: "checkbox" });
            hasChk.checked = hasOwn(prop, "default");
            if (prop.type === "boolean") {
              var sel = h("select", {});
              sel.appendChild(h("option", { value: "true", text: "true" }));
              sel.appendChild(h("option", { value: "false", text: "false" }));
              sel.value = hasChk.checked ? String(!!prop.default) : "false";
              entry.defaultCtl = sel;
            } else {
              var inp = h("input", { type: prop.type === "string" ? "text" : "number" });
              if (prop.type === "number") inp.step = "any";
              inp.value = hasChk.checked ? String(prop.default) : "";
              entry.defaultCtl = inp;
            }
            entry.defaultCtl.disabled = !hasChk.checked;
            hasChk.addEventListener("change", function () { entry.defaultCtl.disabled = !hasChk.checked; });
            entry.hasChk = hasChk;
          }
          rows.push(entry);
        });

        var paramTable = h("div", { class: "tbl-wrap", style: "max-height:none" });
        if (!rows.length) {
          paramTable.appendChild(h("div", { class: "sub", text: "(该工具没有参数)" }));
        } else {
          paramTable.appendChild(h("table", { class: "tbl param-table" },
            h("thead", {}, h("tr", {},
              h("th", { text: "参数" }), h("th", { text: "类型" }), h("th", { text: "描述（可编辑）" }),
              h("th", { text: "默认值（仅标量）" }), h("th", { text: "当前生效默认" })
            )),
            h("tbody", {}, rows.map(function (r) {
              var prop = props[r.name] || {};
              var curDefault = hasOwn(prop, "default") ? JSON.stringify(prop.default) : "—";
              return h("tr", {},
                h("td", {}, h("span", { class: "mono", text: r.name }), (required.indexOf(r.name) !== -1 ? " " + pill("required", "warn") : "")),
                h("td", { class: "mono muted", text: prop.type || "—" }),
                h("td", {}, r.desc),
                h("td", {}, r.scalar ? h("div", { class: "default-cell" }, h("label", { class: "f-check" }, r.hasChk, " 覆盖"), r.defaultCtl) : h("span", { class: "sub", text: "结构锁定" })),
                h("td", { class: "mono muted", text: curDefault })
              );
            }))
          ));
        }

        function collectParams() {
          var params = {};
          for (var i = 0; i < rows.length; i++) {
            var r = rows[i];
            var edit = { description: r.desc.value };
            if (r.scalar) {
              if (r.hasChk.checked) {
                var raw = r.defaultCtl.value;
                var v;
                if (props[r.name].type === "string") v = raw;
                else if (props[r.name].type === "boolean") v = raw === "true";
                else if (props[r.name].type === "integer") {
                  v = Number(raw);
                  if (raw === "" || !isFinite(v) || Math.floor(v) !== v) throw new Error("参数 " + r.name + " 的默认值必须是整数");
                } else {
                  v = Number(raw);
                  if (raw === "" || !isFinite(v)) throw new Error("参数 " + r.name + " 的默认值必须是数字");
                }
                edit.has_default = true;
                edit.default = v;
              } else if (hasOwn(baseProps[r.name] || {}, "default")) {
                edit.has_default = false;
              }
            }
            params[r.name] = edit;
          }
          return params;
        }

        var saveBtn = h("button", {
          type: "button", class: "btn primary small", text: "保存覆盖",
          onclick: async function () {
            errEl.textContent = "";
            var params;
            try { params = collectParams(); } catch (e) { errEl.textContent = e.message; return; }
            saveBtn.disabled = true;
            try {
              var res = await api("/api/tools/" + encodeURIComponent(tool.key), { method: "PUT", body: { description: descInput.value, params: params } });
              var idx = state.tools.findIndex(function (x) { return x.key === tool.key; });
              if (idx >= 0) state.tools[idx] = res.tool;
              A.toast("已保存覆盖：" + tool.key);
              await refreshAudit();
              renderStats(); renderGrid();
              openDrawer(res.tool);
            } catch (err) {
              errEl.textContent = (err && err.message) || "保存失败";
              saveBtn.disabled = false;
            }
          },
        });
        var resetBtn = h("button", {
          type: "button", class: "btn small", text: "恢复代码默认",
          onclick: async function () {
            errEl.textContent = "";
            resetBtn.disabled = true;
            try {
              var res = await api("/api/tools/" + encodeURIComponent(tool.key) + "/reset", { method: "POST", body: {} });
              var idx = state.tools.findIndex(function (x) { return x.key === tool.key; });
              if (idx >= 0) state.tools[idx] = res.tool;
              A.toast("已恢复默认：" + tool.key);
              await refreshAudit();
              renderStats(); renderGrid();
              openDrawer(res.tool);
            } catch (err) {
              errEl.textContent = (err && err.message) || "重置失败";
              resetBtn.disabled = false;
            }
          },
        });
        var closeBtn = h("button", { type: "button", class: "btn small", text: "关闭", onclick: function () { ctx.closeDrawer(); } });

        drawer.replaceChildren(
          h("div", { class: "drawer-head" },
            h("h3", {}, h("span", { class: "mono", text: tool.key }), " ",
              tool.security_critical ? pill("安全关键", "bad") : null, " ",
              tool.overridden ? pill("已覆盖", "warn") : null),
            h("div", { class: "filters" }, resetBtn, saveBtn, closeBtn)
          ),
          h("div", { class: "drawer-body" },
            h("div", { class: "notice-box", text: "角色矩阵 / handler / 参数结构与 required 由 runtime.py 固定；覆盖只改模型可见的 description 与标量参数默认值，不改变门禁或权限。修改对新启动的 run 生效，进行中的 run 沿用启动时装配。" }),
            h("div", { class: "drawer-section" },
              h("h4", { text: "角色绑定（只读）" }),
              h("div", { class: "chips", style: "display:flex;gap:5px;flex-wrap:wrap" }, (tool.roles || []).map(function (r) {
                return pill(r, r === "lead" ? "violet" : "info");
              }))
            ),
            h("div", { class: "drawer-section" },
              h("h4", { text: "Tool description（发给模型）" }),
              descInput,
              h("div", { class: "sub", style: "margin-top:5px", text: "代码默认：" + (tool.base_description || "—") })
            ),
            h("div", { class: "drawer-section" },
              h("h4", { text: "参数（name / type / required 只读；description 与标量默认值可编辑）" }),
              paramTable
            ),
            errEl
          )
        );
        drawer.hidden = false;
      }

      async function refreshAudit() {
        try {
          var data = await api("/api/capabilities/audit?limit=10");
          state.audit = data.events || [];
        } catch (e) { state.audit = state.audit || []; }
        renderAudit();
      }

      function renderExt() {
        var ext = state.ext;
        if (!ext) { extHost.replaceChildren(); return; }
        var mcp = ext.mcp || {};
        var servers = mcp.servers || [];
        var plugins = ext.plugins || [];
        var rows = servers.map(function (s) {
          return h("tr", {},
            h("td", {}, h("span", { class: "mono", text: s.name })),
            h("td", { class: "mono muted", text: s.transport }),
            h("td", {}, pill(s.trust === "full" ? "full" : "read-only", s.trust === "full" ? "warn" : ""), s.enabled ? null : pill("disabled", "")),
            h("td", { class: "mono muted", text: (s.roles || []).join(", ") }),
            h("td", { class: "sub", text: s.transport === "stdio" ? ((s.command || "") + " " + (s.args || []).join(" ")) : (s.url || "") })
          );
        });
        var body = [];
        if (mcp.config_error) body.push(h("div", { class: "sub", text: "MCP 配置错误：" + mcp.config_error }));
        if (rows.length) {
          body.push(h("div", { class: "tbl-wrap", style: "max-height:220px" }, h("table", { class: "tbl" },
            h("thead", {}, h("tr", {}, h("th", { text: "MCP server" }), h("th", { text: "传输" }),
              h("th", { text: "信任" }), h("th", { text: "可见角色" }), h("th", { text: "命令 / URL" }))),
            h("tbody", {}, rows)
          )));
        } else {
          body.push(h("div", { class: "sub", text: "未配置 MCP server（在 agentloop/mcp_servers.json 声明，或用 AGENTLOOP_MCP_CONFIG 指定）；默认 trust=read-only，且工具仅对 lead/recon/hunter/trace 可见。" }));
        }
        if (plugins.length) {
          body.push(h("div", { class: "sub", style: "margin-top:8px", text: "插件：" + plugins.map(function (p) { return p.name + "（" + p.state + "）"; }).join("、") }));
        }
        extHost.replaceChildren(
          h("div", { class: "panel-h" },
            h("span", { text: "扩展（只读）：技能目录 / MCP server / 插件" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "技能 " + (((ext.skills || {}).catalog || []).length) + " · MCP " + servers.length + " · 插件 " + plugins.length })
          ),
          h("div", { class: "panel-b" }, body)
        );
      }

      async function load() {
        var data = await api("/api/tools");
        state.tools = data.tools || [];
        state.roles = data.roles || [];
        try {
          state.ext = await api("/api/extensions");
        } catch (e) {
          state.ext = null;
        }
        renderExt();
        roleSel.replaceChildren.apply(roleSel, [h("option", { value: "all", text: "全部角色" })].concat(
          state.roles.map(function (r) { return h("option", { value: r.role, text: r.role }); })
        ));
        roleSel.value = state.role;
        renderStats(); renderGrid();
        await refreshAudit();
        ctx.setMeta("工具 " + state.tools.length + " · 覆盖 " + state.tools.filter(function (t) { return t.overridden; }).length);
      }

      searchInput.addEventListener("input", function () { state.q = searchInput.value.trim().toLowerCase(); renderGrid(); });
      roleSel.addEventListener("change", function () { state.role = roleSel.value; renderGrid(); });
      var onRefresh = function () { ctx.closeDrawer(); load().catch(showErr); };
      window.addEventListener("agentloop:refresh", onRefresh);
      await load();
      return function () {
        window.removeEventListener("agentloop:refresh", onRefresh);
        ctx.closeDrawer();
      };
    },
  });
})();
