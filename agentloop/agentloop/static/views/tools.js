/* Tool catalog: code-owned tool schemas with editable model-facing description + scalar defaults. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  var TOOL_INFO = {
    list_files: { name: "列出文件", desc: "按 glob 列出冻结快照中的文件，支持游标分页。", risk: "只读", cls: "", cat: "快照读取" },
    grep_source: { name: "源码检索（正则）", desc: "在冻结快照中按正则搜索，返回文件、行号与代码预览。", risk: "只读", cls: "", cat: "快照读取" },
    read_code_slice: { name: "读取代码片段", desc: "读取快照文件中指定行区间（单次最多 100 行）。", risk: "只读", cls: "", cat: "快照读取" },
    read_artifact: { name: "读取产物", desc: "按内容哈希读取工具输出溢写到磁盘的完整产物片段。", risk: "只读", cls: "", cat: "快照读取" },
    read_skill: { name: "读取技能说明", desc: "加载系统提示中列出的某个技能完整说明（SKILL.md）。", risk: "只读", cls: "", cat: "技能" },
    read_skill_file: { name: "读取技能附件", desc: "读取技能引用的附件（参考文档或辅助脚本）。", risk: "只读", cls: "", cat: "技能" },
    query_graph: { name: "查询证据图", desc: "按条件查询共享证据图事实（候选、裁决等）。", risk: "只读", cls: "", cat: "图谱/状态" },
    query_subgraph: { name: "查询子图", desc: "围绕指定事实遍历语义证据子图。", risk: "只读", cls: "", cat: "图谱/状态" },
    get_fact: { name: "读取事实详情", desc: "按 fact_id 获取单条事实详情及最新裁决。", risk: "只读", cls: "", cat: "图谱/状态" },
    coverage_status: { name: "覆盖状态", desc: "查看基于真实读码账本计算的文件覆盖情况。", risk: "只读", cls: "", cat: "图谱/状态" },
    query_memory: { name: "回忆记忆", desc: "只读召回跨运行记忆（经验、已知误报等）。", risk: "只读", cls: "", cat: "图谱/状态" },
    report_fact: { name: "提交事实 / 候选 / 裁决", desc: "向共享图提交经引用校验的事实、候选或裁决。", risk: "写入账本", cls: "warn", cat: "证据写入" },
    update_plan: { name: "更新审计计划", desc: "记录或更新主控审计计划账本。", risk: "写入账本", cls: "warn", cat: "证据写入" },
    update_question: { name: "更新开放问题", desc: "记录或更新开放问题条目。", risk: "写入账本", cls: "warn", cat: "证据写入" },
    retire_memory: { name: "归档跨运行记忆", desc: "软归档跨运行记忆条目，保留审计记录。", risk: "写入账本", cls: "warn", cat: "证据写入" },
    spawn_subagent: { name: "派发单个子代理", desc: "启动一个新的子代理循环并等待其结构化汇报。", risk: "代理编排", cls: "info", cat: "代理编排" },
    spawn_subagents: { name: "批量派发子代理", desc: "并行派发一批子代理；默认同步等待全部完成。", risk: "代理编排", cls: "info", cat: "代理编排" },
    spawn_reviewers: { name: "派发复核代理", desc: "按图中复核义务自动派发初核/终核复核员。", risk: "代理编排", cls: "info", cat: "代理编排" },
    wait_subagents: { name: "等待后台代理", desc: "等待通过非同步方式启动的后台子代理完成。", risk: "只读", cls: "", cat: "代理编排" },
    finish: { name: "结束审计", desc: "结束整次审计；存在未复核/待仲裁候选时会拒绝。", risk: "代理编排", cls: "info", cat: "代理编排" },
    finish_subagent: { name: "结束子代理", desc: "结束当前子代理使命并向父代理返回结构化交接。", risk: "代理编排", cls: "info", cat: "代理编排" },
    verify_runtime: { name: "运行时复现验证（沙箱）", desc: "在断网、只读的 Docker 沙箱中执行 PoC 与负对照补丁验证。", risk: "执行代码", cls: "bad", cat: "沙箱执行" },
  };
  var ROLE_ZH = { lead: "主控", recon: "侦察", hunter: "猎查", trace: "追踪", verifier: "初核", record_verifier: "终核", critic: "复盘", reproducer: "复现" };
  function roleZh(r) { return ROLE_ZH[r] ? ROLE_ZH[r] + " " + r : r; }
  function toolInfo(t) {
    return TOOL_INFO[t.key] || {
      name: t.key, desc: t.description || "(无说明)", risk: t.security_critical ? "安全关键" : "只读",
      cls: t.security_critical ? "bad" : "", cat: t.security_critical ? "安全关键" : "其他",
    };
  }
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
      var state = { tools: [], roles: [], audit: [], mode: "all", role: "all", cat: "all", q: "" };

      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "工具目录" }),
          h("div", { class: "sub", text: "角色矩阵、handler 与 JSON-Schema 结构由 runtime.py 固定；这里只覆盖发给模型的描述与标量参数默认值，修改对新启动的 run 生效。" })
        )
      );
      var statsHost = h("section", { class: "stat-row" });
      var filterBar = h("div", { class: "panel" }, h("div", { class: "panel-b" },
        h("div", { class: "filters" })
      ));
      var filterRow = filterBar.querySelector(".filters");
      var searchInput = h("input", { type: "text", placeholder: "搜索名称 / 说明 / 风险 / 角色", style: "min-width:220px;flex:1 1 220px" });
      var roleSel = h("select", { "aria-label": "按角色筛选" });
      var catSel = h("select", { "aria-label": "按分类筛选" },
        ["all", "快照读取", "图谱/状态", "证据写入", "代理编排", "技能", "沙箱执行"].map(function (c) {
          return h("option", { value: c, text: c === "all" ? "全部分类" : c });
        })
      );
      var modeChips = h("div", { class: "chips" });
      var countEl = h("span", { class: "sub", style: "margin-left:auto" });
      filterRow.append(searchInput, roleSel, catSel, modeChips, countEl);
      var riskLegend = h("div", { class: "sub", style: "margin-top:8px", text: "风险等级：只读（不改变状态）· 写入账本（追加证据/计划）· 代理编排（派发/收尾）· 执行代码（仅隔离沙箱内 PoC）。当前目录没有直接写宿主机文件的工具。" });
      filterBar.querySelector(".panel-b").appendChild(riskLegend);
      var gridHost = h("div");
      var auditHost = h("div", { class: "panel" });
      root.replaceChildren(pageHead, statsHost, filterBar, gridHost, auditHost);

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
          var info = toolInfo(t);
          if (state.mode === "critical" && !t.security_critical) return false;
          if (state.mode === "overridden" && !t.overridden) return false;
          if (state.role !== "all" && (t.roles || []).indexOf(state.role) === -1) return false;
          if (state.cat !== "all" && info.cat !== state.cat) return false;
          if (state.q) {
            var hay = [t.key, info.name, info.desc, info.risk, info.cat, t.description, (t.roles || []).join(" ")].join(" ").toLowerCase();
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
          var info = toolInfo(t);
          return h("div", { class: "panel tool-card", role: "button", tabindex: "0", onclick: function () { openDrawer(t); } },
            h("div", { class: "panel-b" },
              h("div", { class: "tool-card-h" },
                h("div", { style: "min-width:0" },
                  h("div", { class: "tool-key", text: info.name }),
                  h("div", { class: "mono sub", text: t.key })
                ),
                h("span", { class: "chips", style: "display:inline-flex;gap:4px;flex-wrap:wrap;justify-content:flex-end" },
                  pill("风险：" + info.risk, info.cls),
                  t.overridden ? pill("已覆盖", "warn") : null,
                  t.security_critical ? pill("安全关键", "bad") : null
                )
              ),
              h("div", { class: "tool-desc", title: info.desc, text: info.desc }),
              h("div", { class: "tool-foot" },
                h("span", { class: "sub", text: info.cat + " · " + pcount + " 参数" }),
                h("span", { class: "chips", style: "display:inline-flex;gap:4px;flex-wrap:wrap" }, (t.roles || []).map(function (r) {
                  return h("span", { class: "agent-role-tag", text: roleZh(r) });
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

        var info = toolInfo(tool);
        drawer.replaceChildren(
          h("div", { class: "drawer-head" },
            h("h3", {}, h("span", { text: info.name }), " ", h("span", { class: "mono sub", text: tool.key }), " ",
              pill("风险：" + info.risk, info.cls), " ",
              tool.overridden ? pill("已覆盖", "warn") : null),
            h("div", { class: "filters" }, resetBtn, saveBtn, closeBtn)
          ),
          h("div", { class: "drawer-body" },
            h("div", { class: "notice-box", text: "角色矩阵 / handler / 参数结构与 required 由 runtime.py 固定；覆盖只改模型可见的 description 与标量参数默认值，不改变门禁或权限。修改对新启动的 run 生效，进行中的 run 沿用启动时装配。" }),
            h("div", { class: "drawer-section" },
              h("h4", { text: "工具说明（中文）" }),
              h("div", { class: "sub", text: info.desc }),
              h("div", { class: "sub", style: "margin-top:4px", text: "分类：" + info.cat + " · 风险等级：" + info.risk })
            ),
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

      async function load() {
        var data = await api("/api/tools");
        state.tools = data.tools || [];
        state.roles = data.roles || [];
        roleSel.replaceChildren.apply(roleSel, [h("option", { value: "all", text: "全部角色" })].concat(
          state.roles.map(function (r) { return h("option", { value: r.role, text: roleZh(r.role) }); })
        ));
        roleSel.value = state.role;
        renderStats(); renderGrid();
        await refreshAudit();
        ctx.setMeta("工具 " + state.tools.length + " · 覆盖 " + state.tools.filter(function (t) { return t.overridden; }).length);
      }

      searchInput.addEventListener("input", function () { state.q = searchInput.value.trim().toLowerCase(); renderGrid(); });
      roleSel.addEventListener("change", function () { state.role = roleSel.value; renderGrid(); });
      catSel.addEventListener("change", function () { state.cat = catSel.value; renderGrid(); });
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
