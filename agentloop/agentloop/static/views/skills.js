/* Skill library: SKILL.md files under agentloop/skills with console CRUD (files confined server-side). */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;
  var activeModal = null;

  function enc(s) { return encodeURIComponent(String(s)); }
  function encPath(p) { return String(p).split("/").map(encodeURIComponent).join("/"); }
  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function fileUrl(name, path) { return "/api/skills/" + enc(name) + "/files/" + encPath(path); }

  function closeModal() {
    if (activeModal && activeModal.parentNode) activeModal.parentNode.removeChild(activeModal);
    activeModal = null;
  }
  function openModal(opts) {
    closeModal();
    var el = h("div", { class: "modal-backdrop", id: "skillModal", role: "dialog", "aria-modal": "true" });
    var modal = h("div", { class: "modal " + (opts.wide ? "wide" : "") },
      h("div", { class: "modal-h" }, h("h3", { text: opts.title || "" }), h("span", { class: "spacer" }),
        h("button", { type: "button", class: "icon-btn", "aria-label": "关闭", text: "×", onclick: closeModal })),
      h("div", { class: "modal-b" }, opts.body || []),
      opts.footer ? h("div", { class: "modal-f" }, opts.footer) : null
    );
    el.appendChild(modal);
    el.addEventListener("click", function (ev) { if (ev.target === el) closeModal(); });
    document.body.appendChild(el);
    activeModal = el;
    return modal;
  }
  function field(label, control, hint, tip) {
    return h("div", { class: "field" },
      h("label", { text: label, title: tip || "" }), control, hint ? h("div", { class: "hint", text: hint }) : null);
  }

  // Chinese display names for the shipped skills; the raw frontmatter stays in the tooltip.
  var SKILL_ZH = {
    "codeaudit": { title: "代码审计流程", desc: "授权目标的全流程审计：清点入口、正向追踪、独立双门复核、覆盖处置与可选的非自证运行时验证。" },
    "evidence-gates": { title: "证据门禁与裁决纪律", desc: "判定候选是否真正成立、准备或审计独立复核裁决，并区分静态已确认与运行时验证证据。" },
    "role-templates": { title: "角色提示词模板", desc: "主控派发子代理时使用的角色提示词模板（侦察 / 猎查 / 初核 / 终核 / 复盘 / 复现）。" },
    "sandbox-runtime-verification": { title: "沙箱运行时验证", desc: "为静态已确认的 Python 候选准备复现任务：编写 PoC、构造非空修复负对照，并遵守 fail-closed 沙箱契约。" },
  };
  function skillTitle(sk) {
    var zh = SKILL_ZH[sk.name];
    return zh ? zh.title : (sk.name || "未命名技能");
  }
  function skillDesc(sk) {
    var zh = SKILL_ZH[sk.name];
    return zh ? zh.desc : U.maskEnums(sk.description || "（无描述）");
  }

  function buildTree(files) {
    var root = [];
    var dirs = {};
    function ensureDir(path, nodes) {
      if (dirs[path]) return dirs[path].children;
      var parts = path.split("/");
      var cur = "";
      var container = nodes;
      for (var i = 0; i < parts.length; i++) {
        cur = cur ? cur + "/" + parts[i] : parts[i];
        if (!dirs[cur]) {
          var node = { name: parts[i], path: cur, dir: true, children: [] };
          dirs[cur] = node;
          container.push(node);
        }
        container = dirs[cur].children;
      }
      return container;
    }
    files.slice().sort().forEach(function (file) {
      var parts = file.split("/");
      var parent = parts.length > 1 ? ensureDir(parts.slice(0, -1).join("/"), root) : root;
      parent.push({ name: parts[parts.length - 1], path: file, dir: false, children: [] });
    });
    function sortNodes(nodes) {
      nodes.sort(function (a, b) {
        if (a.dir !== b.dir) return a.dir ? -1 : 1;
        return a.name.localeCompare(b.name);
      });
      nodes.forEach(function (n) { if (n.children.length) sortNodes(n.children); });
    }
    sortNodes(root);
    return root;
  }

  A.register("skills", {
    title: "技能与扩展",
    render: async function (root) {
      var state = { skills: [], selected: null, files: [], file: null, content: "", q: "", extCleanup: null, mode: "preview" };

      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" }, h("h2", { text: "技能与扩展" })),
        h("div", { class: "page-actions" },
          h("button", { type: "button", class: "btn primary", text: "＋ 新建技能", title: "存放目录：skills/<name>/SKILL.md", onclick: openCreateModal })
        )
      );
      var searchInput = h("input", { type: "text", placeholder: "搜索技能名 / 描述", "aria-label": "搜索技能" });
      var listHost = h("div", { class: "skill-list" });
      var sidePanel = h("div", { class: "panel skill-side" },
        h("div", { class: "panel-h" }, h("span", { text: "技能" }), h("span", { class: "spacer" }), h("span", { class: "sub", id: "skillCount" })),
        h("div", { class: "panel-b" }, searchInput),
        listHost
      );
      var detailHost = h("div", { class: "skill-main" });
      var layout = h("div", { class: "skills-layout" }, sidePanel, detailHost);
      // Extensions live behind one collapsed entry: the empty MCP/plugin areas stay off the demo path.
      var extHost = h("div", { class: "panel-b" });
      var extPanel = h("details", { class: "panel ext-panel" },
        h("summary", { class: "panel-h" }, h("span", { text: "扩展能力" }), h("span", { class: "spacer" }),
          h("span", { class: "sub", text: "MCP 服务 · 插件 · 变更审计" })
        ),
        extHost
      );
      extPanel.addEventListener("toggle", function () {
        if (!extPanel.open || extHost.childNodes.length) return;
        if (window.AgentloopExtensions && window.AgentloopExtensions.mount) {
          window.AgentloopExtensions.mount(extHost).then(function (cleanup) {
            state.extCleanup = cleanup;
          }).catch(showErr);
        } else {
          extHost.replaceChildren(h("div", { class: "empty", text: "扩展能力组件未加载。" }));
        }
      });
      root.replaceChildren(pageHead, layout, extPanel, U.notesFold([
        "SKILL.md 审计方法资产（agentskills.io 风格 frontmatter，支持多文件）；运行时已接入渐进披露：agent 初始只看到名称+描述目录，正文通过 read_skill / read_skill_file 按需读取，技能只提供方法、不构成证据也不授予权限。",
      ]));
      searchInput.addEventListener("input", function () { state.q = searchInput.value.trim().toLowerCase(); renderList(); });

      function showErr(err) {
        if (err && err.status === 401) return;
        A.toast((err && err.message) || String(err));
      }
      function renderList() {
        var skills = state.skills.filter(function (s) {
          if (!state.q) return true;
          return (s.name + " " + (s.description || "")).toLowerCase().indexOf(state.q) !== -1;
        });
        var totalFiles = 0;
        state.skills.forEach(function (s) { totalFiles += (s.files || []).length; });
        var countEl = document.getElementById("skillCount");
        if (countEl) {
          countEl.textContent = skills.length === state.skills.length ? (state.skills.length + " 个") : ("匹配 " + skills.length + " 个");
          countEl.title = "文件共 " + totalFiles + " 个（含 SKILL.md 与附属脚本）";
        }
        if (!skills.length) {
          listHost.replaceChildren(h("div", { class: "tbl-empty", text: state.skills.length ? "没有匹配的技能。" : "还没有技能，点击「新建技能」创建一个。" }));
          return;
        }
        listHost.replaceChildren.apply(listHost, skills.map(function (s) {
          return h("button", {
            type: "button", class: "skill-item " + (s.name === state.selected ? "active" : ""),
            title: s.name,
            onclick: function () { openSkill(s.name).catch(showErr); },
          },
            h("div", { class: "skill-item-name", text: skillTitle(s) }),
            h("div", { class: "skill-item-desc", text: skillDesc(s) }),
            h("div", { class: "skill-item-sub" },
              h("span", { text: (s.files || []).length + " 文件" }),
              (s.mcps || []).length ? h("span", { class: "agent-role-tag", text: "MCP " + s.mcps.length }) : null
            )
          );
        }));
      }

      function renderDetail() {
        var skill = state.skills.filter(function (s) { return s.name === state.selected; })[0];
        if (!skill) {
          detailHost.replaceChildren(h("div", { class: "panel" }, h("div", { class: "empty", text: "选择左侧技能查看与编辑文件；或点击右上角「新建技能」。" })));
          return;
        }
        var metaPanel = h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { style: "font-size:14px;font-weight:700", title: skill.name, text: skillTitle(skill) }),
            (skill.license ? pill(skill.license, "") : null),
            (skill.compatibility ? pill(skill.compatibility, "info") : null),
            h("span", { class: "spacer" }),
            h("button", { type: "button", class: "btn small", text: "编辑元信息", onclick: function () { openMetaModal(skill); } }),
            U.moreMenu([
              { label: "导出技能正文", onClick: function () { exportSkill(skill); } },
              { label: "删除技能", danger: true, onClick: function () { deleteSkill(skill); } },
            ])
          ),
          h("div", { class: "panel-b" },
            h("div", { class: "skill-desc", title: skill.description || "", text: skillDesc(skill) }),
            h("div", { class: "filters", style: "margin-top:9px" },
              h("span", { class: "sub", text: "关联 MCP：", title: "frontmatter mcps 声明（未接入运行时）" }),
              (skill.mcps || []).length ? h("span", { class: "chips", style: "display:inline-flex;gap:4px;flex-wrap:wrap" }, skill.mcps.map(function (m) { return pill(m, "violet"); })) : h("span", { class: "sub", text: "无" })
            )
          )
        );

        var treeHost = h("div", { class: "file-tree" });
        function renderTree(nodes, depth) {
          nodes.forEach(function (n) {
            if (n.dir) {
              treeHost.appendChild(h("div", { class: "file-item dir", style: "padding-left:" + (8 + depth * 12) + "px" }, "▸ " + n.name));
              renderTree(n.children, depth + 1);
            } else {
              treeHost.appendChild(h("button", {
                type: "button", class: "file-item " + (n.path === state.file ? "active" : ""),
                style: "padding-left:" + (8 + depth * 12) + "px",
                title: n.path, onclick: function () { openFile(n.path).catch(showErr); },
              }, n.name));
            }
          });
        }
        if (!state.files.length) treeHost.appendChild(h("div", { class: "sub", style: "padding:8px", text: "没有文件" }));
        else renderTree(buildTree(state.files), 0);

        // 展示层中文化：预览用中文枚举，编辑仍面对原文（数据层取值不变）。
        var preview = h("pre", { class: "code skill-preview", text: U.maskEnums(state.content || "") });
        var editor = h("textarea", { class: "skill-editor", rows: "18", spellcheck: "false", disabled: !state.file, placeholder: "选择左侧文件以编辑" });
        editor.value = state.file ? state.content : "";
        editor.addEventListener("input", function () { state.content = editor.value; });
        var statusEl = h("span", { class: "sub" });
        var saveBtn = h("button", {
          type: "button", class: "btn small primary", text: "保存文件", disabled: !state.file,
          onclick: async function () {
            if (!state.file) return;
            statusEl.textContent = "保存中…";
            try {
              await api(fileUrl(skill.name, state.file), { method: "PUT", body: { content: editor.value } });
              state.content = editor.value;
              statusEl.textContent = "已保存";
              A.toast("已保存 " + state.file);
              if (state.file === "SKILL.md") {
                await refreshList();
                renderList(); renderDetail();
              }
            } catch (err) {
              statusEl.textContent = "保存失败：" + ((err && err.message) || err);
            }
          },
        });
        var newFileBtn = h("button", { type: "button", class: "btn small", text: "＋ 新建文件", onclick: function () { openNewFileModal(skill); } });
        var delFileBtn = h("button", {
          type: "button", class: "btn small", text: "⋯", "aria-label": "文件操作",
          disabled: !state.file || state.file === "SKILL.md",
          title: state.file === "SKILL.md" ? "SKILL.md 不能单独删除；请删除整个技能" : "删除当前文件",
          onclick: function (ev) {
            ev.stopPropagation();
            if (!state.file) return;
            if (!window.confirm("删除文件 " + state.file + " ?")) return;
            api(fileUrl(skill.name, state.file), { method: "DELETE" }).then(function () {
              A.toast("已删除 " + state.file);
              return openSkill(skill.name);
            }).catch(showErr);
          },
        });

        var modeBtnPreview = h("button", { type: "button", class: "chip " + (state.mode === "preview" ? "active" : ""), text: "预览", title: "展示层：英文枚举已中文化" });
        var modeBtnEdit = h("button", { type: "button", class: "chip " + (state.mode === "edit" ? "active" : ""), text: "编辑原文", title: "编辑原始 SKILL.md（数据层不变）" });
        var bodyHost = h("div", { class: "panel-b" });
        function paintBody() {
          var editing = state.mode === "edit";
          modeBtnPreview.classList.toggle("active", !editing);
          modeBtnEdit.classList.toggle("active", editing);
          bodyHost.replaceChildren(editing ? editor : preview);
          saveBtn.hidden = !editing;
          statusEl.hidden = !editing;
        }
        modeBtnPreview.addEventListener("click", function () { state.mode = "preview"; paintBody(); });
        modeBtnEdit.addEventListener("click", function () { state.mode = "edit"; paintBody(); });
        var workPanel = h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "文件树" }),
            h("span", { class: "spacer" }),
            h("button", { type: "button", class: "btn small", text: "＋ 新建文件", onclick: function () { openNewFileModal(skill); } })
          ),
          h("div", { class: "panel-b flush" }, treeHost),
          h("div", { class: "panel-h", style: "border-top:1px solid var(--line);border-bottom:1px solid var(--line)" },
            h("span", { class: "mono", style: "font-size:12px", text: state.file || "未选择文件" }),
            h("span", { class: "spacer" }),
            h("div", { class: "chips" }, modeBtnPreview, modeBtnEdit),
            statusEl, saveBtn, delFileBtn
          ),
          bodyHost
        );
        paintBody();
        detailHost.replaceChildren(metaPanel, workPanel);
      }

      async function refreshList() {
        var data = await api("/api/skills");
        state.skills = data.skills || [];
        if (state.selected && !state.skills.some(function (s) { return s.name === state.selected; })) state.selected = null;
      }
      async function openSkill(name, preferredFile) {
        state.selected = name;
        state.files = (await api("/api/skills/" + enc(name) + "/files")).files || [];
        if (!preferredFile || state.files.indexOf(preferredFile) === -1) {
          preferredFile = state.file && state.files.indexOf(state.file) !== -1 ? state.file : (state.files.indexOf("SKILL.md") !== -1 ? "SKILL.md" : (state.files[0] || null));
        }
        state.file = preferredFile;
        state.content = "";
        if (state.file) {
          try {
            var res = await api(fileUrl(name, state.file));
            state.content = res.content || "";
          } catch (e) { state.content = ""; }
        }
        await refreshList();
        state.selected = name;
        renderList(); renderDetail();
      }
      async function openFile(path) {
        var res = await api(fileUrl(state.selected, path));
        state.file = path;
        state.content = res.content || "";
        renderDetail();
      }
      async function reloadAll() {
        await refreshList();
        if (!state.selected && state.skills.length) state.selected = state.skills[0].name;
        if (state.selected) await openSkill(state.selected, state.file);
        else { renderList(); renderDetail(); }
      }

      function openCreateModal() {
        var nameIn = h("input", { type: "text", placeholder: "codeaudit", autocomplete: "off" });
        var descIn = h("textarea", { rows: "2", placeholder: "描述何时使用该技能（必填）" });
        var licIn = h("input", { type: "text", placeholder: "例如 AGPL-3.0（可选）" });
        var compIn = h("input", { type: "text", placeholder: "例如 python3.11+（可选）" });
        var mcpsIn = h("input", { type: "text", placeholder: "逗号分隔，例如 m1, m2（可选）" });
        var bodyIn = h("textarea", { rows: "5", placeholder: "# 步骤\n1. ...（留空生成脚手架）" });
        var errEl = h("div", { class: "form-err", text: "" });
        var saveBtn = h("button", {
          type: "button", class: "btn primary", text: "创建技能",
          onclick: async function () {
            errEl.textContent = "";
            var name = nameIn.value.trim();
            if (!name) { errEl.textContent = "请填写技能名"; return; }
            if (!descIn.value.trim()) { errEl.textContent = "请填写描述"; return; }
            var mcps = mcpsIn.value.split(",").map(function (x) { return x.trim(); }).filter(Boolean);
            saveBtn.disabled = true;
            try {
              await api("/api/skills", { method: "POST", body: {
                name: name, description: descIn.value.trim(), license: licIn.value.trim(),
                compatibility: compIn.value.trim(), mcps: mcps, instructions: bodyIn.value,
              } });
              closeModal();
              A.toast("已创建技能 " + name);
              state.selected = name; state.file = "SKILL.md";
              await reloadAll();
            } catch (err) {
              errEl.textContent = (err && err.message) || "创建失败";
              saveBtn.disabled = false;
            }
          },
        });
        openModal({
          title: "新建技能", wide: true,
          body: [
            h("div", { class: "form-grid" },
              field("技能名", nameIn, null, "小写字母/数字/连字符，1-64"),
              field("许可证", licIn), field("兼容性", compIn),
              field("关联 MCP", mcpsIn, null, "逗号分隔")
            ),
            field("描述（必填）", descIn),
            field("初始指令正文（可选）", bodyIn),
            errEl,
          ],
          footer: [h("button", { type: "button", class: "btn", text: "取消", onclick: closeModal }), saveBtn],
        });
      }

      function openMetaModal(skill) {
        var descIn = h("textarea", { rows: "3" }); descIn.value = skill.description || "";
        var licIn = h("input", { type: "text", value: skill.license || "" });
        var compIn = h("input", { type: "text", value: skill.compatibility || "" });
        var mcpsIn = h("input", { type: "text", value: (skill.mcps || []).join(", ") });
        var errEl = h("div", { class: "form-err", text: "" });
        var saveBtn = h("button", {
          type: "button", class: "btn primary", text: "保存元信息",
          onclick: async function () {
            errEl.textContent = "";
            if (!descIn.value.trim()) { errEl.textContent = "描述不能为空"; return; }
            saveBtn.disabled = true;
            try {
              await api("/api/skills/" + enc(skill.name) + "/meta", { method: "PUT", body: {
                description: descIn.value.trim(), license: licIn.value.trim(), compatibility: compIn.value.trim(),
                mcps: mcpsIn.value.split(",").map(function (x) { return x.trim(); }).filter(Boolean),
              } });
              closeModal();
              A.toast("元信息已更新");
              await refreshList(); renderList(); renderDetail();
            } catch (err) {
              errEl.textContent = (err && err.message) || "保存失败";
              saveBtn.disabled = false;
            }
          },
        });
        openModal({
          title: "编辑元信息 · " + skill.name, wide: true,
          body: [
            field("描述（必填）", descIn),
            h("div", { class: "form-grid" }, field("许可证", licIn), field("兼容性", compIn), field("关联 MCP", mcpsIn, null, "逗号分隔")),
            errEl,
          ],
          footer: [h("button", { type: "button", class: "btn", text: "取消", onclick: closeModal }), saveBtn],
        });
      }

      function openNewFileModal(skill) {
        var pathIn = h("input", { type: "text", placeholder: "scripts/helper.py" });
        var errEl = h("div", { class: "form-err", text: "" });
        var saveBtn = h("button", {
          type: "button", class: "btn primary", text: "创建文件",
          onclick: async function () {
            errEl.textContent = "";
            var rel = pathIn.value.trim();
            if (!rel) { errEl.textContent = "请填写相对路径"; return; }
            saveBtn.disabled = true;
            try {
              await api(fileUrl(skill.name, rel), { method: "PUT", body: { content: "" } });
              closeModal();
              A.toast("已创建 " + rel);
              state.file = rel;
              await openSkill(skill.name, rel);
            } catch (err) {
              errEl.textContent = (err && err.message) || "创建失败";
              saveBtn.disabled = false;
            }
          },
        });
        openModal({
          title: "新建文件 · " + skill.name,
          body: [field("相对路径", pathIn, null, "不允许 .. / 绝对路径"), errEl],
          footer: [h("button", { type: "button", class: "btn", text: "取消", onclick: closeModal }), saveBtn],
        });
      }

      function exportSkill(skill) {
        var body = "---" + "\nname: " + skill.name + "\ndescription: " + (skill.description || "") + "\n---\n\n"
          + (skill.instructions || "");
        var blob = new Blob([body], { type: "text/markdown;charset=utf-8" });
        var url = URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url; a.download = skill.name + ".md";
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
        A.toast("已导出 " + skill.name);
      }

      async function deleteSkill(skill) {
        if (!window.confirm("确定删除技能「" + skill.name + "」及其全部文件？此操作不可撤销。")) return;
        try {
          await api("/api/skills/" + enc(skill.name), { method: "DELETE" });
          A.toast("已删除技能 " + skill.name);
          state.selected = null; state.file = null;
          await reloadAll();
        } catch (err) { showErr(err); }
      }

      var onRefresh = function () { reloadAll().catch(showErr); };
      window.addEventListener("agentloop:refresh", onRefresh);
      await reloadAll();
      return function () {
        window.removeEventListener("agentloop:refresh", onRefresh);
        closeModal();
        if (state.extCleanup) { try { state.extCleanup(); } catch (e) { /* ignore */ } state.extCleanup = null; }
      };
    },
  });
})();
