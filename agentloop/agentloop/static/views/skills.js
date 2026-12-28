/* Skill library: SKILL.md files under agentloop/skills with console CRUD (files confined server-side). */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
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
  function field(label, control, hint) {
    return h("div", { class: "field" }, h("label", { text: label }), control, hint ? h("div", { class: "hint", text: hint }) : null);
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
    title: "技能库",
    render: async function (root) {
      var state = { skills: [], selected: null, files: [], file: null, content: "", q: "" };

      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "技能库" }),
          h("div", { class: "sub", text: "SKILL.md 审计方法资产（agentskills.io 风格 frontmatter，支持多文件）；运行时已接入渐进披露：agent 初始只看到名称+描述目录，正文通过 read_skill / read_skill_file 按需读取，技能只提供方法、不构成证据也不授予权限。" })
        ),
        h("div", { class: "page-actions" },
          h("button", { type: "button", class: "btn", text: "刷新", onclick: function () { reloadAll().catch(showErr); } }),
          h("button", { type: "button", class: "btn primary", text: "＋ 新建技能", onclick: openCreateModal })
        )
      );
      var statsHost = h("section", { class: "stat-row" });
      var searchInput = h("input", { type: "text", placeholder: "搜索技能名 / 描述", "aria-label": "搜索技能" });
      var listHost = h("div", { class: "skill-list" });
      var sidePanel = h("div", { class: "panel skill-side" },
        h("div", { class: "panel-h" }, h("span", { text: "技能" }), h("span", { class: "spacer" }), h("span", { class: "sub", id: "skillCount" })),
        h("div", { class: "panel-b" }, searchInput),
        listHost
      );
      var detailHost = h("div", { class: "skill-main" });
      var layout = h("div", { class: "skills-layout" }, sidePanel, detailHost);
      root.replaceChildren(pageHead, statsHost, layout);
      searchInput.addEventListener("input", function () { state.q = searchInput.value.trim().toLowerCase(); renderList(); });

      function showErr(err) {
        if (err && err.status === 401) return;
        A.toast((err && err.message) || String(err));
      }
      function statCard(label, value, note) {
        return h("div", { class: "stat-card" },
          h("div", { class: "stat-label", text: label }),
          h("div", { class: "stat-value", text: String(value) }),
          note ? h("div", { class: "stat-note", text: note }) : null
        );
      }
      function renderStats() {
        var files = 0;
        var withMcps = 0;
        state.skills.forEach(function (s) { files += (s.files || []).length; if ((s.mcps || []).length) withMcps++; });
        statsHost.replaceChildren(
          statCard("技能", state.skills.length, "skills/<name>/SKILL.md"),
          statCard("文件", files, "含 SKILL.md 与附属脚本"),
          statCard("关联 MCP", withMcps, "frontmatter mcps 声明（未接入运行时）")
        );
      }
      function renderList() {
        var skills = state.skills.filter(function (s) {
          if (!state.q) return true;
          return (s.name + " " + (s.description || "")).toLowerCase().indexOf(state.q) !== -1;
        });
        var countEl = document.getElementById("skillCount");
        if (countEl) countEl.textContent = skills.length + " / " + state.skills.length;
        if (!skills.length) {
          listHost.replaceChildren(h("div", { class: "tbl-empty", text: state.skills.length ? "没有匹配的技能。" : "还没有技能，点击「新建技能」创建一个。" }));
          return;
        }
        listHost.replaceChildren.apply(listHost, skills.map(function (s) {
          return h("button", {
            type: "button", class: "skill-item " + (s.name === state.selected ? "active" : ""),
            onclick: function () { openSkill(s.name).catch(showErr); },
          },
            h("div", { class: "skill-item-name", text: s.name }),
            h("div", { class: "skill-item-desc", text: s.description || "(无描述)" }),
            h("div", { class: "skill-item-sub" },
              h("span", { text: (s.files || []).length + " 文件" }),
              (s.mcps || []).length ? h("span", { class: "agent-role-tag", text: "mcps " + s.mcps.length }) : null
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
            h("span", { class: "mono", style: "font-size:14px", text: skill.name }),
            (skill.license ? pill(skill.license, "") : null),
            (skill.compatibility ? pill(skill.compatibility, "info") : null),
            h("span", { class: "spacer" }),
            h("button", { type: "button", class: "btn small", text: "编辑元信息", onclick: function () { openMetaModal(skill); } }),
            h("button", { type: "button", class: "btn small danger", text: "删除技能", onclick: function () { deleteSkill(skill); } })
          ),
          h("div", { class: "panel-b" },
            h("div", { class: "skill-desc", text: skill.description || "(无描述)" }),
            h("div", { class: "filters", style: "margin-top:9px" },
              h("span", { class: "sub", text: "MCP 声明（frontmatter mcps）:" }),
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
                renderStats(); renderList(); renderDetail();
              }
            } catch (err) {
              statusEl.textContent = "保存失败：" + ((err && err.message) || err);
            }
          },
        });
        var newFileBtn = h("button", { type: "button", class: "btn small", text: "＋ 新建文件", onclick: function () { openNewFileModal(skill); } });
        var delFileBtn = h("button", {
          type: "button", class: "btn small danger", text: "删除文件", disabled: !state.file || state.file === "SKILL.md",
          title: state.file === "SKILL.md" ? "SKILL.md 不能单独删除；请删除整个技能" : "",
          onclick: async function () {
            if (!state.file) return;
            if (!window.confirm("删除文件 " + state.file + " ?")) return;
            try {
              await api(fileUrl(skill.name, state.file), { method: "DELETE" });
              A.toast("已删除 " + state.file);
              await openSkill(skill.name);
            } catch (err) { showErr(err); }
          },
        });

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
            statusEl, saveBtn, delFileBtn
          ),
          h("div", { class: "panel-b" }, editor)
        );
        detailHost.replaceChildren(metaPanel, workPanel);
        ctx.setMeta("技能 " + state.skills.length + " · " + skill.name);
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
        renderStats(); renderList(); renderDetail();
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
        else { renderStats(); renderList(); renderDetail(); }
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
            if (!descIn.value.trim()) { errEl.textContent = "description 必填"; return; }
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
            h("div", { class: "form-grid" }, field("技能名（小写字母/数字/连字符，1-64）", nameIn), field("License", licIn), field("Compatibility", compIn), field("关联 MCP（逗号分隔）", mcpsIn)),
            field("Description（必填）", descIn),
            field("初始指令正文（Markdown，可选）", bodyIn),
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
            if (!descIn.value.trim()) { errEl.textContent = "description 不能为空"; return; }
            saveBtn.disabled = true;
            try {
              await api("/api/skills/" + enc(skill.name) + "/meta", { method: "PUT", body: {
                description: descIn.value.trim(), license: licIn.value.trim(), compatibility: compIn.value.trim(),
                mcps: mcpsIn.value.split(",").map(function (x) { return x.trim(); }).filter(Boolean),
              } });
              closeModal();
              A.toast("元信息已更新");
              await refreshList(); renderStats(); renderList(); renderDetail();
            } catch (err) {
              errEl.textContent = (err && err.message) || "保存失败";
              saveBtn.disabled = false;
            }
          },
        });
        openModal({
          title: "编辑元信息 · " + skill.name, wide: true,
          body: [
            field("Description（必填）", descIn),
            h("div", { class: "form-grid" }, field("License", licIn), field("Compatibility", compIn), field("关联 MCP（逗号分隔）", mcpsIn)),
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
          body: [field("相对路径（不允许 .. / 绝对路径）", pathIn), errEl],
          footer: [h("button", { type: "button", class: "btn", text: "取消", onclick: closeModal }), saveBtn],
        });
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
      };
    },
  });
})();
