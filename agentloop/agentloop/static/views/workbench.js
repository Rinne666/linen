/* Merged project workbench: project CRUD + start audit + native radial process graph inside the console shell. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var activeModal = null;

  function enc(s) { return encodeURIComponent(String(s)); }
  function fmtTime(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
  }
  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function statusText(st) {
    var map = {
      running: "运行中", in_progress: "运行中", completed: "已完成", completed_with_residuals: "完成·有未决",
      incomplete: "未完成", stopped: "已停止", timeout: "超时", failed: "失败", active: "活跃", archived: "已归档",
    };
    return map[st] || st || "—";
  }
  function statusCls(st) {
    if (st === "completed") return "ok";
    if (st === "completed_with_residuals" || st === "stopped" || st === "timeout") return "warn";
    if (st === "incomplete" || st === "failed") return "bad";
    if (st === "running" || st === "in_progress" || st === "active") return "info";
    return "";
  }
  function basename(p) {
    var parts = String(p || "").split("/").filter(Boolean);
    return parts.length ? parts[parts.length - 1] : "";
  }
  function sourceLabel(p) {
    if (p.repo_url) return String(p.repo_url).replace(/^https?:\/\//, "").replace(/\.git$/, "");
    return basename(p.target_dir) || "未设置目标";
  }
  function makeSelect(pairs, value) {
    var s = h("select");
    pairs.forEach(function (o) { s.appendChild(h("option", { value: o[0], text: o[1] })); });
    if (value !== undefined && value !== null) s.value = value;
    return s;
  }
  function field(label, input, hint) {
    return h("div", { class: "field" }, h("label", { text: label }), input, hint ? h("div", { class: "hint", text: hint }) : null);
  }
  function checkbox(id, text, checked) {
    var input = h("input", { type: "checkbox", id: id });
    input.checked = !!checked;
    return { input: input, node: h("label", { class: "f-check", for: id }, input, " ", text) };
  }

  function closeActiveModal() {
    if (activeModal && activeModal.parentNode) activeModal.parentNode.removeChild(activeModal);
    activeModal = null;
  }

  function openModal(opts) {
    closeActiveModal();
    var el = h("div", { class: "modal-backdrop", id: "wbModal", role: "dialog", "aria-modal": "true" });
    var modal = h("div", { class: "modal " + (opts.wide ? "wide" : "") },
      h("div", { class: "modal-h" },
        h("h3", { text: opts.title || "" }),
        h("span", { class: "spacer" }),
        h("button", { type: "button", class: "icon-btn", "aria-label": "关闭", text: "×", onclick: function () { closeActiveModal(); } })
      ),
      h("div", { class: "modal-b" }, opts.body || []),
      opts.footer ? h("div", { class: "modal-f" }, opts.footer) : null
    );
    el.appendChild(modal);
    el.addEventListener("click", function (ev) { if (ev.target === el) closeActiveModal(); });
    document.body.appendChild(el);
    activeModal = el;
    return el;
  }

  async function openDirBrowser(container, startPath, onPick) {
    container.hidden = false;
    container.replaceChildren(h("div", { class: "sub", text: "加载目录…" }));
    async function go(path) {
      try {
        var data = await api("/api/fs/list?path=" + enc(path || ""));
        var cur = data.path || "";
        var list = h("div", { class: "dir-list" });
        if (data.parent) list.appendChild(h("button", { type: "button", class: "dir-item", text: "↑ 上级目录", onclick: function () { go(data.parent); } }));
        (data.dirs || []).forEach(function (d) {
          list.appendChild(h("button", { type: "button", class: "dir-item", text: "▸ " + d.name, onclick: function () { go(d.path); } }));
        });
        if (!(data.dirs || []).length && !data.parent) list.appendChild(h("div", { class: "sub", style: "padding:8px", text: "没有子目录" }));
        container.replaceChildren(
          h("div", { class: "dir-bar" }, h("span", { class: "mono", style: "font-size:11.5px;word-break:break-all", text: cur || "—" })),
          list,
          h("div", { class: "filters", style: "margin-top:8px" },
            h("button", { type: "button", class: "btn small primary", text: "选此目录", onclick: function () { if (cur) { onPick(cur); container.hidden = true; } } }),
            h("button", { type: "button", class: "btn small", text: "收起", onclick: function () { container.hidden = true; } })
          )
        );
      } catch (err) {
        container.replaceChildren(h("div", { class: "form-err", text: (err && err.message) || "读取目录失败" }));
      }
    }
    await go(startPath || "");
  }

  A.register("workbench", {
    title: "项目工作台",
    render: async function (root, params) {
      var state = {
        tab: params.tab === "graph" ? "graph" : "projects",
        projectId: params.project || "",
        runId: params.run || "",
        projects: [],
        radial: null,
        timer: null,
      };

      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "项目工作台" }),
          h("div", { class: "sub", text: "项目管理、发起审计与实时径向过程图谱（已并入控制台；旧独立 /workbench 页面已退役）。" })
        ),
        h("div", { class: "page-actions" },
          h("button", { type: "button", class: "btn", text: "刷新", onclick: function () { renderAll().catch(showErr); } }),
          h("button", { type: "button", class: "btn primary", text: "＋ 新建项目", onclick: function () { openProjectModal(null); } })
        )
      );
      var tabsHost = h("div");
      var host = h("div");
      root.replaceChildren(pageHead, tabsHost, host);

      function showErr(err) {
        if (err && err.status === 401) return;
        A.toast((err && err.message) || String(err));
      }
      function findProject(pid) {
        var list = state.projects || [];
        for (var i = 0; i < list.length; i++) if (list[i].id === pid) return list[i];
        return null;
      }
      function projectRuns(p) { return (p && p.runs) || []; }
      function graphHref(pid, rid) {
        var u = "#/workbench?tab=graph";
        if (pid || state.projectId) u += "&project=" + enc(pid || state.projectId);
        if (rid || state.runId) u += "&run=" + enc(rid || state.runId);
        return u;
      }
      function renderTabs() {
        var defs = [
          { id: "projects", label: "项目管理", href: "#/workbench?tab=projects" + (state.projectId ? "&project=" + enc(state.projectId) : "") },
          { id: "graph", label: "径向过程图谱", href: "#/workbench?tab=graph" + (state.projectId ? "&project=" + enc(state.projectId) + (state.runId ? "&run=" + enc(state.runId) : "") : "") },
        ];
        tabsHost.replaceChildren(h("div", { class: "tabs" }, defs.map(function (d) {
          return h("a", { class: "tab " + (d.id === state.tab ? "active" : ""), href: d.href, text: d.label });
        })));
      }

      function destroyRuntime() {
        if (state.timer) { clearInterval(state.timer); state.timer = null; }
        if (state.radial) { try { state.radial.destroy(); } catch (e) { /* ignore */ } state.radial = null; }
      }

      async function loadProjects() {
        var d = await api("/api/projects");
        state.projects = d.projects || [];
        if (!findProject(state.projectId)) state.projectId = "";
        if (!state.projectId) {
          if (state.runId) {
            var owner = state.projects.filter(function (p) {
              return p.last_run_id === state.runId || (p.runs || []).some(function (r) { return r.run_id === state.runId; });
            })[0];
            if (owner) state.projectId = owner.id;
          }
        }
        if (!state.projectId) {
          var pick = state.projects.filter(function (p) { return !p.virtual && p.status !== "archived"; })[0]
            || state.projects.filter(function (p) { return !p.virtual; })[0] || state.projects[0];
          if (pick) state.projectId = pick.id;
        }
        var proj = findProject(state.projectId);
        if (!proj) { state.projectId = ""; state.runId = ""; }
        else {
          var runs = projectRuns(proj);
          if (state.runId && !runs.some(function (r) { return r.run_id === state.runId; })) state.runId = "";
          if (!state.runId) {
            state.runId = (proj.last_run_id && runs.some(function (r) { return r.run_id === proj.last_run_id; }))
              ? proj.last_run_id : (runs[0] ? runs[0].run_id : "");
          }
        }
        renderTabs();
      }

      // ------------------- project modal -------------------
      function openProjectModal(pid) {
        var p = pid ? findProject(pid) : null;
        var mode = p && p.repo_url ? "github" : "local";
        var pickedTarget = p ? (p.target_dir || "") : "";
        var titleInput = h("input", { type: "text", placeholder: "默认按目录或仓库命名", value: p ? (p.title || "") : "" });
        var goalInput = h("textarea", { rows: "3", placeholder: "留空则使用默认审计目标" });
        goalInput.value = p ? (p.goal || "") : "";
        var ghInput = h("input", { type: "text", placeholder: "https://github.com/owner/repo", value: p ? (p.repo_url || "") : "" });
        var targetInput = h("input", { type: "text", placeholder: "本地源码目录绝对路径", value: pickedTarget });
        var browserHost = h("div", { class: "dir-browser", hidden: true });
        targetInput.addEventListener("input", function () { pickedTarget = targetInput.value.trim(); });
        var browseBtn = h("button", {
          type: "button", class: "btn small", text: "浏览目录…",
          onclick: function () { openDirBrowser(browserHost, pickedTarget || "", function (path) { pickedTarget = path; targetInput.value = path; }); },
        });
        var localPane = h("div", {}, field("本地源码目录", h("div", { class: "filters" }, targetInput, browseBtn), "冻结快照会复制该目录；引用按快照逐字核验。"), browserHost);
        var ghPane = h("div", { hidden: true }, field("GitHub 仓库地址", ghInput, "保存或发起前会克隆仓库生成冻结快照。"));
        var btnLocal = h("button", { type: "button", class: "chip", text: "本地目录", onclick: function () { setMode("local"); } });
        var btnGh = h("button", { type: "button", class: "chip", text: "GitHub", onclick: function () { setMode("github"); } });
        function setMode(m) {
          mode = m;
          btnLocal.classList.toggle("active", m === "local");
          btnGh.classList.toggle("active", m === "github");
          localPane.hidden = m !== "local";
          ghPane.hidden = m !== "github";
        }
        setMode(mode);
        var cfg = {};
        var settings = (p && p.settings) || {};
        var backendSel = makeSelect([["scripted", "离线模拟（无需 Key）"], ["openai", "OpenAI 兼容 API"], ["anthropic", "Anthropic API"]], (p && p.backend) || "scripted");
        var modelInput = h("input", { type: "text", placeholder: "kimi/k3.2-flash", value: p ? (p.model || "") : "" });
        var baseInput = h("input", { type: "text", placeholder: "http://127.0.0.1:3425/v1", value: p ? (p.base_url || "") : "" });
        var depthSel = makeSelect([["1", "1 层"], ["2", "2 层（默认）"], ["3", "3 层"]], String(settings.max_depth || 2));
        var dual = checkbox("wbPrDual", "双门独立复核（candidate_review + record_review，推荐）", settings.require_record_review !== false);
        var errEl = h("div", { class: "form-err", text: "" });

        var saveBtn = h("button", {
          type: "button", class: "btn primary", text: pid ? "保存修改" : "创建项目",
          onclick: async function () {
            errEl.textContent = "";
            var isGh = mode === "github";
            if (isGh && !ghInput.value.trim()) { errEl.textContent = "请填写 GitHub 仓库地址"; return; }
            if (!isGh && !targetInput.value.trim()) { errEl.textContent = "请先选择本地源码目录"; return; }
            var body = {
              title: titleInput.value.trim() || undefined,
              goal: goalInput.value.trim(),
              backend: backendSel.value,
              model: modelInput.value.trim(),
              base_url: baseInput.value.trim(),
              settings: { max_depth: Number(depthSel.value), require_record_review: dual.input.checked },
            };
            if (isGh) body.github_url = ghInput.value.trim();
            else { body.target_dir = targetInput.value.trim(); body.repo_url = ""; }
            saveBtn.disabled = true;
            var oldTxt = saveBtn.textContent;
            saveBtn.textContent = isGh && !pid ? "克隆中…" : "保存中…";
            try {
              var res = pid
                ? await api("/api/projects/" + enc(pid), { method: "PATCH", body: body })
                : await api("/api/projects", { method: "POST", body: body });
              var saved = res.project || {};
              closeActiveModal();
              A.toast("项目已保存");
              state.projectId = saved.id || pid || state.projectId;
              if (!pid) state.runId = "";
              ctx.navigate("#/workbench?tab=projects" + (state.projectId ? "&project=" + enc(state.projectId) : ""));
            } catch (err) {
              errEl.textContent = (err && err.message) || "保存失败";
              saveBtn.disabled = false;
              saveBtn.textContent = oldTxt;
            }
          },
        });
        var footer = [
          h("button", { type: "button", class: "btn", text: "取消", onclick: function () { closeActiveModal(); } }),
          saveBtn,
        ];
        if (p && !p.virtual) {
          footer.unshift(
            h("button", {
              type: "button", class: "btn small", text: p.status === "archived" ? "恢复项目" : "归档项目",
              onclick: async function () {
                try {
                  await api("/api/projects/" + enc(p.id), { method: "PATCH", body: { status: p.status === "archived" ? "active" : "archived" } });
                  closeActiveModal();
                  A.toast("已更新项目状态");
                  ctx.navigate("#/workbench?tab=projects" + (state.projectId ? "&project=" + enc(state.projectId) : ""));
                } catch (err) { errEl.textContent = (err && err.message) || "操作失败"; }
              },
            }),
            h("button", {
              type: "button", class: "btn small danger", text: "删除项目",
              onclick: async function () {
                if (!window.confirm("确定删除项目「" + (p.title || p.id) + "」？其历史运行会保留在未分组运行中。")) return;
                try {
                  await api("/api/projects/" + enc(p.id), { method: "DELETE" });
                  closeActiveModal();
                  A.toast("项目已删除");
                  state.projectId = ""; state.runId = "";
                  ctx.navigate("#/workbench?tab=projects");
                } catch (err) { errEl.textContent = (err && err.message) || "删除失败"; }
              },
            }),
            h("span", { class: "spacer" })
          );
        }
        openModal({
          title: p ? ("编辑项目 · " + (p.title || p.id)) : "新建审计项目",
          wide: true,
          body: [
            field("显示名称", titleInput),
            h("div", { class: "field" }, h("label", { text: "目标来源" }), h("div", { class: "chips" }, btnLocal, btnGh)),
            localPane, ghPane,
            field("审计目标（goal）", goalInput, "描述审计重点；留空由服务端使用默认目标。"),
            h("div", { class: "form-grid" },
              field("默认后端", backendSel), field("默认模型", modelInput), field("默认 Base URL", baseInput), field("默认最大深度", depthSel)
            ),
            h("div", { class: "filters", style: "margin-bottom:8px" }, dual.node),
            h("div", { class: "sub", text: "API Key 不在项目里保存；发起审计时可临时输入，仅存于进程内存。" }),
            errEl,
          ],
          footer: footer,
        });
        // optional config presets fill
        api("/api/config").then(function (c) {
          cfg = c || {};
        }).catch(function () {});
      }

      // ------------------- run modal -------------------
      async function openRunModal(pid) {
        var p = findProject(pid);
        if (!p) { A.toast("请先选择项目"); return; }
        if (p.virtual) { A.toast("未分组运行不能直接发起审计，请先创建项目"); return; }
        var cfg = {};
        try { cfg = await api("/api/config"); } catch (e) { cfg = {}; }
        var goalInput = h("textarea", { rows: "3" });
        goalInput.value = p.goal || cfg.default_goal || "";
        var backendSel = makeSelect([["scripted", "离线模拟（无需 Key）"], ["openai", "OpenAI 兼容 API"], ["anthropic", "Anthropic API"]], p.backend || "scripted");
        var presets = cfg.model_presets || [];
        var presetSel = makeSelect([["", "自定义 / 默认"]].concat(presets.map(function (x) { return [x.id, x.label || x.model || x.id]; })), "");
        var modelInput = h("input", { type: "text", placeholder: (cfg.default_openai_model || "kimi/k3.2-flash"), value: p.model || "" });
        var baseInput = h("input", { type: "text", placeholder: (cfg.openai_base_url || "http://127.0.0.1:3425/v1"), value: p.base_url || "" });
        var keyInput = h("input", { type: "password", autocomplete: "off", placeholder: "留空则使用环境变量 / 默认本机网关" });
        var depthSel = makeSelect([["1", "1 层"], ["2", "2 层（默认）"], ["3", "3 层"]], String((p.settings && p.settings.max_depth) || 2));
        var parallelSel = makeSelect([["2", "2 并发"], ["4", "4 并发（默认）"], ["6", "6 并发"]], String((p.settings && p.settings.max_parallel_batch) || 4));
        var dual = checkbox("wbRunDual", "双门独立复核（candidate_review + record_review）", (p.settings && p.settings.require_record_review) !== false);
        var inject = checkbox("wbRunInject", "注入引用错误演示（仅 scripted 离线模式）", true);
        var injectWrap = h("div", {}, inject.node);
        var rowModel = field("模型", modelInput);
        var rowBase = field("Base URL", baseInput);
        var rowKey = field("API Key（仅本次内存）", keyInput, "不写入项目配置、SQLite、事件或报告；跨源 base_url 不会附带环境变量 Key。");
        var rowPreset = field("模型预设", presetSel);
        var selfFields = {
          selfBackend: field("后端", backendSel),
          selfDepth: field("最大深度", depthSel),
          selfParallel: field("批并发", parallelSel),
        };
        function syncRows() {
          var b = backendSel.value;
          rowModel.hidden = b === "scripted";
          rowBase.hidden = b === "scripted";
          rowKey.hidden = b === "scripted";
          rowPreset.hidden = b !== "openai";
          injectWrap.hidden = b !== "scripted";
        }
        backendSel.addEventListener("change", function () { syncRows(); });
        presetSel.addEventListener("change", function () {
          var hit = presets.filter(function (x) { return x.id === presetSel.value; })[0];
          if (hit) {
            if (hit.model) modelInput.value = hit.model;
            if (hit.base_url) baseInput.value = hit.base_url;
            if (hit.backend && hit.backend !== backendSel.value) { backendSel.value = hit.backend; syncRows(); }
          }
        });
        syncRows();
        var errEl = h("div", { class: "form-err", text: "" });
        var startBtn = h("button", {
          type: "button", class: "btn primary", text: "开始审计",
          onclick: async function () {
            errEl.textContent = "";
            var backend = backendSel.value;
            var isScripted = backend === "scripted";
            var body = {
              backend: backend,
              goal: goalInput.value.trim(),
              config: {
                max_depth: Number(depthSel.value),
                max_parallel_batch: Number(parallelSel.value),
                require_record_review: dual.input.checked,
                inject_citation_error: isScripted ? inject.input.checked : false,
              },
            };
            if (!isScripted) {
              var m = modelInput.value.trim(); if (m) body.model = m;
              var u = baseInput.value.trim(); if (u) body.base_url = u;
              var k = keyInput.value.trim(); if (k) body.api_key = k;
            }
            startBtn.disabled = true;
            try {
              var res = await api("/api/projects/" + enc(p.id) + "/runs", { method: "POST", body: body });
              closeActiveModal();
              A.toast("审计已开始：" + res.run_id);
              ctx.navigate("#/workbench?tab=graph&project=" + enc(res.project_id || p.id) + "&run=" + enc(res.run_id));
            } catch (err) {
              errEl.textContent = (err && err.message) || "启动失败";
              startBtn.disabled = false;
            }
          },
        });
        openModal({
          title: "发起审计 · " + (p.title || p.id),
          wide: true,
          body: [
            field("审计目标（goal）", goalInput),
            h("div", { class: "form-grid" }, selfFields.selfBackend, rowPreset),
            h("div", { class: "form-grid" }, rowModel, rowBase),
            rowKey,
            h("div", { class: "form-grid" }, selfFields.selfDepth, selfFields.selfParallel),
            h("div", { class: "filters", style: "margin-bottom:8px" }, dual.node, injectWrap),
            errEl,
          ],
          footer: [
            h("button", { type: "button", class: "btn", text: "取消", onclick: function () { closeActiveModal(); } }),
            startBtn,
          ],
        });
      }

      // ------------------- projects tab -------------------
      function renderProjects() {
        var projects = state.projects || [];
        if (!projects.length) {
          host.replaceChildren(h("div", { class: "panel" }, h("div", { class: "empty" },
            h("div", { style: "margin-bottom:10px", text: "还没有审计项目。新建一个项目指向待审计的源码目录或 GitHub 仓库。" }),
            h("button", { type: "button", class: "btn primary", text: "＋ 新建项目", onclick: function () { openProjectModal(null); } })
          )));
          return;
        }
        var grid = h("div", { class: "project-grid" }, projects.map(function (p) {
          var s = p.stats || {};
          var runs = projectRuns(p);
          var isVirtual = !!p.virtual;
          var last = p.last_run_status || (runs[0] && runs[0].status) || "";
          var actions = [];
          if (runs.length) actions.push(h("a", { class: "btn small", href: graphHref(p.id, p.last_run_id || runs[0].run_id), text: "过程图谱" }));
          if (!isVirtual && p.status !== "archived") actions.push(h("button", { type: "button", class: "btn small primary", text: "发起审计", onclick: function () { openRunModal(p.id); } }));
          if (!isVirtual) {
            actions.push(h("button", { type: "button", class: "btn small", text: "编辑", onclick: function () { openProjectModal(p.id); } }));
            actions.push(h("button", {
              type: "button", class: "btn small", text: p.status === "archived" ? "恢复" : "归档",
              onclick: async function () {
                try {
                  await api("/api/projects/" + enc(p.id), { method: "PATCH", body: { status: p.status === "archived" ? "active" : "archived" } });
                  A.toast("已更新项目状态");
                  renderAll().catch(showErr);
                } catch (err) { showErr(err); }
              },
            }));
            actions.push(h("button", {
              type: "button", class: "btn small danger", text: "删除",
              onclick: async function () {
                if (!window.confirm("确定删除项目「" + (p.title || p.id) + "」？历史运行会保留在未分组运行中。")) return;
                try {
                  await api("/api/projects/" + enc(p.id), { method: "DELETE" });
                  A.toast("项目已删除");
                  state.projectId = ""; state.runId = "";
                  ctx.navigate("#/workbench?tab=projects");
                } catch (err) { showErr(err); }
              },
            }));
          }
          return h("div", { class: "panel project-card" },
            h("div", { class: "panel-b" },
              h("div", { class: "project-card-h" },
                h("div", { style: "min-width:0" },
                  h("div", { class: "project-title", text: p.title || p.id }),
                  h("div", { class: "project-sub mono", text: p.id + " · " + sourceLabel(p) })
                ),
                h("div", { class: "chips-row", style: "display:flex;gap:5px;flex-wrap:wrap" },
                  pill(isVirtual ? "未分组" : statusText(p.status), isVirtual ? "" : statusCls(p.status)),
                  last ? pill(statusText(last), statusCls(last)) : null
                )
              ),
              h("div", { class: "project-goal", text: p.goal || "(未设置审计目标)" }),
              h("div", { class: "project-stats" },
                h("span", { class: "pill mono", text: runs.length + " runs" }),
                h("span", { class: "pill ok", text: "confirmed " + Number(s.confirmed || 0) }),
                h("span", { class: "pill " + (s.unverified ? "bad" : ""), text: "未核验 " + Number(s.unverified || 0) }),
                h("span", { class: "pill " + ((s.needs_validation || 0) ? "warn" : ""), text: "待验证 " + Number(s.needs_validation || 0) }),
                p.updated_at ? h("span", { class: "sub", text: fmtTime(p.updated_at) }) : null
              ),
              h("div", { class: "project-actions" }, actions)
            )
          );
        }));
        host.replaceChildren(grid);
      }

      // ------------------- graph tab -------------------
      function renderGraph() {
        var proj = findProject(state.projectId);
        if (!proj) {
          host.replaceChildren(h("div", { class: "panel" }, h("div", { class: "empty", text: "请先创建或选择一个项目。" })));
          return;
        }
        var runs = projectRuns(proj);
        var curRun = runs.filter(function (r) { return r.run_id === state.runId; })[0] || null;
        var projSel = makeSelect(state.projects.map(function (p) {
          var label = (p.virtual ? "未分组 · " : (p.status === "archived" ? "[已归档] " : "")) + (p.title || p.id);
          return [p.id, label];
        }), state.projectId);
        projSel.setAttribute("aria-label", "选择项目");
        projSel.addEventListener("change", function () {
          ctx.navigate("#/workbench?tab=graph&project=" + enc(projSel.value));
        });
        var runSel = makeSelect(runs.map(function (r) {
          return [r.run_id, r.run_id + " · " + statusText(r.status) + (r.model ? " · " + r.model : "")];
        }), state.runId);
        runSel.setAttribute("aria-label", "选择运行");
        if (!runs.length) runSel.appendChild(h("option", { value: "", text: "（无运行）" }));
        runSel.disabled = !runs.length;
        runSel.addEventListener("change", function () {
          if (runSel.value) ctx.navigate("#/workbench?tab=graph&project=" + enc(state.projectId) + "&run=" + enc(runSel.value));
        });

        var statusHost = h("span", {});
        var stopBtn = h("button", { type: "button", class: "btn small danger", text: "停止运行", hidden: true });
        stopBtn.addEventListener("click", async function () {
          if (!state.runId) return;
          stopBtn.disabled = true;
          try {
            await api("/api/runs/" + enc(state.runId) + "/stop", { method: "POST", body: {} });
            A.toast("已发送停止信号（沿子代理树传播）");
            ctx.navigate(location.hash);
          } catch (err) { showErr(err); stopBtn.disabled = false; }
        });
        function paintStatus(st) {
          var label = statusText(st || "—");
          statusHost.replaceChildren(pill(label, statusCls(st)));
          stopBtn.hidden = !(st === "running" || st === "in_progress");
        }
        if (curRun) paintStatus(curRun.status);

        var toolbar = h("div", { class: "panel" }, h("div", { class: "panel-b" },
          h("div", { class: "filters" },
            h("span", { class: "sub", text: "项目" }), projSel,
            h("span", { class: "sub", text: "运行" }), runSel,
            statusHost,
            h("span", { class: "spacer" }),
            !proj.virtual && proj.status !== "archived" ? h("button", { type: "button", class: "btn small primary", text: "发起审计", onclick: function () { openRunModal(proj.id); } }) : null,
            !proj.virtual ? h("button", { type: "button", class: "btn small", text: "编辑项目", onclick: function () { openProjectModal(proj.id); } }) : null,
            stopBtn,
            state.runId ? h("a", { class: "btn small", href: "#/runs/" + enc(state.runId), text: "运行详情" }) : null,
            state.runId ? h("a", { class: "btn small", href: "#/runs/" + enc(state.runId) + "?tab=session", text: "会话记录" }) : null,
            state.runId ? h("a", { class: "btn small", href: "#/runs/" + enc(state.runId) + "?tab=findings", text: "候选发现" }) : null
          ),
          h("div", { class: "sub", style: "margin-top:8px;word-break:break-word", text: "目标：" + (proj.goal || "—") })
        ));
        host.replaceChildren(toolbar);

        if (!state.runId || !curRun) {
          host.appendChild(h("div", { class: "panel" }, h("div", { class: "empty" },
            h("div", { style: "margin-bottom:10px", text: "该项目还没有运行记录。" }),
            !proj.virtual && proj.status !== "archived" ? h("button", { type: "button", class: "btn primary", text: "发起第一次审计", onclick: function () { openRunModal(proj.id); } }) : null
          )));
          return;
        }
        var mountHost = h("div");
        host.appendChild(h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "径向过程图谱" }),
            h("span", { class: "sub", text: "按事件账本渐进展开八阶段；点击事实/候选/代理节点查看证据抽屉；支持实时与回放" }),
            h("span", { class: "spacer" }),
            h("button", { type: "button", class: "btn small", text: "刷新图谱", onclick: function () { ctx.navigate("#/workbench?tab=graph&project=" + enc(state.projectId) + "&run=" + enc(state.runId)); } })
          ),
          h("div", { class: "panel-b" }, mountHost)
        ));
        if (window.AgentloopRadial) {
          state.radial = window.AgentloopRadial.mount(mountHost, {
            runId: state.runId, pollMs: 3000,
            onPayload: function (p) {
              var st = p && p.auditProcess && p.auditProcess.run_status;
              paintStatus(st);
            },
          });
        } else {
          mountHost.appendChild(h("div", { class: "empty", text: "径向图组件未加载。" }));
        }
      }

      async function renderAll() {
        destroyRuntime();
        await loadProjects();
        if (state.tab === "graph") {
          renderGraph();
        } else {
          renderProjects();
          state.timer = setInterval(async function () {
            if (document.hidden) return;
            try {
              await loadProjects();
              if (state.tab === "projects") renderProjects();
              if (state.tab === "graph") renderGraph(); // switches tab via hash normally; keep status fresh if hash unchanged
            } catch (e) { /* keep last render */ }
          }, 4500);
        }
        ctx.setMeta("项目 " + state.projects.filter(function (p) { return !p.virtual; }).length + " · " + (state.projectId ? "当前 " + state.projectId : "未选择"));
      }

      var onRefresh = function () { renderAll().catch(showErr); };
      window.addEventListener("agentloop:refresh", onRefresh);
      await renderAll();
      return function () {
        window.removeEventListener("agentloop:refresh", onRefresh);
        destroyRuntime();
        closeActiveModal();
        ctx.closeDrawer();
      };
    },
  });
})();
