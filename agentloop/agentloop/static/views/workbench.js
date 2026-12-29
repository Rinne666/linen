/* Merged project workbench: project CRUD + start audit + native radial process graph inside the console shell. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;
  var activeModal = null;

  function enc(s) { return encodeURIComponent(String(s)); }
  function fmtTime(ts) {
    var n = Number(ts);
    if (!isFinite(n) || n <= 0) return "—";
    return new Date(n * 1000).toLocaleString("zh-CN", { hour12: false });
  }
  function fmtTokens(n) {
    n = Number(n || 0);
    if (n >= 1e6) return (n / 1e6).toFixed(2) + "M";
    if (n >= 1e3) return (n / 1e3).toFixed(1) + "k";
    return String(n);
  }
  function fmtDur(sec) {
    var n = Number(sec);
    if (!isFinite(n) || n <= 0) return "—";
    if (n < 60) return n.toFixed(1) + "s";
    if (n < 3600) return Math.floor(n / 60) + "m " + Math.round(n % 60) + "s";
    return (n / 3600).toFixed(1) + "h";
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
  var fieldSeq = 0;
  function field(label, input, hint) {
    var lab = h("label", { text: label });
    if (input && input.tagName && /^(INPUT|SELECT|TEXTAREA)$/.test(input.tagName)) {
      if (!input.id) input.id = "wbField" + (++fieldSeq);
      lab.setAttribute("for", input.id);
    }
    return h("div", { class: "field" }, lab, input, hint ? h("div", { class: "hint", text: hint }) : null);
  }
  function checkbox(id, text, checked) {
    var input = h("input", { type: "checkbox", id: id });
    input.checked = !!checked;
    return { input: input, node: h("label", { class: "f-check", for: id }, input, " ", text) };
  }

  var lastModalFocus = null;
  var modalKeyHandler = null;
  function closeActiveModal() {
    if (modalKeyHandler) { document.removeEventListener("keydown", modalKeyHandler); modalKeyHandler = null; }
    if (activeModal && activeModal.parentNode) activeModal.parentNode.removeChild(activeModal);
    activeModal = null;
    if (lastModalFocus && lastModalFocus.focus) { try { lastModalFocus.focus(); } catch (e) { /* ignore */ } }
    lastModalFocus = null;
  }

  function openModal(opts) {
    closeActiveModal();
    lastModalFocus = document.activeElement;
    var el = h("div", { class: "modal-backdrop", id: "wbModal", role: "dialog", "aria-modal": "true", "aria-label": opts.title || "对话框" });
    var modal = h("div", { class: "modal " + (opts.wide ? "wide " : "") + (opts.modalClass || "") },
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
    modalKeyHandler = function (ev) { if (ev.key === "Escape") { ev.preventDefault(); closeActiveModal(); } };
    document.addEventListener("keydown", modalKeyHandler);
    setTimeout(function () {
      var f = el.querySelector("input:not([type=hidden]), textarea, select, button");
      if (f && f.focus) { try { f.focus(); } catch (e) { /* ignore */ } }
    }, 0);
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
        autoNew: params.action === "new",
        graphView: "timeline",
      };

      var pageHead = h("div", { class: "page-head" },
        h("div", { class: "titles" },
          h("h2", { text: "项目工作台" }),
          h("div", { class: "sub", text: "一个项目对应一个审计目标；项目卡片汇总其全部运行的风险分布。" })
        ),
        h("div", { class: "page-actions" },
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
          { id: "graph", label: "过程时间线 / 图谱", href: "#/workbench?tab=graph" + (state.projectId ? "&project=" + enc(state.projectId) + (state.runId ? "&run=" + enc(state.runId) : "") : "") },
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
        var titleInput = h("input", { type: "text", placeholder: "项目名称", value: p ? (p.title || "") : "" });
        var goalInput = h("textarea", { rows: "3", placeholder: "审计目标" });
        goalInput.value = p ? (p.goal || "") : "";
        var ghInput = h("input", { type: "text", placeholder: "https://github.com/owner/repo", value: p ? (p.repo_url || "") : "" });
        var targetInput = h("input", { type: "text", placeholder: "本地源码目录", value: pickedTarget });
        var browserHost = h("div", { class: "dir-browser", hidden: true });
        targetInput.addEventListener("input", function () { pickedTarget = targetInput.value.trim(); });
        var browseBtn = h("button", {
          type: "button", class: "btn small", text: "网页浏览…",
          onclick: function () { openDirBrowser(browserHost, pickedTarget || "", function (path) { pickedTarget = path; targetInput.value = path; }); },
        });
        var nativeBtn = h("button", {
          type: "button", class: "btn small primary", text: "系统选择目录…",
          onclick: async function () {
            nativeBtn.disabled = true;
            try {
              var res = await api("/api/fs/pick-dir", { method: "POST", body: { default_path: targetInput.value.trim() || "" } });
              if (res && res.path) { pickedTarget = res.path; targetInput.value = res.path; A.toast("已选择目录"); }
            } catch (err) {
              A.toast("原生选择不可用，已展开网页浏览：" + ((err && err.message) || err));
              openDirBrowser(browserHost, pickedTarget || "", function (path) { pickedTarget = path; targetInput.value = path; });
            } finally { nativeBtn.disabled = false; }
          },
        });
        var localPane = h("div", {}, field("本地源码目录", h("div", { class: "filters" }, targetInput, nativeBtn, browseBtn)), browserHost);
        var ghPane = h("div", { hidden: true }, field("GitHub 仓库地址", ghInput));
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
        var backendSel = makeSelect([["openai", "OpenAI 兼容 API"], ["anthropic", "Anthropic API"]], (p && p.backend) || "openai");
        var modelInput = h("input", { type: "text", placeholder: "kimi/k3.2-flash", value: p ? (p.model || "") : "" });
        var baseInput = h("input", { type: "text", placeholder: "http://127.0.0.1:3425/v1", value: p ? (p.base_url || "") : "" });
        var depthSel = makeSelect([["1", "1 层"], ["2", "2 层"], ["3", "3 层（默认）"]], String(settings.max_depth || 3));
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
            h("span", { class: "spacer" })
          );
        }
        openModal({
          title: p ? ("编辑项目 · " + (p.title || p.id)) : "新建项目",
          wide: true,
          modalClass: "project-modal",
          body: [
            field("显示名称", titleInput),
            h("div", { class: "field" }, h("label", { text: "目标来源" }), h("div", { class: "chips" }, btnLocal, btnGh)),
            localPane, ghPane,
            field("审计目标（goal）", goalInput),
            h("div", { class: "form-grid" },
              field("默认后端", backendSel), field("默认模型", modelInput), field("默认 Base URL", baseInput), field("默认最大深度", depthSel)
            ),
            h("div", { class: "filters", style: "margin-bottom:4px" }, dual.node),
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
        var allRuns = [];
        try { allRuns = (await api("/api/runs")).runs || []; } catch (e) { allRuns = []; }
        var tokList = allRuns.map(function (r) { return Number(r.tokens || 0); }).filter(function (n) { return n > 0; });
        var durList = allRuns.map(function (r) { return Number(r.wall_time_seconds || 0); }).filter(function (n) { return n > 0; });
        var refText = "默认令牌用量上限 2.0M、时长上限 1500s；";
        if (tokList.length || durList.length) {
          refText += "历史 " + allRuns.length + " 次运行参考：令牌用量 " + (tokList.length ? fmtTokens(Math.min.apply(null, tokList)) + "–" + fmtTokens(Math.max.apply(null, tokList)) : "—") +
            "，耗时 " + (durList.length ? fmtDur(Math.min.apply(null, durList)) + "–" + fmtDur(Math.max.apply(null, durList)) : "—") + "。";
        }
        var pset = p.settings || {};
        var goalInput = h("textarea", { rows: "3", placeholder: "审计目标" });
        goalInput.value = p.goal || cfg.default_goal || "";
        var backendSel = makeSelect([["openai", "OpenAI 兼容 API"], ["anthropic", "Anthropic API"]], p.backend || "openai");
        var presets = cfg.model_presets || [];
        var presetSel = makeSelect([["", "自定义 / 默认"]].concat(presets.map(function (x) { return [x.id, x.label || x.model || x.id]; })), "");
        var modelInput = h("input", { type: "text", placeholder: (cfg.default_openai_model || "kimi/k3.2-flash"), value: p.model || "" });
        var baseInput = h("input", { type: "text", placeholder: (cfg.openai_base_url || "http://127.0.0.1:3425/v1"), value: p.base_url || "" });
        var keyInput = h("input", { type: "password", autocomplete: "off", placeholder: "留空则使用环境变量 / 默认本机网关" });
        var depthSel = makeSelect([["1", "1 层"], ["2", "2 层"], ["3", "3 层（默认）"]], String(pset.max_depth || 3));
        var parallelSel = makeSelect([["2", "2 并发"], ["4", "4 并发（默认）"], ["6", "6 并发"]], String(pset.max_parallel_batch || 4));
        var dual = checkbox("wbRunDual", "双门独立复核（candidate_review + record_review）", pset.require_record_review !== false);
        var tokLimit = h("input", { type: "number", min: "0", step: "100000", value: String(pset.max_tokens_total || 2000000) });
        var timeoutInput = h("input", { type: "number", min: "30", step: "30", value: String(pset.timeout_seconds || 1500) });
        var agentsInput = h("input", { type: "number", min: "1", max: "200", value: String(pset.max_agents || 40) });
        var rtInput = h("input", { type: "number", min: "0", max: "50", value: String(pset.max_runtime_verifications || 6) });
        var rowModel = field("模型", modelInput);
        var rowBase = field("Base URL", baseInput);
        var rowKey = field("API Key（仅本次内存）", keyInput, "不写入项目配置、SQLite、事件或报告；跨源 base_url 不会附加环境变量 Key。");
        var rowPreset = field("模型预设", presetSel);
        var overrideParams = checkbox("wbRunOverride", "为本次运行覆盖模型 / 深度 / 并发参数", false);
        var overrideBox = h("div", { class: "override-box", hidden: true },
          h("div", { class: "form-grid" }, field("后端", backendSel), rowPreset),
          h("div", { class: "form-grid" }, rowModel, rowBase),
          h("div", { class: "form-grid" }, field("最大深度", depthSel), field("批并发", parallelSel)),
          h("div", { class: "filters" }, dual.node)
        );
        overrideParams.input.addEventListener("change", function () { overrideBox.hidden = !overrideParams.input.checked; });
        presetSel.addEventListener("change", function () {
          var hit = presets.filter(function (x) { return x.id === presetSel.value; })[0];
          if (hit) {
            if (hit.model) modelInput.value = hit.model;
            if (hit.base_url) baseInput.value = hit.base_url;
            if (hit.backend && hit.backend !== backendSel.value) backendSel.value = hit.backend;
          }
        });
        var inheritSummary = h("div", { class: "notice-box" },
          "沿用项目默认配置：" + [p.backend || "openai", p.model || "(默认模型)", p.base_url || (cfg.openai_base_url || "")].filter(Boolean).join(" · ") +
          " · 深度 " + (pset.max_depth || 3) + " · 并发 " + (pset.max_parallel_batch || 4) + " · 双门复核 " + (pset.require_record_review !== false ? "开" : "关")
        );
        var errEl = h("div", { class: "form-err", text: "" });
        var startBtn = h("button", {
          type: "button", class: "btn primary", text: "开始审计",
          onclick: async function () {
            errEl.textContent = "";
            var body = {
              goal: goalInput.value.trim(),
              config: {
                max_tokens_total: Math.max(0, Number(tokLimit.value) || 0),
                timeout_seconds: Math.max(30, Number(timeoutInput.value) || 1500),
                max_agents: Math.max(1, Number(agentsInput.value) || 40),
                max_runtime_verifications: Math.max(0, Number(rtInput.value) || 0),
              },
            };
            if (overrideParams.input.checked) {
              body.backend = backendSel.value;
              var m = modelInput.value.trim(); if (m) body.model = m;
              var u = baseInput.value.trim(); if (u) body.base_url = u;
              body.config.max_depth = Number(depthSel.value);
              body.config.max_parallel_batch = Number(parallelSel.value);
              body.config.require_record_review = dual.input.checked;
            }
            var k = keyInput.value.trim(); if (k) body.api_key = k;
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
          modalClass: "run-modal",
          body: [
            field("审计目标（goal）", goalInput),
            inheritSummary,
            h("div", { class: "filters" }, overrideParams.node),
            overrideBox,
            rowKey,
            h("div", { class: "sub cost-ref", text: refText }),
            h("div", { class: "form-grid" },
              field("令牌用量上限（0=不限）", tokLimit), field("时长上限（秒）", timeoutInput),
              field("最大代理数", agentsInput), field("运行时验证上限", rtInput)
            ),
            errEl,
          ],
          footer: [
            h("button", { type: "button", class: "btn", text: "取消", onclick: function () { closeActiveModal(); } }),
            startBtn,
          ],
        });
      }

      async function exportProjectMarkdown(p) {
        try {
          var runs = (p.runs || []).slice();
          if (!runs.length) { A.toast("该项目还没有运行"); return; }
          var out = ["# 项目汇总导出 · " + (p.title || p.id), "", "- 项目 ID: `" + p.id + "`", "- 目标：" + (p.goal || "—"), "- 运行数：" + runs.length, "- 统计口径：全部运行汇总；Agent 桶未经人工复核。", ""];
          for (var i = 0; i < runs.length; i++) {
            var rid = runs[i].run_id;
            try {
              var rep = await api("/api/runs/" + enc(rid) + "/report");
              var rv = {};
              try { rv = (await api("/api/runs/" + enc(rid) + "/reviews")).reviews || {}; } catch (e2) { rv = {}; }
              out.push("## 运行 `" + rid + "` · " + (rep.status || runs[i].status || ""));
              out.push("- 目标：" + (rep.goal || "—"));
              out.push("- 令牌用量：" + ((rep.metrics && rep.metrics.tokens && rep.metrics.tokens.total) || 0) + "，耗时：" + ((rep.metrics && rep.metrics.wall_time_seconds) || "—") + "s");
              var findings = rep.findings || {};
              var labels = { confirmed: "Agent 已确认", needs_validation: "待运行时验证", unverified_candidates: "未核验", rejected: "Agent 已驳回", needs_tiebreak: "待仲裁" };
              Object.keys(labels).forEach(function (b) {
                var arr = findings[b] || [];
                if (!arr.length) return;
                out.push("### " + labels[b] + "（" + arr.length + "）");
                arr.forEach(function (it) {
                  var hr = rv[it.fact_id];
                  out.push("- **" + (it.title || it.fact_id) + "**（" + (it.severity || "—") + " · " + (it.cwe || "—") + " · `" + it.fact_id + "`）");
                  out.push("  - 位置：" + (it.citations || []).map(function (c) { return c.file + ":" + c.line_start + "-" + c.line_end; }).join("; "));
                  var cg = it.candidate_gate && it.candidate_gate.decision ? ("初核 " + it.candidate_gate.decision + "：" + (it.candidate_gate.detail || "")) : "初核未记录";
                  var rg = it.record_gate && it.record_gate.decision ? ("终核 " + it.record_gate.decision + "：" + (it.record_gate.detail || "")) : "终核未记录";
                  out.push("  - " + cg);
                  out.push("  - " + rg);
                  out.push("  - 人工判定：" + (hr ? ((hr.verdict_label || hr.verdict) + (hr.note ? " — " + hr.note : "")) : "未判定"));
                });
              });
              out.push("");
            } catch (e3) {
              out.push("## 运行 `" + rid + "`（报告不可用：" + ((e3 && e3.message) || e3) + "）", "");
            }
          }
          var blob = new Blob([out.join("\n")], { type: "text/markdown;charset=utf-8" });
          var url = URL.createObjectURL(blob);
          var a = document.createElement("a");
          a.href = url; a.download = "project-" + (p.id || "summary") + ".md";
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
          A.toast("项目汇总 Markdown 已导出");
        } catch (err) { showErr(err); }
      }

      // ------------------- projects tab -------------------
      function sevMini(sc, total) {
        var bar = h("div", { class: "sev-mini", title: "严重度分布" });
        ["critical", "high", "medium", "low"].forEach(function (k) {
          var n = Number((sc || {})[k] || 0);
          if (!n || !total) return;
          bar.appendChild(h("span", { class: "sev-seg s-" + k, style: "width:" + (n * 100 / total).toFixed(1) + "%" }));
        });
        if (!bar.childNodes.length) bar.appendChild(h("span", { class: "sev-seg s-empty", style: "width:100%" }));
        return bar;
      }

      function renderCollectionBox(vp) {
        if (!vp) return null;
        var runs = projectRuns(vp);
        var st = vp.stats || {};
        var rows = runs.slice(0, 8).map(function (r) {
          return h("tr", { class: "clickable", onclick: function () { A.navigate("#/runs/" + enc(r.run_id)); } },
            h("td", { class: "nowrap muted", text: fmtTime(r.created_at) }),
            h("td", {}, pill(statusText(r.status), statusCls(r.status))),
            h("td", { class: "mono muted", text: r.model || "—" }),
            h("td", { class: "cell-actions" }, h("a", { class: "btn small", href: "#/runs/" + enc(r.run_id), text: "查看", onclick: function (ev) { ev.stopPropagation(); } }))
          );
        });
        return h("div", { class: "panel collection-box" },
          h("div", { class: "panel-h" },
            h("span", { text: "未分组运行（收集箱，不是项目）" }),
            h("span", { class: "sub", text: runs.length + " 次历史运行 · 统计：候选 " + Number(st.candidates || 0) + " · 已确认 " + Number(st.confirmed || 0) }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "可到运行详情把运行移动到项目" })
          ),
          runs.length ? h("div", { class: "tbl-wrap" },
            h("table", { class: "tbl" },
              h("thead", {}, h("tr", {}, h("th", { text: "时间" }), h("th", { text: "状态" }), h("th", { text: "模型" }), h("th", { class: "cell-actions", text: "操作" }))),
              h("tbody", {}, rows)
            )
          ) : h("div", { class: "empty", text: "收集箱为空。" })
        );
      }

      function onboardingPanel() {
        var steps = [
          { n: "01", title: "新建项目", desc: "填写项目名称，选择本地源码目录或 GitHub 仓库。", active: true, btn: h("button", { type: "button", class: "btn primary small", text: "新建项目", onclick: function () { openProjectModal(null); } }) },
          { n: "02", title: "设置审计目标", desc: "在项目表单中填写审计目标（goal），并确认模型与最大深度。", active: false },
          { n: "03", title: "发起审计", desc: "保存项目后点击「发起审计」，运行会实时显示在过程时间线。", active: false },
        ];
        return h("div", { class: "panel onboarding-panel" },
          h("div", { class: "panel-b" },
            h("div", { class: "onboarding-h" },
              h("div", {},
                h("h3", { text: "三步发起第一次审计" }),
                h("div", { class: "sub", text: "当前还没有真实项目；历史运行暂存在收集箱，创建项目后可按目标归档。" })
              ),
              h("button", { type: "button", class: "btn primary", text: "＋ 新建项目", onclick: function () { openProjectModal(null); } })
            ),
            h("div", { class: "onboarding-steps" }, steps.map(function (s) {
              return h("div", { class: "onboarding-step " + (s.active ? "active" : "") },
                h("div", { class: "ob-num", text: s.n }),
                h("div", { class: "ob-body" },
                  h("div", { class: "ob-title", text: s.title }),
                  h("div", { class: "ob-desc", text: s.desc }),
                  s.btn || null
                )
              );
            }))
          )
        );
      }

      function renderProjects() {
        var projects = state.projects || [];
        var real = projects.filter(function (p) { return !p.virtual; });
        var vp = projects.filter(function (p) { return p.virtual; })[0] || null;
        if (!real.length) {
          var children = [onboardingPanel()];
          if (vp) children.push(renderCollectionBox(vp));
          host.replaceChildren.apply(host, children);
          return;
        }
        var cards = real.map(function (p) {
          var s = p.stats || {};
          var sc = s.severity_counts || {};
          var runs = projectRuns(p);
          var last = p.last_run_status || (runs[0] && runs[0].status) || "";
          var high = Number(sc.critical || 0) + Number(sc.high || 0);
          var actions = [];
          if (runs.length) actions.push(h("a", { class: "btn small", href: graphHref(p.id, p.last_run_id || runs[0].run_id), text: "过程" }));
          if (p.status !== "archived") actions.push(h("button", { type: "button", class: "btn small primary", text: "发起审计", onclick: function () { openRunModal(p.id); } }));
          actions.push(h("button", { type: "button", class: "btn small", text: "编辑", onclick: function () { openProjectModal(p.id); } }));
          actions.push(U.moreMenu([
            { label: "导出汇总 Markdown", onClick: function () { exportProjectMarkdown(p).catch(showErr); } },
            {
              label: p.status === "archived" ? "恢复项目" : "归档项目", onClick: async function () {
                try {
                  await api("/api/projects/" + enc(p.id), { method: "PATCH", body: { status: p.status === "archived" ? "active" : "archived" } });
                  A.toast("已更新项目状态");
                  renderAll().catch(showErr);
                } catch (err) { showErr(err); }
              },
            },
            {
              label: "删除项目", danger: true, onClick: async function () {
                if (!window.confirm("确定删除项目「" + (p.title || p.id) + "」？历史运行会保留在未分组收集箱中。")) return;
                try {
                  await api("/api/projects/" + enc(p.id), { method: "DELETE" });
                  A.toast("项目已删除");
                  state.projectId = ""; state.runId = "";
                  ctx.navigate("#/workbench?tab=projects");
                } catch (err) { showErr(err); }
              },
            },
          ]));
          return h("div", { class: "panel project-card" },
            h("div", { class: "panel-b" },
              h("div", { class: "project-card-h" },
                h("div", { style: "min-width:0" },
                  h("div", { class: "project-title", text: p.title || p.id }),
                  h("div", { class: "project-sub", text: U.basename(p.target_dir) || sourceLabel(p) })
                ),
                h("div", { class: "chips-row", style: "display:flex;gap:5px;flex-wrap:wrap" },
                  pill(statusText(p.status), statusCls(p.status)),
                  last ? pill(statusText(last), statusCls(last)) : null
                )
              ),
              h("div", { class: "project-goal", text: p.goal || "(未设置审计目标)" }),
              h("div", { class: "project-risk" },
                sevMini(sc, Number(s.candidates || 0)),
                h("div", { class: "project-risk-text" },
                  h("span", { class: "risk-high", text: "高危/严重 " + high }),
                  h("span", { text: "候选 " + Number(s.candidates || 0) }),
                  h("span", { text: "已确认 " + Number(s.confirmed || 0) }),
                  h("span", { text: "未核验 " + Number(s.unverified || 0) }),
                  h("span", { text: "运行 " + runs.length }),
                  h("span", { class: "mono", text: "令牌 " + fmtTokens(s.tokens || 0) })
                )
              ),
              h("div", { class: "project-actions" }, actions)
            )
          );
        });
        var children = [h("div", { class: "project-grid" }, cards)];
        if (vp) children.push(renderCollectionBox(vp));
        host.replaceChildren.apply(host, children);
      }

      // ------------------- process tab: vertical timeline (default) + optional radial graph -------------------
      var STAGE_ROLES = {
        recon: "侦察", coverage: "侦察 / 主控", hunt: "猎查 / 追踪", critic: "复盘",
        candidate_review: "初核", record_review: "终核 / 复现", report: "主控",
      };
      function timelineView(proc) {
        var cc = (proc && proc.auditProcess) || {};
        var stages = cc.stages || [];
        var subs = (proc && proc.project && proc.project.subagents) || [];
        var completed = stages.filter(function (s) { return s.state === "recorded" || s.state === "skipped"; }).length;
        var box = h("div", { class: "timeline-wrap" });
        if (!stages.length) {
          box.appendChild(h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "尚未记录阶段状态" }),
            h("div", { class: "state-desc", text: "运行开始后会按八阶段逐步记录；可切到径向图谱查看实时投影。" })
          ));
          return box;
        }
        box.appendChild(h("div", { class: "timeline-summary" },
          h("span", { class: "sub", text: "已完成 " + completed + " / " + stages.length + " 阶段" }),
          h("span", { class: "sub", text: "代理 " + subs.length + " 个" }),
          h("span", { class: "spacer" }),
          h("a", { class: "btn small", href: "#/runs/" + enc(state.runId) + "?tab=process", text: "完整过程与会话" })
        ));
        var list = h("div", { class: "v-timeline" });
        stages.forEach(function (stg, idx) {
          var cls = stg.state === "recorded" ? "done" : (stg.state === "running" ? "active" : (stg.state === "skipped" ? "skipped" : "pending"));
          var role = STAGE_ROLES[stg.id];
          var agents = subs.filter(function (a) { return a.stage_id === stg.id; });
          var fc = (stg.counts && stg.counts.facts != null) ? stg.counts.facts : (stg.fact_ids || []).length;
          var tc = (stg.counts && stg.counts.tasks != null) ? stg.counts.tasks : (stg.intent_ids || []).length;
          list.appendChild(h("div", { class: "vt-item " + cls },
            h("div", { class: "vt-marker", text: "0" + (idx + 1) }),
            h("div", { class: "vt-card" },
              h("div", { class: "vt-head" },
                h("span", { class: "vt-title", text: stg.title || stg.id }),
                pill(statusText(stg.state || "not_recorded"), cls === "done" ? "ok" : (cls === "active" ? "info" : ""))
              ),
              h("div", { class: "vt-meta" },
                h("span", { text: "事实 " + fc }),
                h("span", { text: "任务 " + tc }),
                role ? h("span", { text: "负责角色：" + role }) : null,
                agents.length ? h("span", { text: "参与代理 " + agents.length }) : null
              )
            )
          ));
        });
        box.appendChild(list);
        return box;
      }

      async function renderGraph() {
        destroyRuntime();
        var proj = findProject(state.projectId);
        if (!proj) {
          host.replaceChildren(h("div", { class: "panel state-panel" }, h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "还没有可查看的项目" }),
            h("div", { class: "state-desc", text: "创建项目并完成一次审计后，这里会显示纵向阶段时间线与可选径向图谱。" }),
            h("div", { class: "state-actions" }, h("button", { type: "button", class: "btn primary", text: "＋ 新建项目", onclick: function () { openProjectModal(null); } }))
          )));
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
          return [r.run_id, U.fmtShortTime(r.created_at) + " · " + statusText(r.status)];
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
          statusHost.replaceChildren(pill(statusText(st || "—"), statusCls(st)));
          stopBtn.hidden = !(st === "running" || st === "in_progress");
        }
        if (curRun) paintStatus(curRun.status);

        var btnTimeline = h("button", {
          type: "button", class: "chip " + (state.graphView === "timeline" ? "active" : ""), text: "阶段时间线",
          onclick: function () { state.graphView = "timeline"; renderGraph(); },
        });
        var btnRadial = h("button", {
          type: "button", class: "chip " + (state.graphView === "radial" ? "active" : ""), text: "径向图谱（可选）",
          onclick: function () { state.graphView = "radial"; renderGraph(); },
        });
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
            state.runId ? h("a", { class: "btn small", href: "#/runs/" + enc(state.runId) + "?tab=findings", text: "候选发现" }) : null
          ),
          h("div", { class: "filters", style: "margin-top:8px" },
            h("div", { class: "chips" }, btnTimeline, btnRadial),
            h("span", { class: "sub", text: state.graphView === "radial" ? "缩放：滚轮 / ± 按钮 · 图例在左上 · 点击节点查看详情" : "默认纵向阶段时间线；径向图谱仅作为可选视图" }),
            h("span", { class: "spacer" }),
            h("span", { class: "sub", text: "目标：" + (proj.goal || "—") })
          )
        ));
        host.replaceChildren(toolbar);

        if (!state.runId || !curRun) {
          host.appendChild(h("div", { class: "panel state-panel" }, h("div", { class: "state-box" },
            h("div", { class: "state-title", text: "该项目还没有运行记录" }),
            h("div", { class: "state-desc", text: "发起第一次审计后，这里会按八个阶段逐步展示进展。" }),
            h("div", { class: "state-actions" },
              !proj.virtual && proj.status !== "archived" ? h("button", { type: "button", class: "btn primary", text: "发起第一次审计", onclick: function () { openRunModal(proj.id); } }) : null
            )
          )));
          return;
        }
        if (state.graphView === "timeline") {
          var timelineHost = h("div", { class: "panel" },
            h("div", { class: "panel-h" }, h("span", { text: "阶段时间线" }), h("span", { class: "sub", text: "按八阶段展示事实、任务与负责角色" })),
            h("div", { class: "panel-b" }, h("div", { class: "empty", text: "加载阶段过程…" }))
          );
          host.appendChild(timelineHost);
          try {
            var proc = await api("/api/runs/" + enc(state.runId) + "/process");
            paintStatus((proc.auditProcess || {}).run_status);
            timelineHost.querySelector(".panel-b").replaceChildren(timelineView(proc));
          } catch (err) {
            timelineHost.querySelector(".panel-b").replaceChildren(h("div", { class: "form-err", text: "读取阶段过程失败：" + ((err && err.message) || err) }));
          }
          return;
        }
        var mountHost = h("div");
        host.appendChild(h("div", { class: "panel" },
          h("div", { class: "panel-h" },
            h("span", { text: "径向过程图谱（可选视图）" }),
            h("span", { class: "sub", text: "按事件账本渐进展开八阶段；点击节点查看证据抽屉；支持缩放与回放" })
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
        state.lastSig = JSON.stringify(state.projects);
        if (state.tab === "graph") {
          await renderGraph();
        } else {
          renderProjects();
          state.timer = setInterval(async function () {
            if (document.hidden) return;
            try {
              await loadProjects();
              var sig = JSON.stringify(state.projects);
              if (sig === state.lastSig) return; // data unchanged -> keep DOM/selection stable
              state.lastSig = sig;
              if (state.tab === "projects") renderProjects();
            } catch (e) { /* keep last render */ }
          }, 4500);
        }
        var realCount = state.projects.filter(function (p) { return !p.virtual; }).length;
        var cur = findProject(state.projectId);
        ctx.setMeta("项目 " + realCount + (cur ? " · 当前 " + (cur.virtual ? "收集箱" : (cur.title || cur.id)) : " · 未选择项目"));
        if (state.autoNew) {
          state.autoNew = false;
          openProjectModal(null);
        }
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
