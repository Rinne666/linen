/* Runs overview: audit projects only. Each project card carries its latest run summary. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;
  var U = window.AgentloopUI;

  function pill(text, cls) { return h("span", { class: "pill " + (cls || ""), text: text }); }
  function enc(s) { return encodeURIComponent(String(s)); }

  var modalEl = null;
  function closeModal() {
    if (modalEl && modalEl.parentNode) modalEl.parentNode.removeChild(modalEl);
    modalEl = null;
  }
  function openModal(opts) {
    closeModal();
    var backdrop = h("div", { class: "modal-backdrop", role: "dialog", "aria-modal": "true", "aria-label": opts.title || "对话框" });
    var modal = h("div", { class: "modal" },
      h("div", { class: "modal-h" },
        h("h3", { text: opts.title || "" }),
        h("span", { class: "spacer" }),
        h("button", { type: "button", class: "icon-btn", "aria-label": "关闭", text: "×", onclick: closeModal })
      ),
      h("div", { class: "modal-b" }, opts.body || []),
      opts.footer ? h("div", { class: "modal-f" }, opts.footer) : null
    );
    backdrop.appendChild(modal);
    backdrop.addEventListener("click", function (ev) { if (ev.target === backdrop) closeModal(); });
    document.body.appendChild(backdrop);
    modalEl = backdrop;
    return modal;
  }

  A.register("overview", {
    title: "运行总览",
    render: async function (root) {
      var state = { projects: [] };

      var pageHead = h("div", { class: "page-head" });
      var host = h("div");
      root.replaceChildren(pageHead, host);
      pageHead.replaceChildren(h("div", { class: "titles" }, h("h2", { text: "运行总览" })));
      host.replaceChildren(h("div", { class: "panel" }, h("div", { class: "state-box" },
        h("div", { class: "state-title", text: "正在读取审计项目…" }),
        h("div", { class: "state-desc", text: "正在按项目汇总最近一次运行。" })
      )));

      function realProjects() {
        return state.projects.filter(function (p) { return !p.virtual; });
      }
      function collection() {
        return state.projects.filter(function (p) { return p.virtual; })[0] || null;
      }

      function onboardingPanel() {
        var steps = [
          { n: "01", title: "新建项目", desc: "填写项目名称，选择本地源码目录或 GitHub 仓库。", btn: h("a", { class: "btn primary small", href: "#/workbench?new=1", text: "新建项目" }) },
          { n: "02", title: "设置审计目标", desc: "在项目表单里写清审计目标，并确认模型与最大深度。", btn: null },
          { n: "03", title: "发起审计", desc: "保存项目后点击「发起审计」，过程与结论都会归档到该项目。", btn: null },
        ];
        return h("div", { class: "panel onboarding-panel" },
          h("div", { class: "panel-b" },
            h("div", { class: "onboarding-h" },
              h("div", {},
                h("h3", { text: "三步发起第一次审计" }),
                h("div", { class: "sub", text: "还没有审计项目；先建项目、定目标，再发起第一次审计。" })
              )
            ),
            h("div", { class: "onboarding-steps" }, steps.map(function (s) {
              return h("div", { class: "onboarding-step" },
                h("div", { class: "ob-num", text: s.n }),
                h("div", { class: "ob-body" },
                  h("div", { class: "ob-title", text: s.title }),
                  h("div", { class: "ob-desc", text: s.desc }),
                  s.btn
                )
              );
            }))
          )
        );
      }

      // One project card = one place for the counts of its latest run.
      function projectCard(p) {
        var latest = p.stats_latest || {};
        var status = p.last_run_status || "";
        var when = p.last_run_created_at ? U.fmtShortTime(p.last_run_created_at) : "暂无运行";
        var href = "#/workbench?project=" + enc(p.id);
        var graphHref = "#/graph?project=" + enc(p.id) + (p.last_run_id ? "&run=" + enc(p.last_run_id) : "");
        var counts = h("div", { class: "project-counts" },
          h("span", { class: "count-chip", title: "最近一次运行的候选总数", text: "候选 " + U.candidateCount(latest) }),
          h("span", { class: "count-chip", title: "最近一次运行已确认（双门静态通过）", text: "已确认 " + U.confirmedCount(latest) }),
          h("span", { class: "count-chip", title: "最近一次运行的高危/严重候选", text: "高危 " + U.highCount(latest) })
        );
        var actions = h("div", { class: "project-actions" },
          h("a", { class: "btn small primary", href: href, text: "打开项目", onclick: function (ev) { ev.stopPropagation(); } }),
          p.last_run_id ? h("a", { class: "btn small", href: graphHref, text: "查看过程图谱 →", onclick: function (ev) { ev.stopPropagation(); } }) : null
        );
        return h("div", {
          class: "panel project-card select-card",
          onclick: function () { A.navigate(href); },
        },
          h("div", { class: "panel-b" },
            h("div", { class: "project-card-h" },
              h("div", { style: "min-width:0" },
                h("a", { class: "project-title", href: href, title: p.title || p.id, text: p.title || p.id }),
                h("div", { class: "project-sub", title: p.target_dir || "", text: U.basename(p.target_dir) || "未设置目标目录" })
              ),
              h("div", { class: "chips-row", style: "display:flex;gap:5px;flex-wrap:wrap" },
                p.status === "archived" ? pill("已归档", "") : null,
                status ? pill(U.statusText(status), U.statusCls(status)) : null
              )
            ),
            h("div", { class: "project-goal", title: p.goal || "", text: p.goal || "(未设置审计目标)" }),
            h("div", { class: "project-last-run" },
              h("span", { class: "sub", text: "最近运行" }),
              h("span", { class: "mono", text: when }),
              h("span", { class: "sub", text: "· " + (p.run_count || 0) + " 次运行" })
            ),
            counts,
            actions
          )
        );
      }

      function collectionCard(vp) {
        var runs = vp.runs || [];
        var actions = h("div", { class: "project-actions" },
          h("button", {
            type: "button", class: "btn small primary", text: "归入项目",
            onclick: function (ev) { ev.stopPropagation(); openAssignModal(vp); },
          }),
          h("a", { class: "btn small", href: "#/workbench", text: "打开工作台", onclick: function (ev) { ev.stopPropagation(); } })
        );
        return h("div", { class: "panel project-card select-card" },
          h("div", { class: "panel-b" },
            h("div", { class: "project-card-h" },
              h("div", { style: "min-width:0" },
                h("div", { class: "project-title", text: "未分组运行" }),
                h("div", { class: "project-sub", text: "尚未归属到任何审计项目" })
              )
            ),
            h("div", { class: "project-last-run" },
              h("span", { class: "sub", text: runs.length + " 次运行待归档" })
            ),
            actions
          )
        );
      }

      function openAssignModal(vp) {
        var runs = vp.runs || [];
        if (!runs.length) { A.toast("没有可归入的运行"); return; }
        var projects = realProjects();
        if (!projects.length) { A.toast("请先创建一个项目"); return; }
        var sel = h("select", { "aria-label": "选择目标项目" });
        projects.forEach(function (p) {
          sel.appendChild(h("option", { value: p.id, text: p.title || p.id }));
        });
        var errEl = h("div", { class: "form-err", text: "" });
        var saveBtn = h("button", {
          type: "button", class: "btn primary", text: "归入",
          onclick: async function () {
            errEl.textContent = "";
            saveBtn.disabled = true;
            try {
              for (var i = 0; i < runs.length; i++) {
                await api("/api/runs/" + enc(runs[i].run_id) + "/assign", { method: "POST", body: { project_id: sel.value } });
              }
              closeModal();
              A.toast("已归入 " + runs.length + " 次运行");
              await load(true);
            } catch (err) {
              errEl.textContent = (err && err.message) || "归入失败";
              saveBtn.disabled = false;
            }
          },
        });
        openModal({
          title: "把未分组运行归入项目",
          body: [
            h("div", { class: "field" }, h("label", { text: "目标项目" }), sel),
            h("div", { class: "sub", text: "共 " + runs.length + " 次运行将改归属到所选项目。" }),
            errEl,
          ],
          footer: [h("button", { type: "button", class: "btn", text: "取消", onclick: closeModal }), saveBtn],
        });
      }

      function render() {
        var projects = state.projects || [];
        var real = realProjects();
        var vp = collection();
        pageHead.replaceChildren(
          h("div", { class: "titles" }, h("h2", { text: "运行总览" })),
          h("div", { class: "page-actions" },
            real.length
              ? h("a", { class: "btn primary", href: "#/workbench", text: "＋ 发起审计" })
              : h("a", { class: "btn primary", href: "#/workbench?new=1", text: "＋ 新建项目" })
          )
        );
        var children = [];
        if (!real.length) {
          children.push(onboardingPanel());
        } else {
          children.push(h("div", { class: "project-grid" }, real.map(projectCard)));
        }
        if (vp) children.push(h("div", { class: "project-grid", style: "margin-top:14px" }, collectionCard(vp)));
        host.replaceChildren.apply(host, children);
      }

      var lastSig = "";
      async function load(force) {
        var res = await api("/api/projects");
        var projects = res.projects || [];
        var sig = JSON.stringify(projects.map(function (p) {
          return [p.id, p.status, p.last_run_id, p.last_run_status, p.last_run_created_at, p.stats_latest, p.run_count];
        }));
        if (!force && sig === lastSig) return;
        lastSig = sig;
        state.projects = projects;
        render();
      }

      var onRefresh = function () { load(true).catch(function (e) { A.toast("刷新失败：" + ((e && e.message) || e)); }); };
      window.addEventListener("agentloop:refresh", onRefresh);
      await load(true);
      var timer = setInterval(function () {
        if (document.hidden) return;
        load(false).catch(function () { /* keep last render on transient poll failure */ });
      }, 4000);
      return function () {
        clearInterval(timer);
        window.removeEventListener("agentloop:refresh", onRefresh);
        closeModal();
      };
    },
  });
})();
