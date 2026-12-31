/* Cairn Graph Agent console shell: hash router, sidebar collapse, global search, auth-aware fetch. */
(function () {
  "use strict";

  var Views = {};
  var state = { status: null, route: null };
  var currentCleanup = null;

  function h(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = String(v);
        else if (k.indexOf("on") === 0 && typeof v === "function") node.addEventListener(k.slice(2), v);
        else if (v === true) node.setAttribute(k, "");
        else node.setAttribute(k, String(v));
      });
    }
    for (var i = 2; i < arguments.length; i++) {
      var child = arguments[i];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        child.forEach(function (c) {
          if (c !== null && c !== undefined && c !== false) {
            node.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
          }
        });
      } else {
        node.appendChild(typeof child === "string" || typeof child === "number" ? document.createTextNode(String(child)) : child);
      }
    }
    return node;
  }

  var toastTimer = null;
  function toast(msg) {
    var t = document.getElementById("toast");
    if (!t) return;
    t.textContent = String(msg);
    t.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 2600);
  }

  async function api(path, opts) {
    opts = opts || {};
    var init = { method: opts.method || "GET", credentials: "same-origin", headers: Object.assign({}, opts.headers || {}) };
    if (opts.body !== undefined) {
      init.body = JSON.stringify(opts.body);
      init.headers["Content-Type"] = "application/json";
    }
    var resp;
    try {
      resp = await fetch(path, init);
    } catch (err) {
      var netErr = new Error("无法连接本机服务");
      netErr.status = 0;
      throw netErr;
    }
    var text = await resp.text();
    var data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (e) { data = { detail: text }; }
    }
    if (!resp.ok) {
      var err = new Error((data && data.detail) || ("HTTP " + resp.status));
      err.status = resp.status;
      err.data = data;
      if (resp.status === 401 && path.indexOf("/api/auth/") !== 0 && state.status && state.status.enabled) {
        state.status = Object.assign({}, state.status, { authenticated: false });
        renderChrome();
        if (location.hash !== "#/login") location.hash = "#/login";
      }
      throw err;
    }
    return data;
  }

  async function refreshStatus() {
    try {
      var r = await api("/api/auth/status");
      state.status = (r && r.auth) || { enabled: false, initialized: true, authenticated: true };
    } catch (e) {
      if (!state.status) state.status = { enabled: false, initialized: true, authenticated: true };
    }
    renderChrome();
    return state.status;
  }

  function setUserTexts(st) {
    var chip = document.getElementById("authChip");
    var btn = document.getElementById("logoutBtn");
    var userName = document.getElementById("userName");
    var userSub = document.getElementById("userSub");
    var topName = document.getElementById("topName");
    if (!chip) return;
    if (!st.enabled) {
      chip.textContent = "权限：本机免认证";
      if (userName) userName.textContent = "本机用户";
      if (userSub) userSub.textContent = "127.0.0.1 回环";
      if (topName) topName.textContent = "本机";
    } else if (!st.initialized) {
      chip.textContent = "权限：待初始化";
      if (userName) userName.textContent = "未初始化";
      if (userSub) userSub.textContent = "需 setup token";
      if (topName) topName.textContent = "初始化";
    } else if (st.authenticated) {
      chip.textContent = "权限：admin · 已登录";
      if (userName) userName.textContent = "admin";
      if (userSub) userSub.textContent = "单管理员会话";
      if (topName) topName.textContent = "admin";
    } else {
      chip.textContent = "权限：未登录";
      if (userName) userName.textContent = "未登录";
      if (userSub) userSub.textContent = "请先登录";
      if (topName) topName.textContent = "登录";
    }
    if (btn) btn.hidden = !(st.enabled && st.authenticated);
  }

  function renderChrome() {
    setUserTexts(state.status || {});
  }

  function setMeta(text) {
    var m = document.getElementById("topMeta");
    if (m) { m.textContent = text || ""; m.title = text || ""; }
  }

  function navigate(hash) {
    if (location.hash === hash) router();
    else location.hash = hash;
  }

  function parseRoute() {
    var raw = location.hash.replace(/^#/, "") || "/runs";
    if (raw.charAt(0) !== "/") raw = "/" + raw;
    var qIdx = raw.indexOf("?");
    var pathPart = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
    var queryPart = qIdx >= 0 ? raw.slice(qIdx + 1) : "";
    var parts = pathPart.split("/").filter(Boolean);
    return { raw: raw, path: pathPart, parts: parts, query: new URLSearchParams(queryPart) };
  }

  function navKeyFor(resolved) {
    if (resolved.view === "overview" || resolved.view === "run") return "overview";
    if (resolved.view === "workbench") return "workbench";
    if (resolved.view === "graph") return "graph";
    if (resolved.view === "compare") return "compare";
    if (resolved.view === "tools") return "tools";
    if (resolved.view === "skills") return "skills";
    if (resolved.view === "extensions") return "extensions";
    if (resolved.view === "findings") return "findings";
    if (resolved.view === "settings") {
      var t = resolved.params && resolved.params.tab;
      if (t === "agents" || t === "sandbox" || t === "logs" || t === "account") return t;
      return "settings";
    }
    return "";
  }

  function highlightNav(key) {
    document.querySelectorAll("#mainNav [data-nav]").forEach(function (a) {
      a.classList.toggle("active", a.getAttribute("data-nav") === key);
    });
  }

  var drawerFocus = null;
  function closeDrawer() {
    var d = document.getElementById("drawer");
    if (d) { d.hidden = true; d.replaceChildren(); }
    if (drawerFocus && drawerFocus.focus) { try { drawerFocus.focus(); } catch (e) { /* ignore */ } }
    drawerFocus = null;
  }
  function setupDrawerA11y() {
    var d = document.getElementById("drawer");
    if (!d) return;
    d.setAttribute("role", "dialog");
    d.setAttribute("aria-modal", "true");
    var openedAt = 0;
    try {
      new MutationObserver(function () {
        if (!d.hidden) {
          openedAt = Date.now();
          if (!drawerFocus) drawerFocus = document.activeElement;
          setTimeout(function () {
            var f = d.querySelector("button, a, input, select, textarea");
            if (f && d.contains(f)) { try { f.focus(); } catch (e) { /* ignore */ } }
          }, 0);
        }
      }).observe(d, { attributes: true, attributeFilter: ["hidden"] });
    } catch (e) { /* ignore */ }
    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "Escape") return;
      if (!d.hidden) { ev.preventDefault(); closeDrawer(); }
    });
    // Capture phase: click that opens the drawer is seen before the target handler,
    // so it never immediately closes the just-opened drawer while outside clicks do close it.
    document.addEventListener("click", function (ev) {
      if (d.hidden) return;
      if (ev.target && ev.target.closest && ev.target.closest("#drawer")) return;
      closeDrawer();
    }, true);
  }

  var ctx = {
    state: state, api: api, h: h, toast: toast, navigate: navigate, setMeta: setMeta,
    refreshStatus: refreshStatus, closeDrawer: closeDrawer,
    register: function (name, view) { Views[name] = view; },
  };

  function resolveRoute(route) {
    var p = route.parts;
    var head = p[0] || "runs";
    if (head === "runs") {
      if (p[1]) {
        return { view: "run", params: { runId: decodeURIComponent(p[1]), tab: route.query.get("tab") || "overview", agent: route.query.get("agent") || "", fact: route.query.get("fact") || "" }, root: "overview" };
      }
      return { view: "overview", params: {}, root: "overview" };
    }
    if (head === "compare") {
      return { view: "compare", params: {}, root: "compare" };
    }
    if (head === "graph") {
      return { view: "graph", params: {
        project: route.query.get("project") || "",
        run: route.query.get("run") || "",
        view: route.query.get("view") === "timeline" ? "timeline" : "radial",
      }, root: "graph" };
    }
    if (head === "workbench") {
      return { view: "workbench", params: {
        tab: "projects",
        project: route.query.get("project") || "",
        run: route.query.get("run") || "",
        action: route.query.get("new") === "1" ? "new" : "",
      }, root: "workbench" };
    }
    if (head === "findings") {
      return { view: "findings", params: { runId: p[1] ? decodeURIComponent(p[1]) : null, project: route.query.get("project") || "", q: route.query.get("q") || "", fact: route.query.get("fact") || "" }, root: "findings" };
    }
    if (head === "settings") {
      if (p[1] === "tools") return { view: "tools", params: {}, root: "tools" };
      if (p[1] === "skills") return { view: "skills", params: {}, root: "skills" };
      if (p[1] === "extensions") return { view: "extensions", params: {}, root: "extensions" };
      return { view: "settings", params: { tab: p[1] || "providers" }, root: "settings" };
    }
    if (head === "login") {
      return { view: "login", params: { next: route.query.get("next") || "#/runs" }, root: "" };
    }
    return null;
  }

  async function router() {
    if (!state.status) await refreshStatus();
    var route = parseRoute();
    var st = state.status || {};
    var p0 = route.parts[0] || "runs";
    if (st.enabled && !st.initialized && p0 !== "login") { location.hash = "#/login"; return; }
    if (st.enabled && st.initialized && !st.authenticated && p0 !== "login") {
      location.hash = "#/login?next=" + encodeURIComponent(route.raw);
      return;
    }
    if (p0 === "login" && st.enabled && st.authenticated) { location.hash = "#/runs"; return; }

    var resolved = resolveRoute(route);
    if (!resolved) { location.hash = "#/runs"; return; }
    var view = Views[resolved.view];
    var root = document.getElementById("viewRoot");
    if (!root) return;
    if (!view) {
      // A missing view module must never leave a blank page or the previous page behind.
      root.replaceChildren(
        h("div", { class: "panel error-panel" },
          h("div", { class: "panel-b" },
            h("h3", { text: "页面模块未加载" }),
            h("p", { text: "视图「" + resolved.view + "」的脚本没有加载成功：服务进程可能仍是改动前的旧进程，或浏览器缓存了旧静态文件。请重启控制台服务后强制刷新页面。" })
          )
        )
      );
      return;
    }
    if (currentCleanup) {
      try { currentCleanup(); } catch (e) { /* ignore */ }
      currentCleanup = null;
    }
    closeDrawer();
    root.replaceChildren();
    // Paint a loading state synchronously: the previous page must never linger and a
    // direct load of a deep link must never show an empty shell.
    var loadingBox = h("div", { class: "panel" },
      h("div", { class: "state-box" },
        h("div", { class: "state-title", text: "正在加载…" }),
        h("div", { class: "state-desc", text: "正在读取该页面的数据。" })
      )
    );
    root.appendChild(loadingBox);
    var title = typeof view.title === "function" ? view.title(resolved.params) : (view.title || resolved.view);
    var crumb = document.getElementById("crumbTitle");
    if (crumb) crumb.textContent = title;
    document.title = "Cairn · " + title;
    setMeta("");
    highlightNav(navKeyFor(resolved));
    state.route = route;
    document.body.classList.remove("sidebar-open");
    root.scrollTop = 0;
    try {
      var cleanup = await view.render(root, resolved.params, ctx);
      currentCleanup = typeof cleanup === "function" ? cleanup : null;
    } catch (err) {
      if (err && err.status === 401) return;
      root.replaceChildren(
        h("div", { class: "panel error-panel" },
          h("div", { class: "panel-b" },
            h("h3", { text: "加载失败" }),
            h("p", { text: (err && err.message) ? err.message : String(err) })
          )
        )
      );
    }
  }

  function applySidebarPref() {
    try {
      if (localStorage.getItem("agentloop_sidebar_collapsed") === "1") document.body.classList.add("sidebar-collapsed");
    } catch (e) { /* ignore */ }
  }

  function setNavBadge(key, text, cls) {
    var link = document.querySelector('#mainNav [data-nav="' + key + '"]');
    if (!link) return;
    var badge = link.querySelector(".nav-badge");
    if (!text) { if (badge) badge.remove(); return; }
    if (!badge) {
      badge = document.createElement("span");
      badge.className = "nav-badge";
      link.appendChild(badge);
    }
    badge.textContent = text;
    badge.className = "nav-badge" + (cls ? " " + cls : "");
  }

  function setGroupBadge(items) {
    var btn = document.querySelector('[data-toggle-group="engine"]');
    if (!btn) return;
    var old = btn.querySelector(".nav-group-badge");
    if (old) old.remove();
    if (!items || !items.length) return;
    var b = document.createElement("span");
    b.className = "nav-group-badge " + (items.some(function (x) { return x.cls === "bad"; }) ? "bad" : "warn");
    b.textContent = items.length === 1 ? items[0].text : items.length + " 项";
    b.title = items.map(function (x) { return x.text; }).join("；");
    btn.appendChild(b);
  }

  async function refreshNavBadges() {
    var issues = [];
    try {
      var sb = null;
      try { sb = JSON.parse(sessionStorage.getItem("agentloop_sandbox_health") || "null"); } catch (e) { sb = null; }
      if (!sb) { setNavBadge("sandbox", "未体检", ""); issues.push({ text: "沙箱未体检", cls: "warn" }); }
      else if (sb.ready) setNavBadge("sandbox", "就绪", "ok");
      else { setNavBadge("sandbox", "不可用", "bad"); issues.push({ text: "沙箱不可用", cls: "bad" }); }
    } catch (e) { /* ignore */ }
    try {
      var health = await api("/api/providers/health");
      var cfg = await api("/api/config");
      var base = (cfg && cfg.openai_base_url) || "";
      var local = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/.test(base);
      var keyOk = cfg && (cfg.openai_env_key_present || local);
      if (!health || !health.reachable) { setNavBadge("settings", "未连通", "bad"); issues.push({ text: "模型网关未连通", cls: "bad" }); }
      else if (!keyOk) { setNavBadge("settings", "未配置", "warn"); issues.push({ text: "模型未配置", cls: "warn" }); }
      else setNavBadge("settings", "", "");
    } catch (e) {
      setNavBadge("settings", "未连通", "bad");
      issues.push({ text: "模型网关未连通", cls: "bad" });
    }
    setGroupBadge(issues);
  }
  window.AgentloopBadges = { refresh: refreshNavBadges, set: setNavBadge };

  function applyNavGroups() {
    try {
      if (localStorage.getItem("agentloop_nav_engine_open") === "1") document.body.classList.add("nav-engine-open");
    } catch (e) { /* ignore */ }
    document.querySelectorAll("[data-toggle-group=\"engine\"]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var open = !document.body.classList.contains("nav-engine-open");
        document.body.classList.toggle("nav-engine-open", open);
        try { localStorage.setItem("agentloop_nav_engine_open", open ? "1" : "0"); } catch (e) { /* ignore */ }
        document.querySelectorAll("[data-toggle-group=\"engine\"]").forEach(function (b) {
          b.setAttribute("aria-expanded", open ? "true" : "false");
          var c = b.querySelector(".nav-caret"); if (c) c.textContent = open ? "▾" : "▸";
        });
      });
    });
    // initial aria state
    var isOpen = document.body.classList.contains("nav-engine-open");
    document.querySelectorAll("[data-toggle-group=\"engine\"]").forEach(function (b) { b.setAttribute("aria-expanded", isOpen ? "true" : "false"); });
  }

  async function start() {
    applySidebarPref();
    applyNavGroups();
    setupDrawerA11y();
    refreshNavBadges().catch(function () { /* non-blocking status badges */ });
    var menuBtn = document.getElementById("menuBtn");
    if (menuBtn) menuBtn.addEventListener("click", function () { document.body.classList.toggle("sidebar-open"); });
    var collapseBtn = document.getElementById("collapseBtn");
    if (collapseBtn) collapseBtn.addEventListener("click", function () {
      var collapsed = document.body.classList.toggle("sidebar-collapsed");
      try { localStorage.setItem("agentloop_sidebar_collapsed", collapsed ? "1" : "0"); } catch (e) { /* ignore */ }
    });
    var refreshBtn = document.getElementById("refreshBtn");
    if (refreshBtn) refreshBtn.addEventListener("click", function () {
      window.dispatchEvent(new CustomEvent("agentloop:refresh"));
    });
    var logout = document.getElementById("logoutBtn");
    if (logout) {
      logout.addEventListener("click", async function () {
        try { await api("/api/auth/logout", { method: "POST", body: {} }); } catch (e) { /* ignore */ }
        await refreshStatus();
        location.hash = "#/login";
      });
    }
    await refreshStatus();
    await router();
    window.addEventListener("hashchange", router);
    setInterval(function () { if (state.status && state.status.enabled) refreshStatus(); }, 30000);
  }

  window.AgentloopViews = Views;
  window.AgentloopApp = {
    start: start, register: function (name, view) { Views[name] = view; return view; },
    api: api, h: h, state: state, toast: toast, ctx: ctx,
  };
})();
