/* Login / first-run setup view. */
(function () {
  "use strict";
  var A = window.AgentloopApp;
  var h = A.h, api = A.api, ctx = A.ctx;

  A.register("login", {
    title: "登录",
    render: async function (root, params) {
      var st = await ctx.refreshStatus();
      ctx.setMeta(st.enabled ? (st.initialized ? "单管理员访问" : "首次初始化") : "未启用认证");

      if (!st.enabled) {
        root.replaceChildren(h("div", { class: "auth-wrap" }, h("div", { class: "panel auth-card" },
          h("div", { class: "panel-b" },
            h("div", { class: "auth-brand" }, h("span", { class: "brand-mark", "aria-hidden": "true" }), h("span", { class: "auth-brandname", text: "CAIRN" })),
            h("h3", { text: "认证未启用" }),
            h("p", { class: "lead", text: "当前服务未开启登录（默认仅绑定 127.0.0.1）。启动时加 --auth 或设置 AGENTLOOP_AUTH=1 可启用单管理员登录。" }),
            h("a", { class: "btn primary", href: "#/runs", text: "进入控制台" })
          )
        )));
        return;
      }

      var setupMode = !st.initialized;
      var errEl = h("div", { class: "form-err", text: "" });
      var fields = [];

      function field(label, id, type, placeholder) {
        var input = h("input", { id: id, type: type, autocomplete: "off", placeholder: placeholder || "" });
        fields.push({ id: id, input: input });
        return h("div", { class: "field" }, h("label", { for: id, text: label }), input);
      }

      var body = [];
      if (setupMode) {
        body.push(h("h3", { text: "初始化管理员密码" }));
        body.push(h("p", { class: "lead", text: "首次启用认证需要一次性 setup token（见服务端 stderr 输出的首行，或 runs_root/_auth/setup-token.txt）。" }));
        body.push(field("Setup Token", "authToken", "text", "粘贴一次性 token"));
        body.push(field("设置密码（8-72 字节）", "authPass", "password", "至少 8 位"));
        body.push(field("确认密码", "authPass2", "password", "再输一次"));
      } else {
        body.push(h("h3", { text: "登录控制台" }));
        body.push(h("p", { class: "lead", text: "单管理员（admin）登录。会话通过 HttpOnly Cookie 持有，7 天有效。" }));
        body.push(field("密码", "authPass", "password", "管理员密码"));
      }
      body.push(errEl);
      var submitBtn = h("button", { type: "submit", class: "btn primary", text: setupMode ? "初始化并登录" : "登录" });
      body.push(h("div", { class: "filters" }, submitBtn));

      var form = h("form", {
        onsubmit: async function (ev) {
          ev.preventDefault();
          errEl.textContent = "";
          submitBtn.disabled = true;
          try {
            var val = {};
            fields.forEach(function (f) { val[f.id] = f.input.value; });
            if (setupMode) {
              if (val.authPass !== val.authPass2) { errEl.textContent = "两次密码不一致"; return; }
              await api("/api/auth/init", { method: "POST", body: { token: val.authToken.trim(), password: val.authPass } });
            }
            await api("/api/auth/login", { method: "POST", body: { password: val.authPass } });
            var after = await ctx.refreshStatus();
            if (!after.authenticated) { errEl.textContent = "登录状态未生效，请重试"; return; }
            A.toast("已登录");
            A.navigate(params && params.next ? params.next : "#/runs");
          } catch (err) {
            errEl.textContent = (err && err.message) || "操作失败";
          } finally {
            submitBtn.disabled = false;
          }
        },
      }, body);

      root.replaceChildren(h("div", { class: "auth-wrap" }, h("div", { class: "panel auth-card" }, h("div", { class: "panel-b" },
        h("div", { class: "auth-brand" }, h("span", { class: "brand-mark", "aria-hidden": "true" }), h("span", { class: "auth-brandname", text: "CAIRN" })),
        form
      ))));
    },
  });
})();
