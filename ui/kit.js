"use strict";
// Small MCP Apps client (spec 2026-01-26). Data from the server is only ever
// inserted as text: there is no innerHTML in any view.
const app = document.getElementById("app");
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "onclick") el.addEventListener("click", value);
    else if (key === "class") el.className = value;
    else if (key === "style") for (const [k, v] of Object.entries(value)) el.style.setProperty(k, v);
    else el.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child !== undefined && child !== null && child !== false) el.append(child);
  }
  return el;
}
const show = (...nodes) => app.replaceChildren(...nodes);
const host = { locale: undefined, timeZone: undefined, canOpenLinks: false };
const bridge = (() => {
  const waiting = new Map();
  let next = 1;
  const post = (message) => window.parent.postMessage({ jsonrpc: "2.0", ...message }, "*");
  return {
    waiting,
    reply: (id) => post({ id, result: {} }),
    notify: (method, params) => post({ method, params }),
    request: (method, params) =>
      new Promise((resolve, reject) => {
        const id = next++;
        waiting.set(id, { resolve, reject });
        post({ id, method, params });
      }),
  };
})();
function useContext(context) {
  if (!context) return;
  if (context.theme) document.documentElement.dataset.theme = context.theme;
  for (const [name, value] of Object.entries(context.styles?.variables || {})) {
    if (name.startsWith("--") && typeof value === "string") document.documentElement.style.setProperty(name, value);
  }
  if (context.locale) try { new Intl.DateTimeFormat(context.locale); host.locale = context.locale; } catch { /* unknown locale */ }
  if (context.timeZone) try { new Intl.DateTimeFormat("en", { timeZone: context.timeZone }); host.timeZone = context.timeZone; } catch { /* unknown zone */ }
}
/** The https address of `text` when it is one, without user name or password. */
function webLink(text) {
  try {
    const url = new URL(text);
    return url.protocol === "https:" && !url.username && !url.password ? url : null;
  } catch { return null; }
}
const openLink = (url) => bridge.request("ui/open-link", { url: url.href }).catch(() => {});
function start({ name, input, result, redraw }) {
  document.documentElement.dataset.theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  show(h("div", { role: "status", "aria-label": "Loading" }, [60, 90, 75].map((w) => h("div", { class: "wait", style: { width: w + "%" } }))));
  const fail = (text) => show(h("p", { class: "note", role: "alert" }, text));
  window.addEventListener("message", (event) => {
    if (event.source !== window.parent) return;
    const m = event.data;
    if (!m || m.jsonrpc !== "2.0") return;
    if (m.method === undefined) {
      const pending = bridge.waiting.get(m.id);
      bridge.waiting.delete(m.id);
      if (pending) m.error ? pending.reject(m.error) : pending.resolve(m.result);
      return;
    }
    const params = m.params || {};
    if (m.method === "ui/notifications/tool-input") input?.(params.arguments || {});
    else if (m.method === "ui/notifications/tool-result") {
      const text = (params.content || []).find((c) => c.type === "text")?.text;
      if (params.isError) return fail(text || "The server could not answer this request.");
      let data = params.structuredContent;
      if (!data) try { data = JSON.parse(text); } catch { /* not JSON */ }
      data ? result(data) : fail("There is nothing to show for this answer.");
    } else if (m.method === "ui/notifications/tool-cancelled") fail("This request was cancelled.");
    else if (m.method === "ui/notifications/host-context-changed") { useContext(params); redraw?.(); }
    else if (m.id !== undefined) bridge.reply(m.id);
  });
  bridge.request("ui/initialize", {
    protocolVersion: "2026-01-26",
    appInfo: { name, version: "1" },
    appCapabilities: { availableDisplayModes: ["inline", "fullscreen"] },
  }).then((answer) => {
    host.canOpenLinks = Boolean(answer?.hostCapabilities?.openLinks);
    useContext(answer?.hostContext);
    bridge.notify("ui/notifications/initialized", {});
    let height = 0;
    new ResizeObserver(() => {
      const now = Math.ceil(app.getBoundingClientRect().height);
      if (now !== height) bridge.notify("ui/notifications/size-changed", { width: Math.ceil(document.documentElement.clientWidth), height: (height = now) });
    }).observe(app);
  }, () => fail("This view could not be started."));
}
