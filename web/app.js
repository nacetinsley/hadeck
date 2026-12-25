// ---------- small helpers
const $ = id => document.getElementById(id);
function h(tag, attrs, ...kids) {
  const [name, ...cls] = tag.split(".");
  const e = document.createElement(name || "div");
  if (cls.length) e.className = cls.join(" ");
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k in e && typeof v !== "string") e[k] = v;
    else if (k === "value") e.value = v;
    else if (v !== undefined && v !== null) e.setAttribute(k, v);
  }
  e.append(...kids.flat(3).filter(k => k !== null && k !== undefined && k !== false));
  return e;
}
function svg(tag, attrs, ...kids) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== undefined && v !== null) e.setAttribute(k, v);
  e.append(...kids.flat(3).filter(k => k !== null && k !== undefined && k !== false));
  return e;
}
class Refused extends Error { constructor(m, d) { super(m); Object.assign(this, d); } }
async function api(method, path, body) {
  let r;
  try { r = await fetch("/api/" + path, { method, headers: { "X-Hadeck": "1" }, body: body === undefined ? undefined : JSON.stringify(body) }); }
  catch { throw new Refused("The controller can't be reached. Check that hadeck is running."); }
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) { if (S) { S = null; start(); } throw new Refused("Sign in to continue", { quiet: true }); }
  if (!r.ok) throw new Refused(j.error || "The controller replied with status " + r.status, j);
  return j;
}
let toastTimer;
function toast(t) { $("toast").textContent = t; clearTimeout(toastTimer); toastTimer = setTimeout(() => $("toast").textContent = "", 4000); }
const plural = (n, one, many = one + "s") => n.toLocaleString() + " " + (n === 1 ? one : many);
const list = a => a.length < 2 ? a.join("") : a.slice(0, -1).join(", ") + " and " + a.at(-1);
const when = t => new Date(t).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const day = t => new Date(t).toLocaleDateString(undefined, { dateStyle: "medium" });
const errorNote = e => h("div.note.error", { role: "alert" }, h("p", 0, e.message), e.output && h("pre", 0, e.output));

// Runs an action behind a button, showing any failure next to it.
async function act(btn, slot, fn) {
  btn.disabled = true; slot?.replaceChildren();
  try { return await fn(); }
  catch (e) { if (e.quiet) return; if (slot) { slot.replaceChildren(errorNote(e)); slot.scrollIntoView({ block: "nearest" }); } else toast(e.message); }
  finally { btn.disabled = false; }
}
function dialog(...kids) { const d = $("dialog"); d.replaceChildren(h("div.form", 0, ...kids)); if (!d.open) d.showModal(); return d; }
const closeDialog = () => $("dialog").close();
function confirmThen(title, text, label, fn, danger = true) {
  const slot = h("div");
  dialog(h("h2", 0, title), h("p", 0, text), slot, h("div.row", 0,
    h("button" + (danger ? ".danger" : ".primary"), { onclick: e => act(e.target, slot, async () => { await fn(); closeDialog(); await refresh(); }) }, label),
    h("button", { onclick: closeDialog }, "Cancel")));
}

// ---------- form fields bound to a plain object
function input(o, k, label, a = {}) {
  const { hint, ...attrs } = a, num = attrs.type === "number";
  return h("label.field", 0, h("span", 0, label), h("input", { ...attrs, value: String(o[k] ?? ""), oninput: e => o[k] = num ? Number(e.target.value) : e.target.value }), hint && h("small.muted", 0, hint));
}
const lines = s => s.split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
const area = (o, k, label, { hint, code, ...a } = {}) => h("label.field", 0, h("span", 0, label),
  h("textarea" + (code ? ".code" : ""), { ...a, spellcheck: "false", value: Array.isArray(o[k]) ? o[k].join("\n") : o[k] || "", oninput: e => o[k] = code ? e.target.value : lines(e.target.value) }), hint && h("small.muted", 0, hint));
const check = (o, k, label, { hint, onchange } = {}) => h("label.check", 0, h("input", { type: "checkbox", checked: !!o[k], onchange: e => { o[k] = e.target.checked; onchange?.(); } }), h("span", 0, label, hint && h("small.muted", 0, h("br"), hint)));
const select = (o, k, label, opts, { hint, onchange } = {}) => h("label.field", 0, h("span", 0, label),
  h("select", { onchange: e => { o[k] = typeof o[k] === "number" ? Number(e.target.value) : e.target.value; onchange?.(); } }, opts.map(([v, t]) => h("option", { value: String(v), selected: String(o[k]) === String(v) }, t))), hint && h("small.muted", 0, hint));

// ---------- state
let S = null, view = null;
const groupName = id => S.state.groups.find(g => g.id === id)?.name || id;
async function refresh() { S = await api("GET", "state"); drawBar(); view?.update?.(); }
setInterval(() => { if (S && !document.hidden) refresh().catch(() => {}); }, 3000);

// ---------- getting in
async function start() {
  const s = await api("GET", "session").catch(e => ({ error: e }));
  if (s.error) { $("app").replaceChildren(h("main.gate", 0, errorNote(s.error), h("button", { onclick: start }, "Try again"))); return; }
  if (s.authed) { await refresh(); shell(); return route(); }
  const m = { password: "", code: "", again: "" }, slot = h("div"), fields = h("div.form");
  const go = e => { e.preventDefault(); act(e.submitter, slot, async () => {
    if (s.setup && m.password !== m.again) throw new Refused("The two passwords don't match");
    const r = await api("POST", s.setup ? "setup" : "login", m);
    if (r.needCode) {
      fields.replaceChildren(input(m, "code", "Code from your phone app", { autocomplete: "one-time-code", spellcheck: "false", required: true, hint: "Lost your phone? Enter one of your recovery codes instead." }));
      fields.querySelector("input").focus(); return;
    }
    await refresh(); shell(); route();
  }); };
  $("app").replaceChildren(h("main.gate", 0, h("img", { src: "icon.svg", alt: "" }),
    h("h1", 0, s.setup ? "Set up hadeck" : "Sign in to hadeck"),
    s.setup && h("p.muted", 0, "The setup code was printed when hadeck was installed. It's also in the controller's log and in the file setup-code in its data directory."),
    h("form.form", { onsubmit: go }, fields,
      slot, h("div", 0, h("button.primary", 0, s.setup ? "Set password" : "Sign in"))), footer()));
  fields.replaceChildren(...[
      s.setup && input(m, "code", "Setup code", { autocomplete: "off", required: true }),
      input(m, "password", s.setup ? "Choose a password" : "Password", { type: "password", required: true, minlength: s.setup ? "10" : null, autocomplete: s.setup ? "new-password" : "current-password", hint: s.setup && "At least 10 characters" }),
      s.setup && input(m, "again", "Repeat the password", { type: "password", required: true, autocomplete: "new-password" })].filter(Boolean));
  fields.querySelector("input").focus();
}
// HAProxy's trademark policy asks for this on every page that uses the name.
const footer = () => h("footer.small.muted", 0, "HAProxy\u00ae is a registered trademark of HAProxy Technologies SAS, which is not affiliated with hadeck and does not endorse it.");
const tabs = [["websites", "Websites"], ["services", "Services"], ["locations", "Locations"], ["certificates", "Certificates"], ["history", "History"], ["updates", "Updates"], ["settings", "Settings"]];
function shell() {
  $("app").replaceChildren(
    h("header", 0, h("div.bar", 0, h("a.brand", { href: "#/websites" }, h("img", { src: "icon.svg", alt: "" }), "hadeck"),
      h("nav", { id: "nav" }, tabs.map(([k, t]) => h("a", { href: "#/" + k, "data-tab": k }, t, k === "updates" && h("span.badge", { id: "badge", hidden: true }, "New")))),
      h("button.link", { onclick: async () => { await api("POST", "logout"); S = null; start(); } }, "Sign out"))),
    h("main", { id: "main" }), footer(), h("div", { id: "bar" }));
  drawBar();
}

// The bar that follows you around while something isn't live yet.
let barKey = "";
function drawBar() {
  if (!$("bar")) { barKey = ""; return; }
  $("badge").hidden = !S.latest;
  const on = Object.entries(S.groups), pend = on.filter(([, g]) => g.pending).map(([id]) => groupName(id));
  const busy = on.filter(([, g]) => g.rollout?.active), page = location.hash.startsWith("#/review");
  const key = JSON.stringify([pend, busy.map(([id, g]) => [id, g.rollout.step]), page, S.canDiscard]);
  if (key === barKey && $("bar").childNodes.length === (page || !(pend.length || busy.length) ? 0 : 1)) return;
  barKey = key;
  $("bar").replaceChildren(...(page || !(pend.length || busy.length) ? [] : [h("div.apply", 0, h("div.bar", 0,
    busy.length ? h("p", 0, "Updating " + list(busy.map(([id]) => groupName(id))) + ". ", busy[0][1].rollout.step)
      : h("p", 0, "You have changes for " + list(pend) + " that aren't live yet."),
    !busy.length && S.canDiscard && h("button", { onclick: () => confirmThen("Discard your changes?", "Websites, services, locations and settings go back to how they were last applied. Live websites aren't affected.", "Discard changes", async () => { await api("POST", "discard"); route(); }) }, "Discard changes"),
    h("a.button.primary", { href: "#/review" }, busy.length ? "Show progress" : "Review changes")))]));
}

// ---------- pages
const pages = {};
async function route() {
  if (!S || !$("main")) return;
  let [, page, arg] = location.hash.split("/"); if (!pages[page]) page = "websites";
  const tab = { website: "websites", traffic: "websites", service: "services", location: "locations", review: "" }[page] ?? page;
  for (const a of $("nav").children) a.dataset.tab === tab ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  if ($("dialog").open) closeDialog();
  view = null;
  const main = $("main");
  try { view = await pages[page](main, arg && decodeURIComponent(arg)); } catch (e) { if (!e.quiet) main.replaceChildren(errorNote(e)); }
  view?.update?.(); drawBar(); scrollTo(0, 0);
}
addEventListener("hashchange", route);
// Redraws only when the data behind it changed, so focus and scroll survive polling.
function live(el, data, draw) { let last; return () => { const k = JSON.stringify(data()); if (k !== last) { last = k; el.replaceChildren(...[draw()].flat().filter(Boolean)); } }; }

// ---- websites
function siteStatus(site) {
  if (site.status === "off") return ["idle", "Turned off", "muted"];
  if (site.status === "maintenance") return ["idle", "Showing the maintenance page", "warn"];
  if (site.kind === "redirect") return ["idle", "Redirect", "muted"];
  const all = S.health[site.id] || [], use = all.filter(x => x.status !== "off");
  if (!use.length) return ["idle", "Not live yet", "muted"];
  // Two locations can each have a server at the same private address.
  const servers = new Map();
  for (const x of use) { const k = x.server + (x.own ? "@" + x.group : ""); servers.set(k, [...servers.get(k) || [], x]); }
  const n = servers.size, down = [], some = []; let unknown = 0;
  for (const seen of servers.values()) {
    // A machine that can't say, for example because it isn't connected, has no part in this.
    const by = x => x.group + " " + x.machine, known = seen.filter(x => x.status !== "unknown"), bad = known.filter(x => x.status === "down");
    if (!known.length) unknown++;
    if (!bad.length) continue;
    // A server that only some machines can't reach isn't down.
    const all = new Set(bad.map(by)).size === new Set(known.map(by)).size, x = seen[0];
    (all ? down : some).push([x.server + (x.own && S.state.groups.length > 1 ? " at " + groupName(x.group) : ""),
      [list([...new Set(bad.map(x => x.detail).filter(Boolean))]), !all && "only from " + list([...new Set(bad.map(x => x.machine))])].filter(Boolean).join(", ")]);
  }
  if (unknown === n) return ["idle", "Status unknown", "muted"];
  const bad = [...down, ...some];
  if (!bad.length) return unknown ? ["up", n - unknown + " of " + n + " servers up, " + unknown + " unknown", "muted"] : ["up", n === 1 ? "Server up" : "All " + n + " servers up", "good"];
  let why = bad.slice(0, 3).map(w => w.filter(Boolean).join(", ")).concat(bad.length > 3 ? bad.length - 3 + " more" : []);
  if (down.length === n && new Set(down.map(w => w[1])).size === 1) why = [down[0][1]].filter(Boolean);
  const text = !down.length ? "Not reachable from every machine" : down.length < n ? down.length + " of " + n + " servers down" : n === 1 ? "Server down" : "All servers down";
  return [use.some(x => x.status === "up") ? "part" : "down", text + (why.length ? ": " + why.join("; ") : ""), "bad"];
}
const certFor = d => S.certs.some(c => !c.auto && c.domains.some(n => n === d || (n.startsWith("*.") && d.endsWith(n.slice(1)) && !d.slice(0, -n.length + 1).includes("."))));
function httpsProblem(site) {
  if (site.status === "off" || site.tls === "off") return "";
  if (site.tls === "cert") { const miss = site.domains.filter(d => !certFor(d)); return miss.length ? "No certificate covers " + list(miss) : ""; }
  const a = S.acme[site.id];
  return a?.error ? "Certificate failed" : a?.busy ? "Getting a certificate" : "";
}
// Turned off websites are left out until someone asks for them.
const noFilter = { q: "", group: "", status: "", kind: "" }, filter = { ...noFilter };
const statuses = [["", "All except turned off"], ["live", "Live"], ["maintenance", "Maintenance page"], ["problem", "With problems"], ["off", "Turned off"], ["all", "All, also turned off"]];
function siteMatches(s, f) {
  const q = f.q.trim().toLowerCase();
  return (!f.group || s.groups.includes(f.group)) && (!f.kind || s.kind === f.kind) &&
    (f.status === "all" || (f.status === "" ? s.status !== "off" : f.status === "problem" ? siteStatus(s)[2] === "bad" || !!httpsProblem(s) : s.status === f.status)) &&
    (!q || [s.name, ...s.domains, s.redirectTo, ...s.pool.servers.map(x => x.address + ":" + x.port)].join(" ").toLowerCase().includes(q));
}
pages.websites = main => {
  const box = h("div.panel");
  const pick = (k, label, options) => h("select", { "aria-label": label, onchange: e => { filter[k] = e.target.value; v.update(); } }, options.map(([value, text]) => h("option", { value, selected: filter[k] === value }, text)));
  const status = pick("status", "Status", statuses), kinds = new Set(S.state.sites.map(s => s.kind));
  main.replaceChildren(h("div.head", 0, h("h1", 0, "Websites"), h("a.button.primary", { href: "#/website/new" }, "Add website")),
    h("div.filters", 0, h("input", { type: "search", placeholder: "Search domains, names and servers", "aria-label": "Search", value: filter.q, oninput: e => { filter.q = e.target.value; v.update(); } }),
      status, (kinds.size > 1 || filter.kind) && pick("kind", "Type", [["", "All types"], ["proxy", "Sent to servers"], ["redirect", "Redirects"]]),
      S.state.groups.length > 1 && pick("group", "Location", [["", "All locations"], ...S.state.groups.map(g => [g.id, g.name])])), box);
  // Changes all the time, so it's filled in without redrawing the list.
  const counts = () => { for (const e of box.querySelectorAll("[data-traffic]")) { const [n, bad] = S.traffic[e.dataset.traffic] || []; e.textContent = n ? plural(n, "request") + " in the last hour" + (bad ? ", " + bad.toLocaleString() + " failed" : "") : ""; } };
  const draw = live(box, () => [S.state, S.health, S.acme, S.certs, filter, S.machines.length], () => {
    if (!S.state.sites.length) return h("div.empty", 0, h("h2", 0, "No websites yet"),
      h("p", 0, S.machines.length ? "Add a website to send a domain to one of your servers." : "First connect a machine running HAProxy, then add the websites it should serve."),
      S.machines.length ? h("a.button.primary", { href: "#/website/new" }, "Add website") : h("a.button.primary", { href: "#/locations" }, "Connect a machine"));
    const hit = S.state.sites.filter(s => siteMatches(s, filter)).sort((a, b) => a.domains[0].localeCompare(b.domains[0]));
    // Says so when turned off websites would have matched, so that none seems to be lost.
    const off = filter.status ? 0 : S.state.sites.filter(s => siteMatches(s, { ...filter, status: "off" })).length;
    const more = off > 0 && h("button.link", { onclick: () => { filter.status = status.value = hit.length ? "all" : "off"; v.update(); status.focus(); } }, off === 1 ? "Show it" : "Show them");
    const hidden = off > 0 && [plural(off, "turned off website") + (off === 1 ? " is" : " are") + " hidden. ", more];
    if (!hit.length) return h("div.empty", 0, h("p", 0, "No websites match."), hidden && h("p", 0, hidden),
      Object.keys(noFilter).some(k => filter[k]) && h("button", { onclick: () => { Object.assign(filter, noFilter); route(); } }, "Clear filters"));
    return [h("ul.sites", 0, hit.map(s => {
      const [lead, text, tone] = siteStatus(s), p = httpsProblem(s);
      const to = s.kind === "redirect" ? s.redirectTo : s.pool.servers.map(x => x.address + ":" + x.port).join(", ");
      return h("li", 0, h("a.site", { href: "#/website/" + s.id },
        h("div", 0, h("div.domain", 0, s.domains[0]), h("div.small.muted", 0, [s.domains.length > 1 && "and " + plural(s.domains.length - 1, "other domain"), S.state.groups.length > 1 && list(s.groups.map(groupName))].filter(Boolean).join(", at ").replace(/^(?!and)(.+)/, S.state.groups.length > 1 ? "At $1" : "$1") || s.name)),
        h("div.lead." + lead, { "aria-hidden": "true" }),
        h("div.to", 0, h("div", 0, to, s.paths?.length ? " and " + plural(s.paths.length, "path rule") : ""), h("div.small", 0, h("span." + tone, 0, text), p && h("span.bad", 0, ". " + p)), h("div.small.muted", { "data-traffic": s.id }))));
    })), hidden && h("p.hidden.small.muted", 0, hidden)];
  });
  const v = { update: () => { draw(); counts(); } };
  return v;
};

const groupsPicker = (s, onchange) => h("fieldset", 0, h("legend", 0, "Locations"), S.state.groups.map(g => h("label.check", 0, h("input", { type: "checkbox", checked: s.groups.includes(g.id), onchange: e => { s.groups = e.target.checked ? [...s.groups, g.id] : s.groups.filter(x => x !== g.id); onchange?.(); } }), g.name)));
// Where a website with failover is being served from, as the backup location's machines report it.
function failoverStatus(s, v, slot) {
  if (!v) return h("p.small.muted", 0, "Failover starts when you apply.");
  const f = s.failover, main = groupName(f.main), backup = groupName(f.backup);
  const back = label => h("div", 0, h("button", { type: "button", onclick: () => confirmThen("Point DNS at " + main + " again?", v.mainOk ? "Visitors go back to " + main + " as their DNS catches up." : main + " isn't answering right now. If it still isn't in a minute, DNS switches to " + backup + " again.", "Switch back", async () => { await api("POST", "sites/" + s.id + "/return"); toast("DNS points at " + main + " again"); }, !v.mainOk) }, label));
  return [
    !v.watching ? h("p.small.warn", 0, "No machine at " + backup + " is connected, so nobody is watching " + main + " from here. Machines that are running keep watching by themselves.")
      : v.at === "backup" ? h("div.note", 0, h("p", 0, "DNS points at " + backup + (v.since ? " since " + when(v.since) : "") + ". " + (v.ready ? main + " is working again." : v.mainOk ? main + " is answering again." : main + " isn't answering.") + (f.manual ? "" : " It switches back by itself once " + main + " has worked for 5 minutes.")), back("Switch back to " + main + " now"))
      : v.at === "main" ? h("p.small." + (v.mainOk ? "good" : "bad"), 0, v.mainOk ? "DNS points at " + main + ", and " + plural(v.watching, "machine") + " at " + backup + (v.watching === 1 ? " is" : " are") + " watching it." : main + " isn't answering the machines at " + backup + ". DNS switches after about a minute of that.")
      : !v.error && h("p.small.muted", 0, "Checking where DNS points."),
    v.error && h("div.note.error", 0, h("p", 0, "Failover can't work: " + v.error + (v.from ? " (seen from " + v.from + ")" : "")))];
}
const newServer = () => ({ address: "", port: 80, tls: false, tlsVerify: false, weight: 100, backup: false, disabled: false });
const newPool = () => ({ servers: [newServer()], balance: "roundrobin", sticky: false, healthPath: "", hostHeader: "", customLines: "" });
// tcp: for a service, where HTTPS and a usual port mean nothing.
// s is the website or service, whose locations can each have servers of their own.
function serversEditor(s0, pool, tcp) {
  const box = h("fieldset");
  const draw = () => box.replaceChildren(h("legend", 0, "Servers"), ...pool.servers.map((s, i) => {
    const port = h("input", { type: "number", min: "1", max: "65535", "aria-label": "Port", required: true, placeholder: tcp ? "Port" : null, value: String(s.port || ""), oninput: e => s.port = Number(e.target.value) });
    const places = S.state.groups.filter(g => s0.groups.includes(g.id) || g.id === s.group), choose = places.length > 1 || s.group;
    const open = s.open || s.backup || s.disabled || s.weight !== 100;
    return h("div.server" + (tcp ? ".tcp" : ""), 0,
      h("input", { placeholder: tcp ? "192.168.1.30 or db.lan" : "192.168.1.20 or nas.lan", "aria-label": "Server address", spellcheck: "false", value: s.address, required: true, oninput: e => s.address = e.target.value,
        onchange: e => { const m = e.target.value.trim().match(/^(https?:\/\/)?(\[[^\]]+\]|[^:/\s]+)(?::(\d+))?\/?$/); if (!m || !(m[1] || m[3])) return; s.address = m[2]; if (m[1]) s.tls = m[1] === "https://"; s.port = Number(m[3] || (s.tls ? 443 : 80)); draw(); } }),
      port,
      !tcp && h("label.check", 0, h("input", { type: "checkbox", checked: s.tls, onchange: e => { s.tls = e.target.checked; draw(); } }), "HTTPS"),
      h("div.row", 0, h("button.link", { type: "button", onclick: () => { s.open = !open; draw(); } }, open ? "Less" : "More"),
        pool.servers.length > 1 && h("button.link.danger", { type: "button", "aria-label": "Remove server " + (s.address || i + 1), onclick: () => { pool.servers.splice(i, 1); draw(); } }, "Remove")),
      (open || s.tls || choose) && h("div.more", 0,
        choose && h("label.row", 0, "Used by", h("select", { onchange: e => s.group = e.target.value }, [["", "Every location"], ...places.map(g => [g.id, "Only " + g.name])].map(([v, t]) => h("option", { value: v, selected: (s.group || "") === v }, t)))),
        s.tls && check(s, "tlsVerify", "Verify its certificate"),
        open && check(s, "backup", "Only use if the others are down"), open && check(s, "disabled", "Paused"),
        open && pool.servers.length > 1 && h("label.row", 0, "Weight", h("input", { type: "number", min: "1", max: "256", value: String(s.weight), oninput: e => s.weight = Number(e.target.value) }))));
  }), h("div", 0, h("button", { type: "button", onclick: () => { pool.servers.push({ ...newServer(), ...(tcp && { port: pool.servers[0]?.port }) }); draw(); box.querySelectorAll(".server > input:first-child")[pool.servers.length - 1].focus(); } }, "Add server")),
    s0.groups.length > 1 && h("p.small.muted", 0, "A server that only one location can reach, such as one with a private address, should be used by that location only. The others then neither send visitors to it nor check it."));
  draw(); return Object.assign(box, { draw });
}
function usersEditor(s) {
  const box = h("div.form");
  const draw = () => box.replaceChildren(
    h("label.check", 0, h("input", { type: "checkbox", checked: s.users.length > 0, onchange: e => { s.users = e.target.checked ? [{ name: "", password: "", hash: "" }] : []; draw(); box.querySelector(e.target.checked ? ".user > input" : "input").focus(); } }),
      h("span", 0, "Ask for a name and password", h("small.muted", 0, h("br"), "The browser asks before showing anything. Apps and devices that sign in to this website by themselves may stop working."))),
    ...(s.users.length ? [h("fieldset", 0, h("legend", 0, "Who can sign in"), ...s.users.map((u, i) => h("div.user", 0,
      h("input", { placeholder: "Name", "aria-label": "Name", autocomplete: "off", spellcheck: "false", required: true, value: u.name, oninput: e => u.name = e.target.value }),
      h("input", { placeholder: u.hash ? "Password is set. Type to change it" : "Password, at least 8 characters", "aria-label": "Password", autocomplete: "off", spellcheck: "false", minlength: "8", required: !u.hash, value: u.password || "", oninput: e => u.password = e.target.value }),
      s.users.length > 1 && h("button.link.danger", { type: "button", "aria-label": "Remove " + (u.name || "person " + (i + 1)), onclick: () => { s.users.splice(i, 1); draw(); } }, "Remove"))),
      h("div", 0, h("button", { type: "button", onclick: () => { s.users.push({ name: "", password: "", hash: "" }); draw(); [...box.querySelectorAll(".user > input:first-child")].at(-1).focus(); } }, "Add person"))),
      (s.tls === "off" || !s.redirectHttps) && h("div.note", 0, h("p", 0, s.tls === "off" ? "Without HTTPS, passwords can be read by others on the network." : "Turn on “Send HTTP visitors to HTTPS” above, or passwords can be sent without encryption."))] : []).filter(Boolean));
  draw(); return Object.assign(box, { draw });
}
function certEditor(s) {
  const box = h("div.form");
  const draw = () => { const none = s.groups.filter(g => !S.state.groups.find(x => x.id === g)?.clientCAs); box.replaceChildren(...[
    check(s, "clientCert", "Ask for a client certificate", { onchange: draw, hint: "Only browsers and devices that hold a certificate from one of the location's certificate authorities get in. Everyone else is turned away before your servers see them." }),
    s.clientCert && s.tls === "off" && h("div.note", 0, h("p", 0, "Client certificates need HTTPS. Choose a certificate for this website above.")),
    s.clientCert && none.length > 0 && h("div.note", 0, h("p", 0, "First say which certificates to accept: add the certificate authorities under “Client certificates” in the settings of ", none.map((g, i) => [i > 0 && (i === none.length - 1 ? " and " : ", "), h("a", { href: "#/location/" + g }, groupName(g))]), "."))].filter(Boolean)); };
  draw(); return Object.assign(box, { draw });
}
function limitEditor(s) {
  const box = h("div.form");
  const draw = () => box.replaceChildren(...[
    h("label.check", 0, h("input", { type: "checkbox", checked: s.limitRequests > 0, onchange: e => { [s.limitRequests, s.limitSeconds] = e.target.checked ? [100, 10] : [0, 0]; draw(); box.querySelector("input").focus(); } }),
      h("span", 0, "Limit how many requests each visitor can make", h("small.muted", 0, h("br"), "Slows down password guessing and badly behaved bots."))),
    s.limitRequests > 0 && h("div.two", 0, input(s, "limitRequests", "Requests", { type: "number", min: "1", max: "1000000", required: true }),
      input(s, "limitSeconds", "In this many seconds", { type: "number", min: "1", max: "3600", required: true })),
    s.limitRequests > 0 && h("p.small.muted", 0, "One page can take dozens of requests. Visitors over the limit see “Too many requests” until they slow down. People who share an internet connection count as one visitor, and each machine counts separately. If a proxy or CDN is in front, add it to Trusted proxies in the location's settings, or everyone counts as one visitor.")].filter(Boolean));
  draw(); return box;
}
const headerKinds = [["request set", "Set on requests to my servers"], ["request remove", "Remove from requests to my servers"], ["response set", "Set on answers to visitors"], ["response remove", "Remove from answers to visitors"]];
function headersEditor(s) {
  const box = h("div.form");
  const draw = () => box.replaceChildren(h("h2", 0, "Headers"), ...[
    s.headers.length > 0 && h("fieldset", 0, h("legend", 0, "Headers to change"), ...s.headers.map((x, i) => h("div.header", 0,
      h("select", { "aria-label": "What to do", onchange: e => { [x.on, x.action] = e.target.value.split(" "); draw(); } }, headerKinds.map(([v, t]) => h("option", { value: v, selected: v === x.on + " " + x.action }, t))),
      h("input", { placeholder: x.on === "request" ? "X-Api-Key" : "X-Frame-Options", "aria-label": "Header name", spellcheck: "false", autocomplete: "off", required: true, pattern: "[A-Za-z0-9][A-Za-z0-9_\\-]*", maxlength: "64", title: "Letters, digits, - and _", value: x.name, oninput: e => x.name = e.target.value }),
      x.action === "set" ? h("input", { placeholder: x.on === "request" ? "Value" : "DENY", "aria-label": "Value", spellcheck: "false", autocomplete: "off", required: true, maxlength: "2000", value: x.value, oninput: e => x.value = e.target.value }) : h("span"),
      h("button.link.danger", { type: "button", "aria-label": "Remove the rule for " + (x.name || "header " + (i + 1)), onclick: () => { s.headers.splice(i, 1); draw(); } }, "Remove")))),
    h("div", 0, h("button", { type: "button", onclick: () => { s.headers.push({ on: "response", action: "set", name: "", value: "" }); draw(); [...box.querySelectorAll(".header > input:nth-child(2)")].at(-1).focus(); } }, "Add header")),
    h("p.small.muted", 0, "Setting a header replaces one that is already there. Values are sent exactly as typed. They apply to every path of this website, and answers include HAProxy's own, such as the page for when your servers can't be reached.")].filter(Boolean));
  draw(); return box;
}
const balanceSelect = pool => select(pool, "balance", "With several servers", [["roundrobin", "Take turns"], ["leastconn", "Send to the least busy"], ["source", "Keep each visitor address on one server"], ["first", "Fill the first server, then the next"]]);
const poolOptions = pool => [
  balanceSelect(pool),
  check(pool, "sticky", "Keep each visitor on the same server", { hint: "Uses a cookie. Needed by apps that store sign-ins on one server." }),
  input(pool, "healthPath", "Health check page", { placeholder: "/health", hint: "Leave empty to only check that the port answers." }),
  input(pool, "hostHeader", "Host name to send", { hint: "Leave empty to pass on the domain the visitor used." }),
  area(pool, "customLines", "Extra HAProxy directives", { code: true, hint: "Added to this website's backend section." })];

pages.website = (main, id) => {
  const isNew = id === "new", src = S.state.sites.find(s => s.id === id);
  if (!isNew && !src) { main.replaceChildren(h("p", 0, "That website no longer exists."), h("a", { href: "#/websites" }, "All websites")); return; }
  const s = isNew ? { name: "", domains: [], groups: [filter.group || S.state.groups[0].id], status: "live", kind: "proxy", tls: "acme", redirectHttps: true, hsts: false, allow: [], users: [], clientCert: false, limitRequests: 0, limitSeconds: 0, redirectTo: "", redirectKeep: true, redirectCode: 302, pool: newPool(), paths: [], headers: [], maintenancePage: "", errorPage: "" } : structuredClone(src);
  if (!s.pool.servers.length) s.pool.servers.push(newServer());
  s.redirectCode ||= 302; s.users ||= []; s.limitRequests ||= 0; s.headers ||= [];
  const slot = h("div"), dest = h("div.form"), secure = h("div.form"), paths = h("div.form"), protect = h("div.form"), own = h("div.form"), fail = h("div.form"), failNow = h("div.form");
  const page = (k, label, title, hint) => area(s, k, label, { code: true, rows: "6", placeholder: "<!doctype html>\n<title>" + title + "</title>\n<h1>" + title + "</h1>", hint });
  const heads = h("section.panel.pad", 0, headersEditor(s)), drawHeads = () => heads.style.display = s.kind === "proxy" ? "" : "none";
  const drawOwn = () => own.replaceChildren(...[
    page("maintenancePage", "Maintenance page", "Back soon", "HTML that visitors see while the status is “Show a maintenance page”. Leave empty for hadeck's own page."),
    s.kind === "proxy" && page("errorPage", "Page for when your servers can't be reached", "Something went wrong", "HTML that visitors see instead of HAProxy's own message when no server answers, with status 502, 503 or 504. Errors your servers send themselves are passed on as they are. Leave empty for HAProxy's message."),
    h("p.small.muted", 0, "Each page is one file of up to 10,000 bytes. Put styles in the page itself, and link to images that are kept somewhere else, since this website can't serve them then.")].filter(Boolean));
  s.failover ||= { main: "", backup: "", manual: false };
  let users, cert, servers = [];
  const drawFail = () => { const f = s.failover, gs = S.state.groups.filter(g => s.groups.includes(g.id));
    if (!gs.some(g => g.id === f.main)) f.main = "";
    if (!f.main) f.backup = ""; else if (f.backup === f.main || !gs.some(g => g.id === f.backup)) f.backup = gs.find(g => g.id !== f.main)?.id || "";
    const noAddress = [f.main, f.backup].filter(x => x && !S.state.groups.find(g => g.id === x).publicAddress);
    fail.replaceChildren(...[h("h2", 0, "If a location fails"),
      gs.length < 2 ? h("p.muted", 0, "Choose two locations for this website above, and its DNS can switch to the second one when the first stops answering.") : [
        select(f, "main", "Main location", [["", "No failover"], ...gs.map(g => [g.id, g.name])], { onchange: drawFail, hint: f.main ? "" : "Where its DNS normally points." }),
        f.main && select(f, "backup", "Backup location", gs.filter(g => g.id !== f.main).map(g => [g.id, g.name]), { onchange: drawFail, hint: "Its machines keep opening this website through the main location. After about a minute without an answer, they point the DNS records at Cloudflare to themselves. That also works while the controller is down." }),
        f.main && check(f, "manual", "Stay at the backup location until I switch back", { hint: "For websites that store data. Otherwise DNS goes back once the main location has worked for 5 minutes." }),
        f.main && h("p.small.muted", 0, "hadeck doesn't copy the website or its data to the backup location. The servers there must be ready to take over."),
        f.main && !S.failoverToken && h("div.note", 0, h("p", 0, "Add a Cloudflare token for failover in ", h("a", { href: "#/settings" }, "Settings"), ".")),
        ...noAddress.map(x => h("div.note", 0, h("p", 0, "Enter the public address of " + groupName(x) + " in ", h("a", { href: "#/location/" + x }, "its settings"), " first.")))]].flat().filter(Boolean)); };
  const drawProtect = () => protect.replaceChildren(h("h2", 0, "Who can visit"), ...(s.kind === "proxy" ? [users = usersEditor(s), cert = certEditor(s), limitEditor(s)] : []),
    area(s, "allow", "Only allow these addresses", { placeholder: "192.168.0.0/16", hint: "One address or range per line. Leave empty to allow everyone." }));
  const drawPaths = () => { servers.length = Math.min(servers.length, 1); paths.replaceChildren(...s.paths.map((p, i) => h("div.path", 0,
    h("div.head", 0, h("h3", 0, "Path rule"), h("button.link.danger", { type: "button", onclick: () => { s.paths.splice(i, 1); drawPaths(); } }, "Remove")),
    input(p, "path", "Addresses starting with", { placeholder: "/api", required: true }), check(p, "strip", "Remove this part before passing the request on"),
    servers[i + 1] = serversEditor(s, p.pool), h("details", 0, h("summary", 0, "More options"), h("div.form", 0, poolOptions(p.pool))))),
    h("div", 0, h("button", { type: "button", onclick: () => { s.paths.push({ path: "", strip: false, pool: newPool() }); drawPaths(); } }, "Send a path elsewhere"))); };
  const drawDest = () => { dest.replaceChildren(
    select(s, "kind", "What should it do?", [["proxy", "Send visitors to my servers"], ["redirect", "Redirect to another address"]], { onchange: () => { drawDest(); drawProtect(); drawOwn(); drawHeads(); } }),
    ...(s.kind === "proxy" ? [servers[0] = serversEditor(s, s.pool), paths] : [
      input(s, "redirectTo", "Redirect to", { placeholder: "https://example.com", required: true }), check(s, "redirectKeep", "Keep the page address", { hint: "/page goes to https://example.com/page" }),
      select(s, "redirectCode", "Type", [[302, "Temporary (302)"], [301, "Permanent (301)"], [307, "Temporary, keep method (307)"], [308, "Permanent, keep method (308)"]])])); drawPaths(); };
  const drawTLS = () => { users?.draw(); cert?.draw(); const a = S.acme[s.id], set = S.state.settings; secure.replaceChildren(...[
    select(s, "tls", "HTTPS", [["acme", "Free certificate, checked over port 80"], ["acme-dns", "Free certificate, checked through Cloudflare DNS"], ["cert", "Use a certificate I added"], ["off", "No HTTPS"]], { onchange: drawTLS,
      hint: { acme: "The domains must point here, and port 80 must be reachable from the internet.", "acme-dns": "Also covers wildcards and internal websites.", cert: "The certificate is chosen by domain from the Certificates page.", off: "Visitors connect without encryption." }[s.tls] }),
    s.tls.startsWith("acme") && !set.acmeAgree && h("div.note", 0, h("p", 0, "Accept the certificate authority's terms in ", h("a", { href: "#/settings" }, "Settings"), " before applying, or no certificate will be issued.")),
    s.tls === "acme-dns" && !S.cloudflare && h("div.note", 0, h("p", 0, "Add a Cloudflare API token in ", h("a", { href: "#/settings" }, "Settings"), " first.")),
    !isNew && a?.error && s.tls.startsWith("acme") && h("div.note.error", 0, h("p", 0, "The last attempt failed: " + a.error), h("div", 0, h("button", { type: "button", onclick: e => act(e.target, slot, async () => { await api("POST", "acme/" + s.id); toast("Trying again"); }) }, "Try again now"))),
    s.tls !== "off" && check(s, "redirectHttps", "Send HTTP visitors to HTTPS", { onchange: () => users?.draw() }),
    s.tls !== "off" && check(s, "hsts", "Tell browsers to always use HTTPS", { hint: "Browsers remember this for a year, so turn it on once HTTPS works." })].filter(Boolean)); };
  const save = e => { e.preventDefault(); act(e.submitter, slot, async () => {
    const body = structuredClone(s); if (!body.name.trim()) body.name = body.domains[0] || "";
    if (body.kind === "redirect") { body.pool = { ...newPool(), servers: [] }; body.paths = []; body.headers = []; }
    await api(isNew ? "POST" : "PUT", "sites" + (isNew ? "" : "/" + id), body); await refresh(); toast("Saved. It goes live when you apply."); location.hash = "#/websites";
  }); };
  drawDest(); drawProtect(); drawTLS(); drawOwn(); drawHeads(); drawFail();
  const now = live(failNow, () => [S.failover[id], src?.failover], () => !isNew && src.failover?.main && failoverStatus(src, S.failover[id], slot));
  now();
  main.replaceChildren(h("div.head", 0, h("h1", 0, isNew ? "Add website" : src.name), !isNew && h("a.button", { href: "#/traffic/" + id }, "Traffic and requests")), h("form.form", { onsubmit: save },
    h("section.panel.pad", 0,
      area(s, "domains", "Domains", { placeholder: "example.com\nwww.example.com", required: true, hint: "One per line. *.example.com matches every name directly or further below it." }),
      input(s, "name", "Name", { hint: "Optional. Shown in this interface only." }),
      S.state.groups.length > 1 && groupsPicker(s, () => { drawFail(); for (const e of servers) e.draw(); }),
      select(s, "status", "Status", [["live", "Live"], ["maintenance", "Show a maintenance page"], ["off", "Turned off"]])),
    h("section.panel.pad", 0, dest), h("section.panel.pad", 0, secure), h("section.panel.pad", 0, protect),
    heads,
    h("section.panel.pad", 0, h("details", { open: !!(s.maintenancePage || s.errorPage) }, h("summary", 0, "Your own maintenance and error pages"), own)),
    S.state.groups.length > 1 && h("section.panel.pad", 0, fail, failNow),
    h("section.panel.pad", 0, h("details", 0, h("summary", 0, "More options"), h("div.form", 0, poolOptions(s.pool)))),
    slot, h("div.row", 0, h("button.primary", 0, "Save website"), h("a.button", { href: "#/websites" }, "Cancel"),
      !isNew && h("button.danger", { type: "button", onclick: () => confirmThen("Delete " + src.name + "?", "It stays live until you apply the change.", "Delete website", async () => { await api("DELETE", "sites/" + id); location.hash = "#/websites"; }) }, "Delete website"))));
  return { update: now };
};

// ---- traffic and recent requests
const took = ms => ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(ms < 10000 ? 1 : 0) + " s";
const spans = { day: { label: "Last 24 hours", group: 900 }, week: { label: "Last 7 days", group: 7200 } };
// Joins the controller's fine steps into bars wide enough to see.
function toBars(r, group) {
  const out = [];
  for (const [t, n, refused, failed, ms] of r.bars) {
    const at = t - t % group; let b = out.at(-1);
    if (b?.t !== at) out.push(b = { t: at, n: 0, refused: 0, failed: 0, ms: 0 });
    b.n += n; b.refused += refused; b.failed += failed; b.ms += ms;
  }
  return out;
}
function niceTop(v, whole) {
  const p = 10 ** Math.floor(Math.log10(Math.max(v, 1)));
  return [1, 2, 4, 5, 10].map(x => x * p).find(x => x >= v && (!whole || x % 2 === 0)) || 10 * p;
}
const barTime = (t, range) => new Date(t * 1000).toLocaleString(undefined, { weekday: range === "week" ? "short" : undefined, hour: "numeric", minute: "2-digit" });
// Two charts over the same time: how many requests, and how fast the answers.
function trafficCharts(bars, range) {
  const box = h("div.charts"), tip = h("div.tip", { hidden: true, role: "status" });
  const span = b => barTime(b.t, range) + " to " + new Date((b.t + spans[range].group) * 1000).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
  const draw = () => {
    const W = Math.max(box.clientWidth, 260), L = 52, R = 6, slotW = (W - L - R) / bars.length, x = i => L + i * slotW;
    const cursors = []; let at = -1;
    const plot = (label, H, top, fmt, marks) => {
      const y = v => H - 22 - v / top * (H - 32), cur = svg("rect", { class: "cursor", y: 10, height: H - 32, width: Math.max(slotW, 2), visibility: "hidden" });
      cursors.push(cur);
      let last = -1e9;
      const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": label, tabindex: "0" },
        [0, top / 2, top].map(v => [svg("line", { class: v ? "grid" : "axis", x1: L, x2: W - R, y1: y(v), y2: y(v) }), svg("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, fmt(v))]),
        bars.map((b, i) => {
          const d = new Date(b.t * 1000), due = range === "day" ? d.getMinutes() === 0 && d.getHours() % 6 === 0 : d.getHours() < 2;
          if (!due || x(i) - last < 48 || W - x(i) < 40) return null;
          last = x(i);
          return svg("text", { x: x(i), y: H - 5 }, range === "day" ? d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" }) : d.toLocaleDateString(undefined, { weekday: "short" }));
        }), cur, marks(y));
      const show = i => {
        at = Math.min(Math.max(i, 0), bars.length - 1); const b = bars[at];
        for (const c of cursors) { c.setAttribute("x", x(at)); c.setAttribute("visibility", "visible"); }
        tip.replaceChildren(h("strong", 0, plural(b.n, "request")), h("div", 0, span(b)), ...(b.n ? [h("div", 0, b.failed.toLocaleString() + " failed, " + b.refused.toLocaleString() + " refused or not found"), h("div", 0, "Answered in " + took(b.ms / b.n) + " on average")] : []));
        tip.hidden = false;
        tip.style.left = Math.min(Math.max(x(at) - tip.offsetWidth / 2, 0), W - tip.offsetWidth) + "px";
        tip.style.top = s.offsetTop - tip.offsetHeight + 4 + (s.getBoundingClientRect().top - s.parentNode.getBoundingClientRect().top) + "px";
      };
      const hide = () => { tip.hidden = true; for (const c of cursors) c.setAttribute("visibility", "hidden"); };
      s.addEventListener("pointermove", e => show(Math.floor((e.clientX - s.getBoundingClientRect().left - L) / slotW)));
      s.addEventListener("pointerleave", hide); s.addEventListener("blur", hide);
      s.addEventListener("focus", () => { if (s.matches(":focus-visible")) show(at < 0 ? bars.length - 1 : at); });
      s.addEventListener("keydown", e => { const by = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (by) { e.preventDefault(); show(at + by); } });
      return s;
    };
    const w = Math.min(Math.max(slotW - 2, 1.5), 24), col = (i, y0, y1, cls) => {
      const hgt = y0 - y1, r = Math.min(w / 2, 4, hgt); if (hgt <= 0) return null;
      const a = x(i) + (slotW - w) / 2;
      return svg("path", { class: cls, d: `M${a} ${y0}V${y1 + r}q0 ${-r} ${r} ${-r}H${a + w - r}q${r} 0 ${r} ${r}V${y0}Z` });
    };
    const most = niceTop(Math.max(...bars.map(b => b.n), 2), true), slow = niceTop(Math.max(...bars.map(b => b.n ? b.ms / b.n : 0), 10));
    const compact = v => v >= 10000 ? (v / 1000).toLocaleString() + "K" : v.toLocaleString();
    const line = y => {
      const out = []; let run = [];
      const flush = () => { if (run.length > 1) out.push(svg("path", { class: "line", d: "M" + run.map(p => p.join(" ")).join("L") })); else if (run.length) out.push(svg("circle", { class: "dot", cx: run[0][0], cy: run[0][1], r: 2.5 })); run = []; };
      bars.forEach((b, i) => { if (b.n) run.push([x(i) + slotW / 2, y(b.ms / b.n)]); else flush(); });
      flush(); return out;
    };
    box.replaceChildren(
      h("div", 0, h("h3", 0, "Requests"), h("p.small.legend", 0, h("span.key.ok"), "Answered", h("span.key.fail"), "Failed (server errors)")),
      plot("Requests over time. Use the arrow keys to read each bar.", 190, most, compact, y => bars.map((b, i) => {
        const good = b.n - b.failed, gap = good && b.failed && y(good) - y(b.n) > 3 ? 2 : 0;
        // Few failures among many requests must still be visible.
        const base = y(good) - gap, tall = b.failed ? Math.min(y(b.n), base - 3) : 0;
        return [col(i, y(0), y(good), "ok"), b.failed ? col(i, base, tall, "fail") : null];
      })),
      h("h3", 0, "Average response time"),
      plot("Average response time. Use the arrow keys to read each point.", 130, slow, took, line), tip);
  };
  let width = 0;
  new ResizeObserver(() => { if (box.clientWidth !== width) { width = box.clientWidth; draw(); } }).observe(box);
  return box;
}
pages.traffic = async (main, id) => {
  const site = S.state.sites.find(s => s.id === id);
  if (!site) { main.replaceChildren(h("p", 0, "That website no longer exists."), h("a", { href: "#/websites" }, "All websites")); return; }
  let range = "day", loaded = 0;
  const sums = h("p"), charts = h("div"), table = h("div"), slot = h("div"), reqs = h("div.form"), only = { bad: false };
  const loadCharts = async () => {
    loaded = Date.now();
    const asked = range, r = await api("GET", "traffic/" + encodeURIComponent(id) + "?range=" + asked); if (asked !== range) return;
    const bars = toBars(r, spans[range].group), n = bars.reduce((a, b) => a + b.n, 0), bad = bars.reduce((a, b) => a + b.failed, 0), ms = bars.reduce((a, b) => a + b.ms, 0);
    if (!n) { sums.textContent = "No requests reached this website's servers in this time."; charts.replaceChildren(); table.replaceChildren(); return; }
    sums.textContent = plural(n, "request") + ", " + (bad ? bad.toLocaleString() + " failed (" + (bad / n * 100 < 0.1 ? "under 0.1" : (bad / n * 100).toFixed(1)) + "%)" : "none failed") + ". Answered in " + took(ms / n) + " on average.";
    charts.replaceChildren(trafficCharts(bars, range));
    const open = table.querySelector("details")?.open;
    table.replaceChildren(h("details", { open: !!open }, h("summary", 0, "Show as a table"), h("div.scroll", { tabindex: "0" }, h("table", 0,
      h("thead", 0, h("tr", 0, ["From", "Requests", "Failed", "Refused or not found", "Response time"].map((t, i) => h("th" + (i ? ".num" : ""), { scope: "col" }, t)))),
      h("tbody", 0, bars.filter(b => b.n).reverse().map(b => h("tr", 0, h("td", 0, barTime(b.t, range)), [b.n, b.failed, b.refused].map(v => h("td.num", 0, v.toLocaleString())), h("td.num", 0, took(b.ms / b.n)))))))));
  };
  let got = null;
  const drawReqs = () => {
    const off = [...new Set(got.machines.filter(m => m.off).map(m => m.group))], notes = got.machines.filter(m => m.note);
    const on = got.machines.some(m => !m.off), rows = got.requests.filter(r => !only.bad || r.status >= 400 || r.status < 100).slice(0, 300);
    const hosts = site.domains.length > 1 || site.domains[0].startsWith("*."), many = got.machines.length > 1;
    reqs.replaceChildren(...[
      !got.machines.length && h("p.muted", 0, "This website isn't live on any machine yet."),
      ...off.map(g => h("p", 0, "Recent requests aren't recorded at " + groupName(g) + ". Turn them on in the ", h("a", { href: "#/location/" + encodeURIComponent(g) }, "location's settings"), ", then apply.")),
      ...notes.map(m => h("div.note", 0, h("p", 0, m.machine + " " + m.note + "."))),
      on && check(only, "bad", "Only show problems", { onchange: drawReqs }),
      on && !rows.length && h("p.muted", 0, only.bad ? "No problems among the recent requests." : "No requests recorded yet."),
      rows.length && h("div.scroll", { tabindex: "0" }, h("table", 0, h("thead", 0, h("tr", 0, ["Time", "Answer", "Request", "Visitor", "Took", many && "Machine"].filter(Boolean).map(t => h("th", { scope: "col" }, t)))),
        h("tbody", 0, rows.map(r => { const bad = r.status >= 500 || r.status < 100; return h("tr", 0,
          h("td.nowrap", { title: when(r.time) }, new Date(r.time).toLocaleTimeString()),
          h("td", 0, h("span" + (bad ? ".bad" : r.status >= 400 ? ".warn" : ""), 0, r.status < 100 ? "None" : r.status), (r.why || !r.server) && h("div.small.muted", 0, r.why || "from HAProxy itself"), r.server && h("div.small.muted", 0, r.server)),
          h("td.asked", 0, r.method + " " + (hosts ? r.host : "") + r.path), h("td.nowrap", 0, r.visitor), h("td.nowrap", 0, r.ms < 0 ? "" : took(r.ms)), many && h("td", 0, r.machine)); }))))].filter(Boolean));
  };
  const loadReqs = async () => { got = await api("GET", "requests/" + encodeURIComponent(id)); drawReqs(); };
  const pick = h("div.row", { role: "group", "aria-label": "Time range" }, Object.entries(spans).map(([k, v]) => h("button", { "aria-pressed": String(k === range), onclick: e => { range = k; for (const b of pick.children) b.setAttribute("aria-pressed", String(b === e.target)); loadCharts().catch(x => toast(x.message)); } }, v.label)));
  main.replaceChildren(h("div.head", 0, h("h1", 0, site.name), h("a.button", { href: "#/website/" + id }, "Website settings")),
    h("section.panel.pad", 0, h("div.head", 0, h("h2", 0, "Traffic"), pick), sums, charts, table,
      h("p.small.muted", 0, "Counts requests passed on to your servers. Redirects and visitors HAProxy turned away aren't included. Response times are HAProxy's running average, so they change slowly on quiet websites.")),
    h("section.panel.pad", 0, h("div.head", 0, h("h2", 0, "Recent requests"), h("button", { onclick: e => act(e.target, slot, loadReqs) }, "Refresh")), slot, reqs));
  await loadCharts();
  loadReqs().catch(e => { if (!e.quiet) slot.replaceChildren(errorNote(e)); });
  // Not while a bar is being read, which redrawing would interrupt.
  return { update: () => { if (Date.now() - loaded > 60000 && !charts.matches(":hover, :focus-within")) loadCharts().catch(() => {}); } };
};

// ---- services
pages.services = main => {
  const box = h("div.panel");
  main.replaceChildren(h("div.head", 0, h("h1", 0, "Services"), h("a.button.primary", { href: "#/service/new" }, "Add service")), box);
  return { update: live(box, () => [S.state, S.health], () => {
    const all = [...S.state.services].sort((a, b) => a.name.localeCompare(b.name));
    if (!all.length) return h("div.empty", 0, h("h2", 0, "No services yet"),
      h("p", 0, "A service passes a TCP port on to your servers. Use it for things that aren't websites, such as databases, mail or SSH."),
      h("a.button.primary", { href: "#/service/new" }, "Add service"));
    return h("ul.sites", 0, all.map(s => {
      const [lead, text, tone] = siteStatus({ status: s.status, id: "tcp/" + s.id });
      return h("li", 0, h("a.site", { href: "#/service/" + s.id },
        h("div", 0, h("div.domain", 0, s.name), h("div.small.muted", 0, "Port " + s.port + (S.state.groups.length > 1 ? " at " + list(s.groups.map(groupName)) : ""))),
        h("div.lead." + lead, { "aria-hidden": "true" }),
        h("div.to", 0, h("div", 0, s.pool.servers.map(x => x.address + ":" + x.port).join(", ")), h("div.small", 0, h("span." + tone, 0, text)))));
    }));
  }) };
};
pages.service = (main, id) => {
  const isNew = id === "new", src = S.state.services.find(s => s.id === id);
  if (!isNew && !src) { main.replaceChildren(h("p", 0, "That service no longer exists."), h("a", { href: "#/services" }, "All services")); return; }
  const s = isNew ? { name: "", status: "live", groups: [S.state.groups[0].id], port: "", allow: [], idle: 3600, sendProxy: false, pool: { ...newPool(), servers: [{ ...newServer(), port: "" }] } } : structuredClone(src);
  const slot = h("div"), who = h("div"), servers = serversEditor(s, s.pool, true);
  const drawWho = () => who.replaceChildren(...(s.allow.length ? [] : [h("div.note", 0, h("p", 0, "Anyone who can reach these machines can connect. For a database or anything else private, list who may."))]));
  const allow = area(s, "allow", "Only allow these addresses", { placeholder: "192.168.0.0/16", hint: "One address or range per line. Leave empty to allow everyone." });
  allow.addEventListener("input", drawWho); drawWho();
  const save = e => { e.preventDefault(); act(e.submitter, slot, async () => {
    await api(isNew ? "POST" : "PUT", "services" + (isNew ? "" : "/" + id), s); await refresh(); toast("Saved. It goes live when you apply."); location.hash = "#/services";
  }); };
  main.replaceChildren(h("h1", 0, isNew ? "Add service" : src.name), h("form.form", { onsubmit: save },
    h("section.panel.pad", 0,
      input(s, "name", "Name", { placeholder: "Database", required: true, maxlength: "80" }),
      input(s, "port", "Port to connect to", { type: "number", min: "1", max: "65535", placeholder: "5432", required: true, hint: "TCP only. Open it in the firewall, and in Docker add it to the container's ports." }),
      S.state.groups.length > 1 && groupsPicker(s, () => servers.draw()),
      select(s, "status", "Status", [["live", "Live"], ["off", "Turned off"]])),
    h("section.panel.pad", 0, servers, h("p.small.muted", 0, "Connections are passed on unchanged, including any encryption.")),
    h("section.panel.pad", 0, h("h2", 0, "Who can connect"), allow, who),
    h("section.panel.pad", 0, h("details", 0, h("summary", 0, "More options"), h("div.form", 0,
      balanceSelect(s.pool),
      input(s, "idle", "Close quiet connections after", { type: "number", min: "1", max: "604800", required: true, hint: "Seconds. Raise it if connections that sit unused get cut off." }),
      check(s, "sendProxy", "Tell the servers each visitor's address", { hint: "Uses the PROXY protocol. Every server must be set up to expect it, or all connections fail." }),
      area(s.pool, "customLines", "Extra HAProxy directives", { code: true, hint: "Added to this service's section." })))),
    slot, h("div.row", 0, h("button.primary", 0, "Save service"), h("a.button", { href: "#/services" }, "Cancel"),
      !isNew && h("button.danger", { type: "button", onclick: () => confirmThen("Delete " + src.name + "?", "It stays live until you apply the change.", "Delete service", async () => { await api("DELETE", "services/" + id); location.hash = "#/services"; }) }, "Delete service"))));
};

// ---- locations
const machineText = m => ({
  current: ["Up to date", "good"], behind: ["Catching up", "warn"], idle: ["Connected. Waiting for the first apply", "muted"], offline: [m.seen ? "Not connected since " + when(m.seen) : "Not connected", "bad"],
  stopped: ["HAProxy isn't running", "bad"], failed: ["Update failed: " + m.error, "bad"],
  takeover: [m.disk === "modified" ? "Its configuration was edited outside hadeck" : "Has an existing HAProxy configuration that hadeck didn't write", "warn"] })[m.state];
pages.locations = main => {
  const box = h("div.form");
  main.replaceChildren(h("div.head", 0, h("h1", 0, "Locations"), h("button.primary", { onclick: addMachine }, "Connect a machine"), h("button", { onclick: addLocation }, "Add location")), box);
  return { update: live(box, () => [S.state.groups, S.state.sites.map(s => s.groups), S.state.services.map(s => s.groups), S.groups, S.machines], () => S.state.groups.map(g => {
    const ms = S.machines.filter(m => m.group === g.id), n = S.state.sites.filter(s => s.groups.includes(g.id)).length, svc = S.state.services.filter(s => s.groups.includes(g.id)).length, r = S.groups[g.id].rollout;
    return h("section.panel", 0,
      h("div.titled.head", 0, h("div", 0, h("h2", 0, g.name), h("p.small.muted", 0, list([plural(n, "website"), svc && plural(svc, "service"), plural(ms.length, "machine")].filter(Boolean)))), h("a.button", { href: "#/location/" + g.id }, "Location settings")),
      r?.error && !r.active && S.groups[g.id].pending && h("div.titled", 0, errorNote({ message: "The last update failed. " + r.error, output: r.output })),
      h("ul.list", 0, ms.length ? ms.map(machineRow) : h("li", 0, h("p.muted", 0, "No machines yet. Connect one to start serving websites here."))));
  })) };
};
function machineRow(m) {
  const [text, tone] = machineText(m);
  const info = [m.live.version && "HAProxy " + m.live.version, m.platform, m.live.running && plural(m.live.conns, "connection"), m.seen && !m.canCheck && "changes can't be tested here"].filter(Boolean).join(", ");
  const retry = (label, takeover) => h("button", { onclick: e => act(e.target, null, async () => { await api("POST", `machines/${m.id}/retry`, { takeover }); await refresh(); }) }, label);
  const sh = m.state !== "offline" && m.share?.address && m.share;
  const share = sh && (sh.error ? ["Can't use the shared address: " + sh.error, "bad"] : sh.holds ? ["Has the shared address " + sh.address, "good"] : ["Ready to take over " + sh.address, "muted"]);
  return h("li", 0, h("div", 0, h("h3", 0, m.name), h("p.small." + tone, 0, text), share && h("p.small." + share[1], 0, share[0]), info && h("p.small.muted", 0, info), m.output && h("details.small", 0, h("summary", 0, "HAProxy's message"), h("pre", 0, m.output))),
    m.state === "failed" && retry("Try again", false),
    m.state === "takeover" && S.groups[m.group].appliedAt && h("button", { onclick: () => confirmThen("Replace the configuration on " + m.name + "?", "The file on that machine is backed up first, in hadeck's data directory there. Anything it serves that isn't set up in hadeck will stop working.", "Replace configuration", () => api("POST", `machines/${m.id}/retry`, { takeover: true })) }, "Replace it"),
    h("button", { onclick: () => editMachine(m) }, "Edit"));
}
function editMachine(m) {
  const o = { name: m.name, group: m.group }, slot = h("div");
  dialog(h("h2", 0, "Edit machine"), input(o, "name", "Name"), select(o, "group", "Location", S.state.groups.map(g => [g.id, g.name]), { hint: "Moving a machine makes it serve the new location's websites right away." }), slot,
    h("div.row", 0, h("button.primary", { onclick: e => act(e.target, slot, async () => { await api("PUT", "machines/" + m.id, o); closeDialog(); await refresh(); }) }, "Save machine"), h("button", { onclick: closeDialog }, "Cancel"),
      h("button.danger", { onclick: () => confirmThen("Remove " + m.name + "?", "hadeck stops managing it. HAProxy there keeps running with its current configuration." + (!m.share?.address ? "" : m.state === "offline" ? " It isn't connected, so it can't be told to give up the shared address. If it's still running, uninstall keepalived there or turn it off." : " It gives up the shared address first."), "Remove machine", () => api("DELETE", "machines/" + m.id)) }, "Remove machine")));
}
function addLocation() {
  const o = { name: "" }, slot = h("div");
  dialog(h("h2", 0, "Add location"), h("p", 0, "A location is one or more HAProxy machines that serve the same websites."), input(o, "name", "Name", { placeholder: "Office" }), slot,
    h("div.row", 0, h("button.primary", { onclick: e => act(e.target, slot, async () => { await api("POST", "groups", o); closeDialog(); await refresh(); }) }, "Add location"), h("button", { onclick: closeDialog }, "Cancel")));
}
function addMachine() {
  const o = { group: S.state.groups[0].id }, slot = h("div");
  dialog(h("h2", 0, "Connect a machine"), select(o, "group", "Location", S.state.groups.map(g => [g.id, g.name])), slot,
    h("div.row", 0, h("button.primary", { onclick: e => act(e.target, slot, async () => {
      const r = await api("POST", "join", o), known = new Set(S.machines.map(m => m.id));
      const host = location.hostname, cmd = `./hadeck install agent ${host}:${S.agentPort} ${r.token}`;
      const wait = h("p", { role: "status" }, "Waiting for the machine to connect.");
      dialog(h("h2", 0, "Connect a machine"), h("p", 0, "Copy the hadeck program to the machine, then run this there as root. It installs HAProxy if needed."), h("pre.command", 0, cmd),
        h("p.small.muted", 0, `The command works once, within ${r.minutes} minutes. If the machine can't reach this controller at ${host}, replace that with an address it can reach.`), wait,
        h("div.row", 0, h("button.primary", { onclick: async () => { try { await navigator.clipboard.writeText(cmd); toast("Copied"); } catch { getSelection().selectAllChildren(document.querySelector("pre.command")); toast("Press Ctrl+C to copy"); } } }, "Copy command"), h("button", { onclick: closeDialog }, "Close")));
      const t = setInterval(() => { if (!wait.isConnected || !$("dialog").open) return clearInterval(t); const m = S?.machines.find(m => !known.has(m.id)); if (m) { wait.className = "good"; wait.textContent = m.name + " is connected."; clearInterval(t); } }, 1000);
    }) }, "Create join command"), h("button", { onclick: closeDialog }, "Cancel")));
}
pages.location = (main, id) => {
  const src = S.state.groups.find(g => g.id === id);
  if (!src) { location.hash = "#/locations"; return; }
  const g = structuredClone(src), slot = h("div"), n = (k, t, hint) => input(g, k, t, { type: "number", min: "1", hint });
  // Whether HAProxy can serve HTTP/3 depends on how it was built on each machine.
  const h3 = h("div.form"), cant = S.machines.filter(m => m.group === id && m.http3 !== "yes" && m.http3 !== "limited");
  const drawH3 = () => h3.replaceChildren(...[
    check(g, "http3", "Also serve HTTPS websites over HTTP/3", { onchange: drawH3, hint: "Quicker for visitors on slow or unreliable connections. It uses UDP on the HTTPS port, so open that port for UDP too, in firewalls and port forwarding." }),
    g.http3 && cant.length > 0 && h("div.note", 0, h("p", 0, cant.length === S.machines.filter(m => m.group === id).length ? "No machine here can serve HTTP/3 yet. Websites keep working as before." : "Not every machine here can serve HTTP/3. Those carry on without it, and websites work on all of them."),
      h("ul", 0, cant.map(m => h("li", 0, h("strong", 0, m.name), ": ", m.http3Why || (m.seen ? "hadeck on this machine is too old to say whether its HAProxy supports HTTP/3. Update it on the Updates page." : "it hasn't connected yet, so it isn't known whether its HAProxy supports HTTP/3.")))))].filter(Boolean));
  drawH3();
  main.replaceChildren(h("h1", 0, src.name), h("form.form", { onsubmit: e => { e.preventDefault(); act(e.submitter, slot, async () => { await api("PUT", "groups/" + id, g); await refresh(); toast("Saved. It goes live when you apply."); location.hash = "#/locations"; }); } },
    h("section.panel.pad", 0, input(g, "name", "Name", { required: true }),
      select(g, "unknownHost", "When someone asks for a domain that isn't set up", [["404", "Show “not found”"], ["drop", "Don't answer"], ...S.state.sites.filter(s => s.groups.includes(id)).map(s => ["site:" + s.id, "Show " + s.name])]),
      area(g, "trustedProxies", "Trusted proxies", { placeholder: "10.0.0.0/8", hint: "Addresses of proxies or CDNs in front of these machines, one per line. Visitor addresses they report are believed." })),
    h("section.panel.pad", 0, h("h2", 0, "Shared address"),
      input(g, "sharedAddress", "Address", { placeholder: "192.168.1.50", spellcheck: "false", hint: "Optional. One machine here has this extra address, and another takes over within seconds if that machine or its HAProxy stops. Then point your DNS or port forwarding at it." }),
      h("p.small.muted", 0, "Choose a free address in the machines' own network, outside the range your router hands out. Every machine here needs keepalived installed. It only helps with two or more machines, ideally on different hardware.")),
    h("section.panel.pad", 0, h("h2", 0, "Public address"),
      h("div.two", 0, input(g, "publicAddress", "IPv4 address", { placeholder: "203.0.113.5", spellcheck: "false" }), input(g, "publicAddress6", "IPv6 address", { placeholder: "2001:db8::5", spellcheck: "false", hint: "Optional" })),
      h("p.small.muted", 0, "Where visitors on the internet reach this location, on ports 80 and 443. Only needed for websites that switch to another location when one fails: their DNS records are pointed at this address.")),
    h("section.panel.pad", 0, h("div.two", 0, n("httpPort", "HTTP port"), n("httpsPort", "HTTPS port"), n("connectTimeout", "Connect timeout", "Seconds"), n("serverTimeout", "Response timeout", "Seconds"), n("tunnelTimeout", "WebSocket timeout", "Seconds"), n("maxConn", "Maximum connections")),
      check(g, "ipv6", "Also listen on IPv6", { hint: "The machines need IPv6 turned on." }), h3),
    h("section.panel.pad", 0, h("h2", 0, "Client certificates"),
      area(g, "clientCAs", "Certificate authorities", { code: true, rows: "5", placeholder: "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----", hint: "The certificates, in PEM form, of the authorities that sign your visitors' client certificates. Never their private keys. Websites here that ask for a client certificate accept any certificate signed by one of these, until it expires." }),
      h("p.small.muted", 0, "While a website here asks for one, browsers that hold such a certificate offer it at every HTTPS website of this location. Only the websites that ask for it look at it.")),
    h("section.panel.pad", 0, h("h2", 0, "Recent requests"),
      check(g, "requests", "Remember each website's latest requests", { hint: "Shows who visited, which page, and what went wrong, on the website's traffic page. That includes visitors' addresses. They stay in memory on the machines, up to 300 per website, and are gone when hadeck restarts there." })),
    h("section.panel.pad", 0, area(g, "extraSections", "Extra HAProxy configuration", { code: true, rows: "7", placeholder: "listen stats\n    bind :9000\n    stats enable\n    stats uri /\n    stats auth admin:choose-a-password", hint: "Whole sections, added to the end of the file. Use this for anything the forms don't cover." })),
    slot, h("div.row", 0, h("button.primary", 0, "Save location"), h("a.button", { href: "#/locations" }, "Cancel"),
      S.state.groups.length > 1 && h("button.danger", { type: "button", onclick: () => confirmThen("Delete " + src.name + "?", "It must have no machines, websites or services.", "Delete location", async () => { await api("DELETE", "groups/" + id); location.hash = "#/locations"; }) }, "Delete location"))));
};

// ---- review and apply
function diffLines(a, b) {
  const skip = l => !l.startsWith("    description hadeck-"); a = a ? a.split("\n").filter(skip) : []; b = b.split("\n").filter(skip);
  let s = 0; while (s < a.length && s < b.length && a[s] === b[s]) s++;
  let e = 0; while (e < a.length - s && e < b.length - s && a[a.length - 1 - e] === b[b.length - 1 - e]) e++;
  const x = a.slice(s, a.length - e), y = b.slice(s, b.length - e), out = a.slice(0, s).map(l => [" ", l]);
  if (x.length * y.length > 4e6) out.push(...x.map(l => ["-", l]), ...y.map(l => ["+", l]));
  else {
    const w = y.length + 1, t = new Uint32Array((x.length + 1) * w);
    for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) t[i * w + j] = x[i] === y[j] ? t[(i + 1) * w + j + 1] + 1 : Math.max(t[(i + 1) * w + j], t[i * w + j + 1]);
    let i = 0, j = 0;
    while (i < x.length || j < y.length) {
      if (i < x.length && j < y.length && x[i] === y[j]) out.push([" ", x[i++]]), j++;
      else if (j >= y.length || (i < x.length && t[(i + 1) * w + j] >= t[i * w + j + 1])) out.push(["-", x[i++]]); else out.push(["+", y[j++]]);
    }
  }
  return out.concat(e ? a.slice(-e).map(l => [" ", l]) : []);
}
function diffView(a, b) {
  const d = diffLines(a, b), near = d.map((_, i) => d.slice(Math.max(0, i - 3), i + 4).some(l => l[0] !== " ")), box = h("pre.diff", { tabindex: "0", "aria-label": "Configuration changes" });
  let gap = 0; const flush = () => { if (gap) box.append(h("div.gap", 0, plural(gap, "unchanged line"))); gap = 0; };
  d.forEach(([k, l], i) => { if (near[i]) { flush(); box.append(h("div" + (k === "+" ? ".add" : k === "-" ? ".del" : ""), 0, k + " " + l)); } else gap++; });
  flush(); return box;
}
const stepText = { waiting: "Tested, waiting", testing: "Testing", applying: "Updating", done: "Updated", failed: "Failed", undone: "Put back", offline: "Not connected, will catch up later" };
function progress(id) {
  const r = S.groups[id]?.rollout; if (!r) return null;
  return h("section.panel", 0, h("div.titled", 0, h("h2", 0, groupName(id)), h("p." + (r.active ? "muted" : r.error ? "bad" : "good"), 0, r.active ? r.step : r.error ? "Not updated. " + r.error : "Live")),
    r.output && r.error && h("div.titled", 0, h("pre.command", 0, r.output)),
    h("ul.list", 0, r.machines.map(m => h("li", 0, h("span", 0, S.machines.find(x => x.id === m.id)?.name || m.id), h("span." + ({ done: "good", failed: "bad", undone: "warn" }[m.state] || "muted"), 0, stepText[m.state])))));
}
function watch(main, ids) {
  const box = h("div.form");
  main.replaceChildren(h("h1", 0, "Applying changes"), box);
  return { update: live(box, () => ids.map(i => S.groups[i]?.rollout), () => {
    const rs = ids.map(i => S.groups[i]?.rollout), done = rs.every(r => r && !r.active), bad = rs.some(r => r?.error);
    if (done) main.firstChild.textContent = bad ? "Some changes aren't live" : "Changes are live";
    return [...ids.map(progress), done && h("div.row", 0, h("a.button.primary", { href: "#/websites" }, "Back to websites"), bad && h("button", { onclick: () => { reviewing = null; route(); } }, "Review again"))];
  }) };
}
let reviewing = null;
pages.review = async main => {
  const busy = Object.entries(S.groups).filter(([, g]) => g.rollout?.active).map(([id]) => id);
  if (busy.length) return watch(main, busy);
  const rs = await api("GET", "review");
  if (!rs.length) { main.replaceChildren(h("h1", 0, "Review changes"), h("div.panel.empty", 0, h("p", 0, "Everything is live. There's nothing to apply."), h("a.button", { href: "#/websites" }, "Back to websites"))); return; }
  const on = new Set(rs.map(r => r.group)), over = new Set(), o = { note: "" }, slot = h("div");
  main.replaceChildren(h("h1", 0, "Review changes"), ...rs.map(r => {
    const up = r.machines.filter(m => m.online), off = r.machines.filter(m => !m.online), own = up.filter(m => m.disk === "foreign" || m.disk === "modified");
    return h("section.panel.pad", 0,
      h("label.check", 0, h("input", { type: "checkbox", checked: true, onchange: e => e.target.checked ? on.add(r.group) : on.delete(r.group) }), h("div", 0, h("h2", 0, r.name),
        h("p.small.muted", 0, r.machines.length ? "Goes to " + (up.length ? list(up.map(m => m.name)) : "no connected machine") + (off.length ? ". " + list(off.map(m => m.name)) + (off.length > 1 ? " aren't" : " isn't") + " connected and will catch up later" : "") : "No machines here yet. The first one you connect will pick this up."))),
      own.map(m => h("div.note", 0, h("p", 0, m.disk === "modified" ? `The configuration on ${m.name} was edited outside hadeck.` : `${m.name} already has an HAProxy configuration that hadeck didn't write.`, " It will be backed up there, then replaced."),
        h("details", 0, h("summary", 0, "Show the existing configuration"), h("pre", 0, m.diskCfg)),
        h("label.check", 0, h("input", { type: "checkbox", onchange: e => e.target.checked ? over.add(m.id) : over.delete(m.id) }), "Replace the configuration on " + m.name))),
      h("ul.changes", 0, r.changes.map(c => h("li", 0, c)), r.certs.map(c => h("li", 0, c.replace(" ", " certificate ")))),
      h("details", 0, h("summary", 0, "Show the HAProxy configuration changes"), diffView(r.current, r.next)));
  }), h("section.panel.pad", 0, input(o, "note", "Note", { placeholder: "Moved the blog to the new server", maxlength: "200", hint: "Optional. Shown in History." })), slot,
    h("div.row", 0, h("button.primary", { onclick: e => act(e.target, slot, async () => {
      const groups = [...on]; if (!groups.length) throw new Refused("Tick at least one location");
      const miss = rs.filter(r => on.has(r.group)).flatMap(r => r.machines).filter(m => m.online && (m.disk === "foreign" || m.disk === "modified") && !over.has(m.id));
      if (miss.length) throw new Refused("Confirm replacing the configuration on " + list(miss.map(m => m.name)) + ", or untick that location");
      await api("POST", "apply", { groups, note: o.note, takeover: [...over] }); await refresh(); view = watch(main, groups); view.update();
    }) }, "Apply changes"), h("a.button", { href: "#/websites" }, "Not now")),
    h("p.small.muted", 0, "Each machine tests the configuration first. Machines are then updated one at a time, and a location goes back to its previous configuration if any of them fails."));
};

// ---- certificates
pages.certificates = main => {
  const box = h("div.panel"), up = { cert: "", key: "" }, own = { domains: [] }, s1 = h("div"), s2 = h("div");
  const file = (k, label) => { const f = area(up, k, label, { code: true, rows: "5", placeholder: k === "cert" ? "-----BEGIN CERTIFICATE-----" : "-----BEGIN PRIVATE KEY-----" }); f.append(h("input", { type: "file", "aria-label": label + " file", onchange: async e => { const t = await e.target.files[0]?.text(); if (t) f.querySelector("textarea").value = up[k] = t; } })); return f; };
  main.replaceChildren(h("h1", 0, "Certificates"), box,
    h("section.panel.pad", 0, h("details", 0, h("summary", 0, "Add a certificate from elsewhere"), h("div.form", 0, file("cert", "Certificate"), h("p.small.muted", 0, "Include any intermediate certificates after your own."), file("key", "Private key"), s1,
      h("div", 0, h("button.primary", { onclick: e => act(e.target, s1, async () => { await api("POST", "certs", up); await refresh(); route(); toast("Certificate added"); }) }, "Add certificate"))))),
    h("section.panel.pad", 0, h("details", 0, h("summary", 0, "Create a self-signed certificate"), h("div.form", 0, h("p", 0, "For testing and internal use. Browsers warn visitors about it."), area(own, "domains", "Domains", { placeholder: "nas.lan\n*.home.lan", hint: "One per line" }), s2,
      h("div", 0, h("button.primary", { onclick: e => act(e.target, s2, async () => { await api("POST", "certs/selfsigned", own); await refresh(); route(); toast("Certificate created"); }) }, "Create certificate"))))));
  return { update: live(box, () => [S.certs, S.acme, S.state.sites], () => {
    const wait = Object.entries(S.acme).map(([id, a]) => h("li", 0, h("div", 0, h("h3", 0, S.state.sites.find(s => s.id === id)?.name || id), a.busy ? h("p.small.muted", 0, "Getting a certificate") : h("p.small.bad", 0, a.error, h("br"), "Next try " + when(a.next))),
      !a.busy && h("button", { onclick: e => act(e.target, null, async () => { await api("POST", "acme/" + id); await refresh(); }) }, "Try again now")));
    if (!S.certs.length && !wait.length) return h("div.empty", 0, h("p", 0, "No certificates yet. Websites set to a free certificate get one after you apply, or you can add your own below."));
    return h("ul.list", 0, wait, [...S.certs].sort((a, b) => a.expires.localeCompare(b.expires)).map(c => {
      const left = Math.floor((new Date(c.expires) - Date.now()) / 864e5);
      return h("li", 0, h("div", 0, h("h3", 0, c.domains.join(", ")), h("p.small.muted", 0, c.selfSigned ? "Self-signed" : "Issued by " + c.issuer, c.auto ? ", renews automatically" : "")),
        h("span." + (left < 0 ? "bad" : left < 21 ? "warn" : "muted"), 0, left < 0 ? "Expired " + day(c.expires) : "Expires " + day(c.expires)),
        h("button.danger", { onclick: () => confirmThen("Delete this certificate?", "Machines keep using it until you apply the change. Its private key can't be recovered from hadeck afterwards." + (c.auto ? " A new one is requested if a live website still needs it." : ""), "Delete certificate", () => api("DELETE", "certs/" + c.id)) }, "Delete"));
    }));
  }) };
};

// ---- history
pages.history = async main => {
  const hs = await api("GET", "history");
  main.replaceChildren(h("h1", 0, "History"), h("div.panel", 0, !hs.length ? h("div.empty", 0, h("p", 0, "Each time you apply changes, the version is saved here."))
    : h("ul.list", 0, hs.map(v => h("li", 0, h("div", 0, h("h3", 0, when(v.time)), h("p.small.muted", 0, v.note ? v.note + ". " : "", "Applied to " + list(v.groups.map(groupName)) + " with " + plural(v.sites, "website") + (v.services ? " and " + plural(v.services, "service") : ""))),
      h("button", { onclick: () => confirmThen("Go back to this version?", "It replaces your current draft, including changes you haven't applied. Nothing goes live until you review and apply it.", "Load this version", async () => { await api("POST", `history/${v.id}/restore`); await refresh(); location.hash = "#/review"; }, false) }, "Load this version"))))));
};

// ---- updates
const updateText = { current: ["Up to date", "good"], waiting: ["Waiting its turn", "muted"], updating: ["Updating", "warn"], outdated: ["Can be updated", "warn"], offline: ["Not connected", "muted"], manual: ["Needs updating by hand", "warn"], failed: ["Not updated", "bad"] };
// After the controller restarts as a new version, load that version's page.
async function awaitRestart(from) {
  for (const end = Date.now() + 150000; Date.now() < end;) {
    await new Promise(r => setTimeout(r, 1000));
    const u = await fetch("/api/updates").then(r => r.ok ? r.json() : null).catch(() => null);
    if (u?.version && u.version !== from) return location.reload();
    if (u?.failed) throw new Refused(u.failed);
  }
  throw new Refused("The controller hasn't come back as the new version. Reload this page, and check its log if it doesn't answer.");
}
pages.updates = async main => {
  let u = await api("GET", "updates"), busy = false;
  const top = h("section.panel.pad"), box = h("div.panel"), slot = h("div"), s1 = h("div"), s2 = h("div"), gh = { repo: u.repo, token: "" };
  const newer = (a, b) => { const x = a.split("."), y = b.split("."); for (let i = 0; i < 3; i++) if (+x[i] !== +y[i]) return +x[i] > +y[i]; return false; };
  const load = async () => { u = await api("GET", "updates"); draw(); };
  const install = async (btn, version, download) => {
    busy = true; const label = btn.textContent;
    try {
      await act(btn, slot, async () => {
        if (download) { btn.textContent = "Downloading"; await api("POST", "updates/download"); }
        btn.textContent = "Installing";
        const r = await api("POST", "updates/install");
        if (r.restart) { btn.textContent = "Restarting the controller"; await awaitRestart(u.version); }
      });
    } finally { busy = false; btn.textContent = label; await load().catch(() => {}); }
  };
  const draw = live(top, () => u, () => {
    // An uploaded file wins if it's at least as new as GitHub's.
    const file = u.have && u.have !== u.version && !(u.latest && newer(u.latest, u.have)) ? u.have : "";
    const next = file && (newer(file, u.version) || !/^\d/.test(u.version)) ? file : u.latest && (newer(u.latest, u.version) || !/^\d/.test(u.version)) ? u.latest : "";
    const older = !next && file ? file : "";
    return [h("div", 0, h("h2", 0, next ? "Version " + next + " is available" : "hadeck " + u.version), h("p.muted", 0, next ? "This controller runs version " + u.version + "." : u.latest || u.have ? "This is the newest version hadeck knows of." : "Check GitHub or add a release file below to find new versions.")),
      u.failed && h("div.note.error", 0, h("p", 0, u.failed)),
      (next || older) && u.blocker && h("div.note", 0, h("p", 0, "The controller can't update itself because " + u.blocker + ". With Docker, build or pull the new image and recreate the container. Machines can still be updated from here afterwards.")),
      ...(next && !u.blocker ? [h("p", 0, "The controller restarts first, which takes a few seconds. Machines then update one at a time. Websites stay up throughout."),
        h("div", 0, h("button.primary", { onclick: e => install(e.target, next, next !== u.have) }, "Update everything to " + next))] : []),
      older && !u.blocker && h("div", 0, h("button", { onclick: e => { const b = e.target; confirmThen("Go back to version " + older + "?", "The controller and all machines change to this older version.", "Install " + older, async () => { closeDialog(); install(b, older, false); }); } }, "Go back to version " + older))];
  });
  const machines = live(box, () => u.machines, () => {
    const behind = u.machines.some(m => m.state === "outdated" || m.state === "failed");
    return [h("div.titled.head", 0, h("h2", 0, "Machines"), behind && h("button", { onclick: e => act(e.target, slot, async () => { await api("POST", "updates/machines"); await load(); }) }, u.machines.some(m => m.state === "failed") ? "Try again" : "Update machines to " + u.version)),
      h("ul.list", 0, u.machines.length ? u.machines.map(m => { const [t, tone] = updateText[m.state]; return h("li", 0,
        h("div", 0, h("h3", 0, m.name), h("p.small.muted", 0, m.version ? "Version " + m.version : "Version unknown", ", at ", groupName(m.group)), m.error && h("p.small.bad", 0, m.error[0].toUpperCase() + m.error.slice(1)),
          m.state === "manual" && h("p.small", 0, "Copy the new program there and run it once with: install agent. After that it updates from here. In Docker, use the new image instead.")),
        h("span." + tone, 0, t)); }) : h("li", 0, h("p.muted", 0, "No machines are connected yet.")))];
  });
  const drawAll = () => { draw(); machines(); };
  const file = h("input", { type: "file", accept: ".gz", "aria-label": "Release file" });
  main.replaceChildren(h("h1", 0, "Updates"), slot, top, box,
    h("section.panel.pad", 0, h("h2", 0, "Get updates from GitHub"), h("p", 0, u.token ? "A token is saved. hadeck looks for new versions once a day and never installs them by itself." : "After the first check, hadeck looks for new versions once a day. It never installs them by itself. A token is only needed for a private project: on GitHub, create a fine-grained one for only that project, with Contents set to read-only."),
      input(gh, "repo", "Project", { spellcheck: "false" }), input(gh, "token", u.token ? "New token" : "Token", { type: "password", autocomplete: "off", hint: u.token ? "Leave empty to keep the saved one." : "" }), s1,
      u.checkError ? h("p.bad", 0, "Last check failed: " + u.checkError) : u.latest && h("p.small.muted", 0, "Newest on GitHub: " + u.latest + ", checked " + when(u.checked)),
      h("div.row", 0, h("button.primary", { onclick: e => act(e.target, s1, async () => { await api("PUT", "updates/github", gh); await refresh(); route(); }) }, "Save and check now"),
        u.token && h("button.danger", { onclick: () => confirmThen("Remove the GitHub token?", "hadeck stops looking for new versions of a private project.", "Remove token", async () => { await api("PUT", "updates/github", { repo: gh.repo, forget: true }); route(); }) }, "Remove token"))),
    h("section.panel.pad", 0, h("h2", 0, "Or add a release file"), h("p", 0, "Choose the file named like hadeck-1.2.3.tar.gz. It holds the programs for every system."), file, s2,
      h("div", 0, h("button", { onclick: e => act(e.target, s2, async () => {
        const f = file.files[0]; if (!f) throw new Refused("Choose a file first");
        const r = await fetch("/api/updates/upload", { method: "POST", headers: { "X-Hadeck": "1" }, body: f }).catch(() => { throw new Refused("The upload was interrupted"); }), j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Refused(j.error || "The upload failed");
        file.value = ""; await load(); drawAll(); toast("Version " + j.version + " is ready to install"); scrollTo(0, 0);
      }) }, "Add release file"))));
  return { update: () => { drawAll(); if (!busy) api("GET", "updates").then(x => { u = x; if (top.isConnected && !busy) drawAll(); }).catch(() => {}); } };
};

// ---- settings
function twoFactor() {
  const slot = h("div"), o = { password: "", code: "" };
  const pass = () => input(o, "password", "Your password", { type: "password", required: true, autocomplete: "current-password" });
  const code = hint => input(o, "code", "Code from the app", { required: true, autocomplete: "one-time-code", spellcheck: "false", hint });
  const step = (title, kids, label, fn, danger) => { slot.replaceChildren(); const f = h("form.form", { onsubmit: e => { e.preventDefault(); act(e.submitter, slot, fn); } }, kids, slot,
    h("div.row", 0, h("button" + (danger ? ".danger" : ".primary"), 0, label), h("button", { type: "button", onclick: closeDialog }, "Cancel"))); dialog(h("h2", 0, title), f); f.querySelector("input").focus(); };
  if (S.twoFactor) return step("Turn off two-factor sign-in?", [h("p", 0, "The password alone will be enough to sign in."), pass(), code("Or one of your recovery codes")], "Turn off", async () => { await api("POST", "twofactor/off", o); closeDialog(); await refresh(); await route(); toast("Two-factor sign-in is off"); }, true);
  step("Turn on two-factor sign-in", [pass()], "Continue", async () => {
    const r = await api("POST", "twofactor/new", o), n = r.qr.length;
    const picture = svg("svg", { class: "qr", viewBox: `-4 -4 ${n + 8} ${n + 8}`, role: "img", "aria-label": "QR code", "shape-rendering": "crispEdges" }, svg("path", { d: r.qr.flatMap((row, y) => [...row].map((c, x) => c === "1" ? `M${x} ${y}h1v1h-1z` : "")).join("") }));
    step("Add hadeck to your phone", [h("p", 0, "Scan this with an authenticator app such as Google Authenticator, Aegis or 2FAS, then enter the code it shows."), picture,
      h("details", 0, h("summary", 0, "Can't scan it?"), h("p", 0, "Enter this key in the app:"), h("pre.command", 0, r.secret.match(/.{4}/g).join(" "))), code()], "Turn on", async () => {
      const done = await api("POST", "twofactor/on", o), text = done.recovery.join("\n");
      dialog(h("h2", 0, "Save your recovery codes"), h("p", 0, "Two-factor sign-in is on. If you lose your phone, each of these codes lets you sign in once. They won't be shown again."), h("pre.command", 0, text),
        h("div.row", 0, h("button", { onclick: async () => { try { await navigator.clipboard.writeText(text); toast("Copied"); } catch { getSelection().selectAllChildren(document.querySelector("dialog pre.command")); toast("Press Ctrl+C to copy"); } } }, "Copy codes"),
          h("button.primary", { onclick: async () => { closeDialog(); await refresh(); route(); } }, "I've saved them")));
      refresh().catch(() => {});
    });
  });
}
pages.settings = main => {
  const al = { ...structuredClone(S.alerts), password: "" }, sA = h("div"), a = structuredClone(S.state.settings), cf = { token: "" }, fo = { token: "" }, sF = h("div"), pw = { current: "", password: "" }, [s1, s2, s3, s4] = [0, 0, 0, 0].map(() => h("div"));
  const staging = "https://acme-staging-v02.api.letsencrypt.org/directory", known = ["https://acme-v02.api.letsencrypt.org/directory", staging];
  const file = h("input", { type: "file", accept: ".json", "aria-label": "Backup file" });
  const ports = { tls: 465, starttls: 587, none: 25 }, mailBox = h("div.form"), failBox = h("div");
  // The usual port follows the kind of encryption, unless another one was typed.
  let kind = al.security;
  const mail = () => { if (al.port === ports[kind]) al.port = ports[al.security]; kind = al.security; mailBox.replaceChildren(
    h("div.two", 0, input(al, "server", "Mail server", { placeholder: "smtp.example.com", spellcheck: "false" }),
      input(al, "port", "Port", { type: "number", min: "1", max: "65535" }),
      select(al, "security", "Encryption", [["tls", "TLS"], ["starttls", "STARTTLS"], ["none", "None"]], { onchange: mail })),
    h("div.two", 0, input(al, "user", "User name", { autocomplete: "off", spellcheck: "false", hint: "Leave empty if the server doesn't ask for one." }),
      input(al, "password", al.hasPassword ? "New password" : "Password", { type: "password", autocomplete: "new-password", hint: al.hasPassword ? "Leave empty to keep the saved one." : "" })),
    input(al, "from", "Send from", { type: "email", placeholder: "hadeck@example.com", hint: "Must be an address the mail server lets you send from." }),
    area(al, "to", "Send to", { rows: "2", placeholder: "you@example.com", hint: "One address per line" }),
    select(al, "minutes", "Report a problem after", [...new Set([1, 2, 5, 10, 15, 30, 60, al.minutes])].sort((x, y) => x - y).map(n => [n, plural(n, "minute")]), { hint: "Shorter interruptions, such as restarts, aren't reported." })); };
  mail();
  main.replaceChildren(h("h1", 0, "Settings"),
    h("section.panel.pad", 0, h("h2", 0, "Email alerts"),
      h("p", 0, "Get an email when a server goes down, a machine loses its connection or stops serving, or a certificate can't be renewed, and another when it's fixed."), failBox,
      check(al, "on", "Send alerts"), mailBox, sA,
      h("div.row", 0, h("button.primary", { onclick: e => act(e.target, sA, async () => { await api("PUT", "alerts", al); await refresh(); await route(); toast(al.on ? "Alerts are on" : "Saved. Alerts are off."); }) }, "Save alert settings"),
        h("button", { onclick: e => act(e.target, sA, async () => { await api("POST", "alerts/test", al); toast("Test email sent to " + list(al.to)); }) }, "Send a test email"))),
    h("section.panel.pad", 0, h("h2", 0, "Free certificates"),
      input(a, "acmeEmail", "Contact email", { type: "email", hint: "Optional. The certificate authority may write to it about problems." }),
      select(a, "acmeDirectory", "Certificate authority", [[known[0], "Let's Encrypt"], [staging, "Let's Encrypt staging, for testing"], ...(known.includes(a.acmeDirectory) ? [] : [[a.acmeDirectory, a.acmeDirectory]])]),
      check(a, "acmeAgree", h("span", 0, "I accept the ", h("a", { href: "https://letsencrypt.org/repository/", target: "_blank", rel: "noreferrer" }, "Let's Encrypt terms"))), s1,
      h("div", 0, h("button.primary", { onclick: e => act(e.target, s1, async () => { await api("PUT", "settings", a); await refresh(); toast("Saved. It takes effect when you apply."); }) }, "Save certificate settings"))),
    h("section.panel.pad", 0, h("h2", 0, "Cloudflare"), h("p", 0, S.cloudflare ? "A token is saved. Enter a new one to replace it." : "Needed for certificates checked through DNS. Create an API token with Zone: Read and DNS: Edit for the domains you need."),
      input(cf, "token", "API token", { type: "password", autocomplete: "off" }), s2,
      h("div.row", 0, h("button.primary", { onclick: e => act(e.target, s2, async () => { if (!cf.token.trim()) throw new Refused("Enter a token first"); const r = await api("PUT", "cloudflare", cf); await refresh(); await route(); toast("Token works for " + list(r.zones)); }) }, "Save token"),
        S.cloudflare && h("button.danger", { onclick: () => confirmThen("Remove the Cloudflare token?", "Certificates checked through DNS can't be renewed without it.", "Remove token", async () => { await api("PUT", "cloudflare", { token: "" }); await refresh(); route(); }) }, "Remove token"))),
    h("section.panel.pad", 0, h("h2", 0, "Failover"), h("p", 0, S.failoverToken ? "A token is saved. Enter a new one to replace it." : "Needed for websites that switch to a backup location. Create a separate Cloudflare API token with Zone: Read and DNS: Edit, for only the domains that use failover. It is stored on the machines at backup locations, so they can change DNS without the controller."),
      input(fo, "token", "API token", { type: "password", autocomplete: "off" }), sF,
      h("div.row", 0, h("button.primary", { onclick: e => act(e.target, sF, async () => { if (!fo.token.trim()) throw new Refused("Enter a token first"); const r = await api("PUT", "failover-token", fo); await refresh(); await route(); toast("Token works for " + list(r.zones)); }) }, "Save token"),
        S.failoverToken && h("button.danger", { onclick: () => confirmThen("Remove the failover token?", "Websites stay where their DNS points now, and no longer switch.", "Remove token", async () => { await api("PUT", "failover-token", { token: "" }); await refresh(); route(); }) }, "Remove token"))),
    h("section.panel.pad", 0, h("h2", 0, "Password"), input(pw, "current", "Current password", { type: "password", autocomplete: "current-password" }), input(pw, "password", "New password", { type: "password", autocomplete: "new-password", hint: "At least 10 characters. Signs out everyone else." }), s3,
      h("div", 0, h("button.primary", { onclick: e => act(e.target, s3, async () => { await api("POST", "password", pw); await route(); toast("Password changed"); }) }, "Change password"))),
    h("section.panel.pad", 0, h("h2", 0, "Two-factor sign-in"), h("p", 0, S.twoFactor ? "On. Signing in takes your password and a code from your phone. " + (S.recoveryLeft ? "You have " + plural(S.recoveryLeft, "recovery code") + " left." : "You have no recovery codes left. Turn it off and on again to get new ones.") : "Off. With it on, signing in also takes a code from an app on your phone, so a stolen password isn't enough."),
      h("div", 0, h("button" + (S.twoFactor ? "" : ".primary"), { onclick: twoFactor }, S.twoFactor ? "Turn off" : "Turn on"))),
    h("section.panel.pad", 0, h("h2", 0, "Copy your setup"), h("p", 0, "Saves websites, services, locations and settings to a file. Certificates, machines, alerts and tokens aren't included; for a full backup, copy hadeck's data directory."),
      h("div", 0, h("button", { onclick: () => { const u = URL.createObjectURL(new Blob([JSON.stringify(S.state, null, 2)], { type: "application/json" })); h("a", { href: u, download: "hadeck-setup.json" }).click(); setTimeout(() => URL.revokeObjectURL(u), 1000); } }, "Save to a file")),
      h("label.field", 0, h("span", 0, "Load from a file"), file), s4,
      h("div", 0, h("button", { onclick: e => act(e.target, s4, async () => { const f = file.files[0]; if (!f) throw new Refused("Choose a file first"); let j; try { j = JSON.parse(await f.text()); } catch { throw new Refused("That file isn't a hadeck setup file"); } await api("POST", "import", j); await refresh(); location.hash = "#/review"; }) }, "Load into the draft"))),
    h("p.small.muted", 0, "hadeck " + S.version));
  return { update: live(failBox, () => S.alerts.failed, () => S.alerts.failed && h("div.note.error", 0, h("p", 0, "Email alerts have a problem: " + S.alerts.failed))) };
};

start();
