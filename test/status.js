// Checks what the web interface says about a website's servers.
const app = require("fs").readFileSync(__dirname + "/../web/app.js", "utf8");
const cut = (from, to) => { const i = app.indexOf(from); return app.slice(i, app.indexOf(to, i)); };
const siteStatus = new Function("S", cut("const list =", "\n") + cut("const groupName =", "\n") + cut("function siteStatus", "\nconst certFor") + "\nreturn siteStatus({ id: 'x', status: 'live', kind: 'proxy' });");
const A = "172.28.0.12:18003", B = "192.168.1.246:18003";
const on = (group, machine) => (server, status, own) => ({ group, machine, server, status, own: !!own, detail: status === "down" ? "no reply" : "" });
const home = on("home", "haproxy"), office = on("office", "proxy"), home2 = on("home", "spare");
let fails = 0;
function says(what, rows, lead, text) {
  const got = siteStatus({ state: { groups: [{ id: "home", name: "Home" }, { id: "office", name: "Office" }] }, health: { x: rows } });
  const ok = got[0] === lead && got[1] === text;
  console.log((ok ? "ok   " : "FAIL ") + what + (ok ? "" : "  got: " + JSON.stringify(got))); if (!ok) fails++;
}
says("not applied", [], "idle", "Not live yet");
says("each location its own server", [home(A, "up", 1), office(B, "up", 1)], "up", "All 2 servers up");
says("one location's server down", [home(A, "down", 1), office(B, "up", 1)], "part", "1 of 2 servers down: " + A + " at Home, no reply");
says("both really down", [home(A, "down", 1), office(B, "down", 1)], "down", "All servers down: no reply");
says("the same private address at both", [home(A, "down", 1), office(A, "up", 1)], "part", "1 of 2 servers down: " + A + " at Home, no reply");
says("a location that isn't connected", [home(A, "up", 1), office(B, "unknown", 1)], "up", "1 of 2 servers up, 1 unknown");
says("down here, unknown there", [home(A, "down", 1), office(B, "unknown", 1)], "down", "1 of 2 servers down: " + A + " at Home, no reply");
says("nobody connected", [home(A, "unknown", 1), office(B, "unknown", 1)], "idle", "Status unknown");
says("a second machine that isn't connected", [home(A, "down", 1), home2(A, "unknown", 1)], "down", "Server down: no reply");
says("each machine reaches one of two shared servers", [home(A, "down"), home(B, "up"), office(A, "up"), office(B, "down")], "part",
  "Not reachable from every machine: " + A + ", no reply, only from haproxy; " + B + ", no reply, only from proxy");
says("shared servers down everywhere", [home(A, "down"), office(A, "down")], "down", "Server down: no reply");
says("paused servers don't count", [home(A, "up"), home(B, "off")], "up", "Server up");

// ---- the filters of the website list
const matches = new Function("S", cut("const list =", "\n") + cut("const groupName =", "\n") + cut("function siteStatus", "\npages.websites") + "\nreturn (s, f) => siteMatches(s, { ...noFilter, ...f });")(
  { state: { groups: [{ id: "home", name: "Home" }] }, certs: [], acme: { live: { error: "refused" } }, health: { broken: [home(A, "down")] } });
const site = (id, o) => ({ id, name: id, domains: [id + ".test"], groups: ["home"], status: "live", kind: "proxy", tls: "off", pool: { servers: [{ address: "10.0.0.1", port: 80 }] }, ...o });
const sites = [site("live", { tls: "acme" }), site("broken"), site("moved", { kind: "redirect", groups: ["office"], redirectTo: "https://new.test", pool: { servers: [] } }), site("resting", { status: "maintenance" }), site("gone", { status: "off" })];
function lists(what, f, want) {
  const got = sites.filter(s => matches(s, f)).map(s => s.id).join(" "), ok = got === want;
  console.log((ok ? "ok   " : "FAIL ") + what + (ok ? "" : "  got: " + got)); if (!ok) fails++;
}
lists("turned off websites are left out at first", {}, "live broken moved resting");
lists("also when searching", { q: "gone" }, "");
lists("every website", { status: "all" }, "live broken moved resting gone");
lists("only turned off", { status: "off" }, "gone");
lists("only live", { status: "live" }, "live broken moved");
lists("only the maintenance page", { status: "maintenance" }, "resting");
lists("a server or certificate problem", { status: "problem" }, "live broken");
lists("only redirects", { kind: "redirect" }, "moved");
lists("filters add up", { kind: "proxy", group: "home", status: "all", q: " 10.0.0.1:80 " }, "live broken resting gone");
process.exit(fails ? 1 : 0);
