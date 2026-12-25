// End-to-end test: a controller, three HAProxy machines at two locations, and a
// local certificate authority, all in throwaway containers.
// Needs Docker, Node, build/hadeck and the hadeck-test:* images; see test/run.sh.
const { execFileSync: x, spawnSync } = require("child_process");
const http = require("http"), https = require("https"), path = require("path"), tls = require("tls");
const root = path.resolve(__dirname, "..").replace(/\\/g, "/");
// "core" and "certs" are independent and can run at the same time.
const part = process.argv[2] || "core", B = part === "certs" ? 19000 : 18000;
const NET = "hadeck-e2e-" + part, names = ["ctl", "a1", "a2", "b1", "helper", "challtestsrv", "pebble"].map(n => NET + "-" + n);
const env = { ...process.env, MSYS_NO_PATHCONV: "1" };
const d = (...a) => x("docker", a, { encoding: "utf8", env, stdio: ["ignore", "pipe", "pipe"] }).trim();
const clean = () => { spawnSync("docker", ["rm", "-fv", ...names], { env }); spawnSync("docker", ["network", "rm", NET], { env }); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
let fails = 0, cookie = "", ca = []; // the certificates HTTPS websites are checked against
const ok = (c, m, extra) => { console.log((c ? "ok   " : "FAIL ") + m + (c || extra === undefined ? "" : "  got: " + JSON.stringify(extra))); if (!c) fails++; };

async function api(method, p, body) {
  const r = await fetch(`http://127.0.0.1:${B + 400}` + p, { method, headers: { "X-Hadeck": "1", cookie }, body: body === undefined ? undefined : JSON.stringify(body) });
  const c = r.headers.get("set-cookie"); if (c) cookie = c.split(";")[0];
  const j = await r.json(); j && typeof j === "object" && !Array.isArray(j) && (j._ = r.status);
  return j;
}
const state = () => api("GET", "/api/state");
async function until(what, fn, secs = 40) {
  for (const end = Date.now() + secs * 1000; Date.now() < end; await sleep(300)) { const v = await fn().catch(() => null); if (v) return v; }
  ok(false, "timed out waiting for " + what); return null;
}
async function apply(groups, takeover = []) {
  const r = await api("POST", "/api/apply", { groups, note: "e2e", takeover });
  if (r._ !== 200) return { error: r.error };
  const s = await until("rollout", async () => { const s = await state(); return groups.every(g => !s.groups[g].rollout.active) && s; }, 60);
  return s ? s.groups[groups[0]].rollout : { error: "timeout" };
}
function get(port, host, p = "/", o = {}) {
  return new Promise(res => {
    const m = o.tls ? https : http;
    const q = m.request({ host: "127.0.0.1", port, path: p, agent: false, servername: o.tls ? host : undefined, ca, cert: o.cert, key: o.key, headers: { host, ...o.headers }, timeout: 4000 }, r => {
      let b = ""; const cert = o.tls && r.socket.getPeerCertificate();
      r.on("data", c => b += c).on("end", () => { let j = null; try { j = JSON.parse(b); } catch {} res({ code: r.statusCode, h: r.headers, b, j, cert }); });
    });
    q.on("error", e => res({ code: 0, b: e.message, h: {} })).on("timeout", () => q.destroy(new Error("timeout"))).end();
  });
}
const srv = (address, port) => ({ address, port });
const site = (name, domains, groups, o = {}) => ({ name, domains, groups, status: "live", kind: "proxy", tls: "off", pool: { servers: [srv("helper", 8001)] }, ...o });

(async () => {
  clean();
  d("network", "create", NET);
  const ip = n => d("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", NET + "-" + n);
  let helperIP = "";
  const up = (n, args) => d("run", "-d", "--init", "--name", NET + "-" + n, "--hostname", n, "--network", NET, "--add-host", "hosts-only.lan:" + (helperIP || "127.0.0.1"), "--network-alias", n, ...args);
  up("helper", ["-v", root + "/test:/t:ro", "node:22-alpine", "node", "/t/helper.js"]);
  helperIP = ip("helper");
  up("challtestsrv", ["-p", `127.0.0.1:${B + 55}:8055`, "ghcr.io/letsencrypt/pebble-challtestsrv", "-defaultIPv6", ""]);
  up("pebble", ["-e", "PEBBLE_VA_NOSLEEP=1", "-e", "PEBBLE_WFE_NONCEREJECT=0", "-v", root + "/test/pebble.json:/p.json:ro", "ghcr.io/letsencrypt/pebble", "-config", "/p.json", "-dnsserver", "challtestsrv:8053"]);
  d("cp", NET + "-pebble:/test/certs/pebble.minica.pem", root + "/build/minica.pem");
  const bin = ["-v", root + "/build:/b:ro"];
  up("ctl", [...bin, "-p", `127.0.0.1:${B + 400}:8443`, "-e", "HADECK_HTTP=1", "-e", "SSL_CERT_FILE=/b/minica.pem", "-e", "HADECK_CLOUDFLARE_API=http://helper:8009", "-e", "HADECK_ALERT_MINUTE=1s", "hadeck-test:deb13", "/b/hadeck", "controller"]);
  const m = (n, img, a, b) => up(n, [...bin, "--cap-add", "NET_ADMIN", "-e", "HADECK_CLOUDFLARE_API=http://helper:8009", "-e", "HADECK_FAILOVER_MINUTE=3s", "-p", `127.0.0.1:${a}:80`, "-p", `127.0.0.1:${b}:443`, "hadeck-test:" + img, "sh", "-c", "while ! [ -f /var/lib/hadeck-agent/agent.json ]; do sleep .2; done; exec /b/hadeck agent"]);
  m("a1", "deb13", B + 81, B + 441); m("a2", "deb12", B + 82, B + 442); m("b1", "alpine", B + 83, B + 443);

  // ---- setup and sign-in
  await until("controller", async () => (await api("GET", "/api/session")).setup);
  ok((await state())._ === 401, "API refuses visitors who aren't signed in");
  ok((await fetch(`http://127.0.0.1:${B + 400}/api/login`, { method: "POST", body: "{}" })).status === 403, "requests without the custom header are refused");
  ok((await api("POST", "/api/setup", { code: "nope", password: "longenough1" }))._ === 403, "wrong setup code refused");
  const code = d("exec", NET + "-ctl", "cat", "/var/lib/hadeck/setup-code");
  ok((await api("POST", "/api/setup", { code, password: "longenough1" }))._ === 200, "setup code works");
  ok((await api("POST", "/api/setup", { code, password: "longenough2" }))._ === 403, "setup code works only once");

  ok((await api("DELETE", "/api/groups/..%2Fauth"))._ === 404 && !(await api("GET", "/api/session")).setup, "deleting a location can't delete other files");

  // ---- joining
  const office = (await api("POST", "/api/groups", { name: "Office" })).id;
  const tok = async g => (await api("POST", "/api/join", { group: g })).token;
  const t1 = await tok("main");
  d("exec", NET + "-a1", "/b/hadeck", "join", "ctl", t1);
  ok(spawnSync("docker", ["exec", NET + "-a2", "/b/hadeck", "join", "ctl", t1], { env }).status !== 0, "a join token can't be used twice");
  const t2 = await tok("main");
  ok(spawnSync("docker", ["exec", NET + "-a2", "/b/hadeck", "join", "ctl", "0".repeat(64) + t2.slice(64)], { env, encoding: "utf8" }).stderr.includes("not the controller"), "agent refuses a controller with the wrong fingerprint");
  d("exec", NET + "-a2", "/b/hadeck", "join", "ctl", t2);
  d("exec", NET + "-b1", "/b/hadeck", "join", "ctl:8444", await tok(office));
  let s = await until("machines", async () => { const s = await state(); return s.machines.filter(m => m.state !== "offline").length === 3 && s; });
  let r;
  const id = Object.fromEntries(s.machines.map(m => [m.name, m.id]));
  ok(s.machines.every(m => m.state === "takeover"), "machines with the distribution's own config ask before replacing it", s.machines.map(m => m.state));

  if (part === "certs") await certs(); else await core();
  console.log(fails ? `\n${fails} FAILED` : "\nall passed");
  if (!process.argv.includes("--keep")) clean();
  process.exit(fails ? 1 : 0);

  async function core() {
  const headerValue = 'it\'s "100%" $HOME %[src] \\ # x';
  // ---- first apply
  await api("POST", "/api/sites", site("Blog", ["blog.test", "www.blog.test"], ["main"], { tls: "cert", redirectHttps: true, hsts: true, paths: [{ path: "/api", strip: true, pool: { servers: [srv("helper", 8002)], healthPath: "/health" } }] }));
  await api("POST", "/api/sites", site("Wild", ["*.blog.test"], ["main"], { pool: { servers: [srv("helper", 8003)] } }));
  await api("POST", "/api/sites", site("Both", ["both.test"], ["main", office], { headers: [{ on: "request", action: "set", name: "Authorization", value: headerValue }, { on: "request", action: "remove", name: "X-Forwarded-Proto" }, { on: "response", action: "set", name: "X-Frame-Options", value: headerValue }, { on: "response", action: "remove", name: "Content-Type" }] }));
  ok(/can't be changed/.test((await api("POST", "/api/sites", site("Framing", ["framing.test"], [office], { headers: [{ on: "response", action: "remove", name: "Content-Length" }] }))).error), "headers that carry the message itself can't be changed");
  await api("POST", "/api/sites", site("Names", ["names.test"], ["main"], { errorPage: "<p>unseen", pool: { servers: [srv("helper", 8001), srv("helper", 8002), srv("hosts-only.lan", 8003)] } }));
  const applied = Date.now();
  const ownPage = '<!doctype html>\r\n<title>Zur\u00fcck "bald"</title>\n<p style=\'x\'>100% $HOME \\n # %[src] \u65e5\u672c</p> ', shown = n => ownPage.replaceAll("\r", "") + n;
  const broken = { "Refused": [srv("helper", 7999)], "Silent": [srv("10.255.255.1", 81)], "Nameless": [srv("nosuch.invalid", 80)], "Plain": [{ ...srv("helper", 8001), tls: true }] };
  for (const [n, servers] of Object.entries(broken)) await api("POST", "/api/sites", site(n, [n.toLowerCase() + ".test"], ["main"], { pool: { servers }, errorPage: ownPage + n }));
  await api("POST", "/api/sites", site("Failing", ["failing.test"], ["main"], { pool: { servers: [srv("helper", 8001)], healthPath: "/fail" } }));
  await api("POST", "/api/sites", site("Moved", ["moved.test"], [office], { kind: "redirect", redirectTo: "https://new.test/", redirectKeep: true, redirectCode: 308 }));
  await api("POST", "/api/sites", site("Down", ["down.test"], [office], { status: "maintenance", maintenancePage: ownPage + "Down" }));
  ok(/10000 at most/.test((await api("POST", "/api/sites", site("Long", ["long.test"], [office], { maintenancePage: "x".repeat(10001) }))).error), "a page too long for HAProxy to send is refused");
  await api("POST", "/api/sites", site("Private", ["private.test"], [office], { allow: ["203.0.113.0/24"] }));
  const pw = 'it\'s "$HOME" #1 \\ pässwörd';
  await api("POST", "/api/sites", site("Locked", ["locked.test"], ["main", office], { users: [{ name: "ann", password: pw }, { name: "bob", password: "bobs-password" }] }));
  await api("POST", "/api/sites", site("Limited", ["limited.test"], ["main", office], { limitRequests: 5, limitSeconds: 20, users: [{ name: "ann", password: pw }] }));
  ok(!JSON.stringify(await state()).includes("bobs-password"), "website passwords are only kept as hashes");
  const svc = (name, port, o = {}) => api("POST", "/api/services", { name, port, groups: ["main", office], pool: { servers: [srv("helper", 8001)] }, ...o });
  ok((await svc("Echo", 5000))._ === 200 && (await svc("Proxied", 5001, { pool: { servers: [srv("helper", 8100)] }, sendProxy: true, allow: [ip("ctl")] }))._ === 200, "services are saved");
  await svc("Closed", 5002, { allow: ["203.0.113.0/24"] });
  await svc("Dead", 5003, { pool: { servers: [srv("helper", 7999)] } });
  await svc("Resting", 5004, { status: "off" });
  ok(/already used by Echo/.test((await svc("Dup", 5000)).error) && /used by the websites/.test((await svc("Web", 443)).error), "a port can't be used twice");
  // On an IPv6 socket HAProxy sees IPv4 visitors as IPv6 ones.
  await api("PUT", "/api/groups/" + office, { ...(await state()).state.groups.find(g => g.id === office), ipv6: true, http3: true });
  const placed = (port, group) => ({ ...srv("helper", port), group });
  ok((await api("POST", "/api/sites", site("Split", ["split.test"], ["main", office], { pool: { servers: [placed(8001, "main"), placed(8002, office)] } })))._ === 200, "each location can have a server of its own");
  ok(/no server to use/.test((await api("POST", "/api/sites", site("Bare", ["bare.test"], ["main", office], { pool: { servers: [placed(8001, "main")] } }))).error), "a location without a server is refused");
  ok((await api("POST", "/api/sites", site("Dup", ["both.test"], [office])))._ === 400, "duplicate domain at one location refused");
  // A certificate authority for visitors, one visitor of it, and a stranger with a certificate of their own making.
  const ssl = (...a) => d("exec", NET + "-ctl", "openssl", ...a), ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"], pemOf = f => d("exec", NET + "-ctl", "cat", "/tmp/" + f) + "\n";
  ssl("req", "-x509", ...ec, "-keyout", "/tmp/ca.key", "-out", "/tmp/ca.pem", "-subj", "/CN=Visitors", "-days", "2");
  ssl("req", ...ec, "-keyout", "/tmp/ann.key", "-out", "/tmp/ann.csr", "-subj", "/CN=ann");
  ssl("x509", "-req", "-in", "/tmp/ann.csr", "-CA", "/tmp/ca.pem", "-CAkey", "/tmp/ca.key", "-CAcreateserial", "-out", "/tmp/ann.pem", "-days", "1");
  ssl("req", "-x509", ...ec, "-keyout", "/tmp/eve.key", "-out", "/tmp/eve.pem", "-subj", "/CN=eve", "-days", "1");
  const ann = { tls: 1, cert: pemOf("ann.pem"), key: pemOf("ann.key") }, eve = { tls: 1, cert: pemOf("eve.pem"), key: pemOf("eve.key") };
  const vault = site("Vault", ["vault.blog.test"], ["main"], { tls: "cert", clientCert: true });
  ok(/add the certificate authorities/.test((await api("POST", "/api/sites", vault)).error), "a website can't ask for client certificates before the location knows which to accept");
  r = await api("PUT", "/api/groups/main", { ...(await state()).state.groups.find(g => g.id === "main"), clientCAs: pemOf("ca.key") + pemOf("ca.pem") });
  ok(/private key/.test(r.error), "a private key among the certificate authorities is refused", r);
  ok(/not an authority/.test((await api("PUT", "/api/groups/main", { ...(await state()).state.groups.find(g => g.id === "main"), clientCAs: pemOf("ann.pem") })).error), "a visitor's certificate isn't taken for an authority");
  await api("PUT", "/api/groups/main", { ...(await state()).state.groups.find(g => g.id === "main"), requests: true, http3: true, clientCAs: pemOf("ca.pem") });
  ok((await api("POST", "/api/sites", vault))._ === 200, "then it can");
  // An HTTPS website for visits that the counts of Blog's requests, further down, mustn't see.
  await api("POST", "/api/sites", site("Open", ["open.blog.test"], ["main"], { tls: "cert" }));
  const own = (await api("POST", "/api/certs/selfsigned", { domains: ["blog.test", "*.blog.test"] })).id;
  ca = [d("exec", NET + "-ctl", "cat", `/var/lib/hadeck/certs/${own}.pem`)];
  r = await apply(["main"]);
  ok(/Confirm replacing/.test(r.error), "apply without confirming replacement is refused", r);
  r = await apply(["main", office], Object.values(id));
  ok(r.error === "" && r.machines.every(m => m.state === "done"), "first apply succeeds on every machine", r);
  s = await until("current", async () => { const s = await state(); return s.machines.every(m => m.state === "current") && s; });
  ok(s && Object.values(s.groups).every(g => !g.pending), "nothing left to apply");
  ok(d("exec", NET + "-a1", "sh", "-c", "ls /var/lib/hadeck-agent/backups | wc -l") === "1", "the replaced config was backed up");

  // ---- traffic
  for (const [n, p, q] of [["a1", B + 81, B + 441], ["a2", B + 82, B + 442]]) {
    r = await get(p, "blog.test", "/x?y=1");
    ok(r.code === 301 && r.h.location === "https://blog.test/x?y=1", n + " redirects to HTTPS", r.h.location);
    r = await get(q, "www.blog.test", "/x", { tls: 1, headers: { "x-forwarded-for": "6.6.6.6" } });
    ok(r.j?.name === "one" && r.j.proto === "https" && !/6\.6/.test(r.j.xff), n + " serves HTTPS and ignores a forged visitor address", r.j);
    ok(!!r.h["strict-transport-security"] && r.cert.subject.CN === "blog.test", n + " sends HSTS and the right certificate");
    r = await get(q, "blog.test", "/api/users", { tls: 1 });
    ok(r.j?.name === "two" && r.j.url === "/users", n + " routes and strips /api", r.j);
    r = await get(q, "blog.test", "/apiary", { tls: 1 });
    ok(r.j?.name === "one", n + " doesn't confuse /apiary with /api", r.j);
    r = await get(p, "other.blog.test");
    ok(r.j?.name === "three", n + " matches the wildcard", r.j);
  }
  ok((await get(B + 83, "both.test")).j?.name === "one", "website at two locations works at the second");
  ok((await get(B + 81, "split.test")).j?.name === "one" && (await get(B + 83, "split.test")).j?.name === "two", "each location sends visitors to its own server");
  ok((await get(B + 83, "blog.test")).code === 404, "a website is absent from locations it isn't assigned to");
  r = await get(B + 83, "moved.test", "/a?b=c");
  ok(r.code === 308 && r.h.location === "https://new.test/a?b=c", "redirect website keeps the path", r.h);
  for (const [n, p] of [["a1", B + 81], ["a2", B + 82], ["b1", B + 83]]) {
    r = await get(p, "both.test");
    ok(r.j?.auth === headerValue && r.j.proto === undefined && r.h["x-frame-options"] === headerValue && !r.h["content-type"], n + " sets and removes the website's headers both ways", [r.j, r.h]);
  }
  r = await get(B + 81, "names.test");
  ok(r.j?.auth === undefined && r.j.proto === "http" && !r.h["x-frame-options"] && r.h["content-type"] === "application/json", "other websites keep their headers", [r.j, r.h]);
  for (const [n, q] of [["a1", B + 441], ["a2", B + 442]]) {
    r = await get(q, "vault.blog.test", "/", { tls: 1 });
    ok(r.code === 403 && /needs a client certificate/.test(r.b), n + " turns away visitors without a client certificate", r);
    r = await get(q, "vault.blog.test", "/", eve);
    ok(r.code === 403 && /not accepted/.test(r.b), n + " turns away a certificate from an unknown authority", r);
    r = await get(q, "vault.blog.test", "/", ann);
    ok(r.code === 200 && r.j?.name === "one", n + " lets in a visitor with a certificate from the location's authority", r);
    r = await get(q, "open.blog.test", "/x", eve);
    ok(r.code === 200 && r.j?.name === "one", n + " serves its other websites whatever certificate a visitor sends", r);
  }
  // HTTP/3 depends on how each system built its HAProxy, so the machines may differ.
  const h3 = (n, domain) => spawnSync("docker", ["run", "--rm", "--network", NET, "-v", root + "/test:/t:ro", "python:3-slim", "sh", "-c", `pip install -q --root-user-action ignore aioquic && python /t/h3.py ${NET}-${n} 443 ${domain}`], { env, encoding: "utf8" }).stdout.trim();
  s = await state();
  const can = Object.fromEntries(s.machines.map(m => [m.name, m.http3 === "yes" || m.http3 === "limited"]));
  console.log("     HTTP/3: " + s.machines.map(m => `${m.name} (HAProxy ${m.live.version}) ${m.http3} ${m.http3Why}`).join("; "));
  ok(can.a1 || can.a2, "at least one machine's HAProxy can serve HTTP/3", s.machines.map(m => [m.name, m.http3, m.http3Why]));
  ok(s.machines.every(m => can[m.name] === !m.http3Why), "a machine that can't says why", s.machines.map(m => [m.name, m.http3, m.http3Why]));
  for (const [n, q] of [["a1", B + 441], ["a2", B + 442]]) {
    r = await get(q, "open.blog.test", "/x", { tls: 1 });
    const udp = d("exec", NET + "-" + n, "sh", "-c", "grep -ci ':01BB ' /proc/net/udp || true") !== "0";
    ok(r.code === 200 && (r.h["alt-svc"] === 'h3=":443"; ma=86400') === can[n] && udp === can[n], n + (can[n] ? " offers HTTP/3 and listens for it" : " serves its websites without HTTP/3"), [r.code, r.h["alt-svc"], udp]);
    if (!can[n]) continue;
    r = h3(n, "open.blog.test");
    ok(/^200 .*"name":"one".*"proto":"https"/.test(r), n + " answers a request over HTTP/3", r);
    ok(/^403 This website needs a client certificate/.test(h3(n, "vault.blog.test")), n + " asks for client certificates over HTTP/3 too");
  }
  ok(!(await get(B + 81, "names.test")).h["alt-svc"] && !d("exec", NET + "-b1", "cat", "/etc/haproxy/haproxy.cfg").includes("quic"), "HTTP/3 isn't offered without HTTPS");
  r = await get(B + 83, "down.test");
  ok(r.code === 503 && r.b === shown("Down") && r.h["content-type"] === "text/html; charset=utf-8" && r.h["retry-after"] === "300", "maintenance shows the website's own page", r);
  for (const [n, p] of [["a1", B + 81], ["a2", B + 82]]) {
    r = await get(p, "refused.test");
    ok(r.code === 503 && r.b === shown("Refused") && r.h["cache-control"] === "no-store", n + " shows the website's own page when its server can't be reached", r);
  }
  r = await get(B + 81, "names.test", "/fail");
  ok(r.code === 500 && r.j?.url === "/fail", "an error a server sends itself is passed on", r);
  ok((await get(B + 83, "private.test")).code === 403, "address allowlist");
  const tcp = (n, port) => spawnSync("docker", ["exec", NET + "-ctl", "curl", "-s", "-m", "5", `http://${n}:${port}/`], { env, encoding: "utf8" });
  for (const n of ["a1", "a2", "b1"]) {
    r = tcp(n, 5000).stdout;
    ok(/"name":"one"/.test(r) && !/xff|proto/.test(r), n + " passes a TCP port on unchanged", r);
    r = tcp(n, 5001).stdout;
    ok(r === "for " + ip("ctl"), n + " lets allowed addresses in and reports them to the server", r);
    ok(tcp(n, 5002).stdout === "" && tcp(n, 5004).status === 7, n + " keeps others out, and doesn't open a service that's off");
  }
  const basic = (u, p) => ({ headers: { authorization: "Basic " + Buffer.from(u + ":" + p).toString("base64") } });
  for (const [n, p] of [["a1", B + 81], ["a2", B + 82], ["b1", B + 83]]) {
    r = await get(p, "locked.test");
    ok(r.code === 401 && /^Basic /.test(r.h["www-authenticate"]) && !r.j, n + " asks for a password", r.code);
    ok((await get(p, "locked.test", "/", basic("ann", "bobs-password"))).code === 401 && (await get(p, "locked.test", "/", basic("eve", pw))).code === 401, n + " refuses a wrong password or name");
    r = await get(p, "locked.test", "/", basic("ann", pw));
    ok(r.j?.name === "one" && !r.j.auth && (await get(p, "locked.test", "/", basic("bob", "bobs-password"))).code === 200, n + " lets the right ones in, and keeps the password from the server", r.j || r.code);
    const codes = []; for (let i = 0; i < 7; i++) { r = await get(p, "limited.test", "/", basic("ann", i < 3 ? "guess" : pw)); codes.push(r.code); }
    ok(codes.join() === "401,401,401,200,200,429,429" && r.h["retry-after"] === "20", n + " limits a visitor, wrong passwords included", codes);
    const other = spawnSync("docker", ["exec", NET + "-ctl", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Host: limited.test", "http://" + n + "/"], { env, encoding: "utf8" }).stdout;
    ok(other === "401" && (await get(p, "both.test")).code === 200, n + " leaves other visitors and websites alone", other);
  }
  await api("PUT", "/api/sites/locked", (await state()).state.sites.find(x => x.id === "locked"));
  ok(!(await state()).groups.main.pending, "saving without typing a password keeps it");
  ok(d("exec", NET + "-a1", "stat", "-c", "%a", "/etc/haproxy/haproxy.cfg") === "600", "other users on the machine can't read the hashes");
  ok(d("exec", NET + "-b1", "ls", "/var/lib/hadeck-agent/certs") === "_default.pem", "certificates aren't sent where they aren't needed");
  s = await until("health", async () => { const s = await state(); return s.health.blog?.length === 4 && s.health.blog.every(h => h.status === "up") && s; });
  ok(!!s, "server health reaches the controller");

  // ---- traffic and recent requests
  // The visit must come after HAProxy has stopped using the server, or it gets an answer.
  await until("failing down", async () => { const h = (await state()).health.failing; return h?.length && h.every(x => x.status === "down"); });
  await get(B + 81, "failing.test", "/fail?secret=1");
  const count = async (id, range) => (await api("GET", `/api/traffic/${id}?range=${range}`)).bars.reduce((a, b) => a.map((v, i) => v + b[i + 1]), [0, 0, 0, 0]);
  r = await until("traffic", async () => { const c = await count("blog", "day"); return c[0] >= 6 && c; });
  // Two machines, each with three answers from the servers. Redirects don't count.
  ok(r && r[0] === 6 && r[2] === 0 && (await count("blog", "week"))[0] === 6, "requests are counted per website, over all machines and paths", r);
  r = await until("failed request counted", async () => { const c = await count("failing", "day"); return c[2] > 0 && c; });
  ok(r && r[0] === 1 && (await state()).traffic.failing.join() === "1,1", "failures are counted too", r);
  ok((await api("GET", "/api/traffic/blog?range=x"))._ === 400, "an unknown time range is refused");
  r = await api("GET", "/api/requests/blog");
  ok(r.requests.length === 8 && r.machines.length === 2 && r.requests.every(x => ["a1", "a2"].includes(x.machine) && /^\d+\.\d+\.\d+\.\d+$/.test(x.visitor)), "recent requests come from every machine", r);
  ok(r.requests.some(x => x.status === 301 && !x.server && x.path === "/x?…") && r.requests.some(x => x.status === 200 && x.server === "helper:8002" && x.path === "/api/users"), "and say what was asked and who answered, without what follows the question mark", r.requests);
  r = (await api("GET", "/api/requests/failing")).requests;
  ok(r.length === 1 && r[0].status === 503 && /connect/.test(r[0].why), "and why a request failed", r);
  r = await api("GET", "/api/requests/moved");
  ok(r.machines.length === 1 && r.machines[0].off && !r.requests.length, "nothing is recorded where it's turned off", r);

  // ---- alerts; here a "minute" lasts a second
  const mails = async (path = "/") => JSON.parse(d("exec", NET + "-ctl", "curl", "-s", "http://helper:8026" + path)).map(m => m.replace(/=\r\n/g, "").replace(/=([0-9A-F]{2})/g, (_, x) => String.fromCharCode(parseInt(x, 16))));
  const mailed = (what, re) => until(what, async () => (await mails()).find(m => re.test(m)), 60);
  const alerts = { on: true, server: "helper", port: 8025, security: "none", user: "", from: "hadeck@example.com", to: ["me@example.com"], minutes: 3 };
  ok((await api("PUT", "/api/alerts", { ...alerts, to: [] }))._ === 400 && (await api("PUT", "/api/alerts", { ...alerts, user: "me", password: "secret" }))._ === 400, "incomplete or unsafe alert settings are refused");
  ok((await api("POST", "/api/alerts/test", { ...alerts, port: 7999 }))._ === 400, "a test email says when it can't be sent");
  ok((await api("POST", "/api/alerts/test", alerts))._ === 200 && (await mails()).some(m => /Subject: hadeck: test email/.test(m)), "a test email arrives");
  ok((await api("PUT", "/api/alerts", { ...alerts, on: false, server: "helper", port: 465, security: "tls", user: "me", password: "mail-secret" }))._ === 200 && (await state()).alerts.hasPassword && !JSON.stringify(await state()).includes("mail-secret"), "the mail password isn't sent back to the browser");
  ok(/again/.test((await api("PUT", "/api/alerts", { ...alerts, on: false, server: "elsewhere", port: 465, security: "tls", user: "me" })).error), "a saved mail password isn't sent to another server");
  await api("PUT", "/api/alerts", alerts);
  r = await mailed("alert about a server", /Refused: server helper:7999 is down/);
  ok(/Connection refused/.test(r) && /Seen from a1 at [^,]*, a2 at /.test(r) && !/both|blog/i.test(r), "an email says which servers are down and why", r);

  // ---- bad changes
  s = await state();
  let blog = s.state.sites.find(x => x.id === "blog");
  await api("PUT", "/api/sites/blog", { ...blog, pool: { ...blog.pool, customLines: "not-a-directive" } });
  r = await apply(["main"]);
  ok(/rejected/.test(r.error) && /not-a-directive/.test(r.output), "HAProxy's own test blocks a bad directive", r);
  ok((await get(B + 441, "blog.test", "/", { tls: 1 })).code === 200, "still serving after the refused change");
  await api("PUT", "/api/sites/blog", blog);

  // a2 can't open port 9999, so a1 must go back too
  d("exec", "-d", NET + "-a2", "/b/hadeck", "controller", "-data", "/tmp/x", "-listen", ":9999", "-agent-listen", ":9998", "-acme-listen", "127.0.0.1:9997");
  await sleep(500);
  const main = s.state.groups.find(g => g.id === "main");
  await api("PUT", "/api/groups/main", { ...main, httpPort: 9999 });
  r = await apply(["main"]);
  const st = Object.fromEntries((r.machines || []).map(m => [m.id, m.state]));
  ok(r.error && st[id.a1] === "undone" && st[id.a2] === "failed", "failure on the second machine undoes the first", r);
  ok((await get(B + 81, "both.test")).code === 200 && (await get(B + 82, "both.test")).code === 200, "both machines still serve the old config");
  s = await state();
  ok(s.groups.main.pending, "the failed change is still a draft");
  await api("POST", "/api/discard");
  ok(!(await state()).groups.main.pending, "discard returns to what's applied");

  // ---- offline machine catches up
  d("stop", "-t", "2", NET + "-a2");
  await until("a2 offline", async () => (await state()).machines.find(m => m.name === "a2").state === "offline");
  await api("POST", "/api/sites", site("Late", ["late.test"], ["main"], { pool: { servers: [srv("helper", 8002)] } }));
  r = await apply(["main"]);
  ok(r.error === "" && r.machines.find(m => m.id === id.a2).state === "offline", "apply goes ahead with one machine offline", r);
  ok(!!await mailed("alert about a machine", /a2 at \S+.* isn't connected/), "an email says that a machine went offline");
  ok((await state()).health.late.find(h => h.machine === "a2")?.status === "unknown", "a server isn't called down because a machine is offline");
  d("start", NET + "-a2");
  ok(!!await until("catch-up", async () => (await get(B + 82, "late.test")).j?.name === "two"), "the machine catches up when it returns");

  ok(!!await mailed("all-clear", /Fixed[^]*a2 at .* is connected again/), "and that it's back");
  await sleep(Math.max(0, 45000 - (Date.now() - applied)));
  s = await state();
  ok(s.health.names.filter(h => h.machine === "a1").every(h => h.status === "up"), "servers sharing a name, or named only in /etc/hosts, stay up", s.health.names);

  s = await until("own servers", async () => { const s = await state(); return s.health.split?.length === 3 && s.health.split.every(h => h.status === "up") && s; }) || s;
  ok(s.health.split.every(h => h.own && h.server === (h.machine === "b1" ? "helper:8002" : "helper:8001")), "each machine answers only for the servers at its location", s.health.split);

  s = await until("service health", async () => { const s = await state(); return s.health["tcp/echo"].length === 3 && s.health["tcp/echo"].every(h => h.status === "up") && s.health["tcp/dead"].every(h => h.status === "down" && h.detail === "connection refused") && s; });
  ok(!!s, "service health reaches the controller");
  for (const n of ["a1", "a2", "b1"]) {
    const masters = d("exec", NET + "-" + n, "sh", "-c", 'for p in /proc/[0-9]*; do grep -q "^Name:.haproxy" $p/status 2>/dev/null && grep "^PPid" $p/status; done; true').split("\n").filter(l => /\t1$/.test(l));
    ok(!masters.length, n + " left no HAProxy running from the replaced configuration", masters);
  }
  for (const [n, why] of [["refused", "connection refused"], ["silent", /^(no reply|no route to host)$/], ["nameless", "its name can't be looked up"], ["plain", "HTTPS connection to it failed"], ["failing", "health check page returned 500"]]) {
    // Right after a reload HAProxy hasn't finished its first check yet.
    s = await until(n + " down", async () => { const s = await state(); return s.health[n]?.every(h => h.status === "down") && s; }) || await state();
    const got = s.health[n].map(h => h.status + " " + h.detail);
    ok(s.health[n].every(h => h.status === "down" && (why.test ? why.test(h.detail) : why === h.detail)), "says why a server is down: " + n, got);
  }

  // ---- outside edits
  d("exec", NET + "-b1", "sh", "-c", "echo '# edit' >> /etc/haproxy/haproxy.cfg");
  await mails("/mail-down");
  ok(!!await until("edit noticed", async () => (await state()).machines.find(m => m.name === "b1").state === "takeover"), "an edit made on the machine is noticed");
  ok(!!await until("mail trouble shown", async () => /try later/.test((await state()).alerts.failed)), "settings show that an alert couldn't be sent");
  await mails("/mail-up");
  ok(!!await mailed("late alert", /b1 at .* isn't running the latest configuration/), "and it's sent once the mail server works again");
  ok((await api("POST", `/api/machines/${id.b1}/retry`, { takeover: true }))._ === 200, "and can be replaced");

  // ---- history, removal, controller outage
  const h = await api("GET", "/api/history");
  ok(h.length === 2, "history has every apply", h.length);
  await api("POST", `/api/history/${h[h.length - 1].id}/restore`);
  ok(!(await state()).state.sites.some(x => x.id === "late"), "an old version can be restored to the draft");
  ok((await get(B + 81, "late.test")).code === 200, "restoring doesn't touch live websites");
  await api("DELETE", "/api/machines/" + id.b1);
  await sleep(1000);
  ok((await state()).machines.length === 2, "a removed machine stays out");
  d("restart", "-t", "2", NET + "-ctl");
  ok((await get(B + 81, "both.test")).code === 200, "websites work while the controller restarts");
  const about = async () => (await mails()).filter(m => /New problems[^]*Refused: server/.test(m)).length, before = await about();
  await until("controller", async () => (await api("GET", "/api/session"))._);
  ok((await api("POST", "/api/login", { password: "wrong" }))._ === 403 && (await api("POST", "/api/login", { password: "longenough1" }))._ === 200, "sign-in after restart");
  ok(!!await until("reconnect", async () => (await state()).machines.every(m => m.state === "current")), "agents reconnect by themselves");
  await sleep(5000);
  ok(before > 0 && await about() === before, "a restart doesn't repeat alerts", [before, await about()]);
  ok((await count("blog", "day"))[0] >= 6, "traffic survives a restart");

  // ---- two-factor sign-in
  const totp = (secret, step) => {
    const bits = [...secret].map(c => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
    const msg = Buffer.alloc(8); msg.writeBigInt64BE(BigInt(step));
    const m = require("crypto").createHmac("sha1", Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)))).update(msg).digest();
    return String((m.readUInt32BE(m[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
  };
  const password = "longenough1", key = (await api("POST", "/api/twofactor/new", { password })).secret, step = Math.floor(Date.now() / 30000);
  r = await api("POST", "/api/twofactor/on", { code: totp(key, step) });
  ok(r.recovery?.length === 8 && (await state()).twoFactor, "two-factor sign-in can be turned on", r);
  cookie = "";
  ok((await api("POST", "/api/login", { password })).needCode && (await state())._ === 401, "the password alone doesn't sign in any more");
  ok((await api("POST", "/api/login", { password, code: totp(key, step + 1) }))._ === 200 && (await state())._ === 200, "with a code from the phone it does");
  cookie = "";
  const code2 = d("exec", NET + "-ctl", "/b/hadeck", "reset-password").match(/[0-9a-f-]{19}/)[0];
  ok((await api("POST", "/api/setup", { code: code2, password }))._ === 200 && !(await state()).twoFactor, "resetting the password turns it off");
  for (let i = 0; i < 5; i++) await api("POST", "/api/login", { password: "wrong" });
  ok((await api("POST", "/api/login", { password: "longenough1" }))._ === 429, "repeated wrong passwords are locked out");
  }

  async function certs() {
  // ---- certificates
  await fetch(`http://127.0.0.1:${B + 55}/set-default-ipv4`, { method: "POST", body: JSON.stringify({ ip: ip("a1") }) });
  await api("PUT", "/api/settings", { acmeEmail: "a@example.com", acmeAgree: true, acmeDirectory: "https://pebble:14000/dir" });
  ok((await api("PUT", "/api/cloudflare", { token: "bad" }))._ === 400, "bad Cloudflare token refused");
  ok((await api("PUT", "/api/cloudflare", { token: "good-token" })).zones?.[0] === "dns.test", "Cloudflare token accepted");
  await api("POST", "/api/sites", site("Auto", ["auto.test"], ["main"], { tls: "acme", redirectHttps: true }));
  await api("POST", "/api/sites", site("Dns", ["dns.test", "*.dns.test"], ["main", office], { tls: "acme-dns" }));
  r = await apply(["main", office], Object.values(id));
  ok(r.error === "", "apply websites with automatic certificates", r);
  ca = [d("exec", NET + "-ctl", "curl", "-s", "--cacert", "/b/minica.pem", "https://pebble:15000/roots/0")];
  const issued = (port, host) => until("certificate for " + host, async () => /Pebble/.test((await get(port, host, "/", { tls: 1 })).cert?.issuer?.CN), 60);
  const all = await Promise.all([issued(B + 441, "auto.test"), issued(B + 442, "auto.test"), issued(B + 441, "dns.test"), issued(B + 443, "sub.dns.test")]);
  ok(all[0] && all[1], "HTTP certificate is issued and reaches both machines", (await state()).acme);
  ok(all[2] && all[3], "Cloudflare DNS wildcard certificate reaches both locations", (await state()).acme);
  s = await until("settled", async () => { const s = await state(); return s.machines.every(m => m.state === "current") && Object.values(s.groups).every(g => !g.pending && !g.rollout.active) && s; });
  ok(!!s, "no unapplied changes after issuing");
  const left = d("exec", NET + "-ctl", "curl", "-s", "-H", "Authorization: Bearer good-token", "http://helper:8009/left");
  ok(JSON.parse(left).result === 0, "DNS records are cleaned up", left);

  // ---- a shared address
  const vip = ip("a1").replace(/\d+$/, "250"), main = (await state()).state.groups.find(g => g.id === "main");
  const share = a => api("PUT", "/api/groups/main", { ...main, sharedAddress: a });
  await share("10.99.0.1");
  r = await apply(["main"]);
  ok(/isn't in any network/.test(r.error), "an address from another network is refused", r);
  await share(ip("a2"));
  r = await apply(["main"]);
  ok(/already belongs to this machine/.test(r.error), "a machine's own address is refused", r);
  await share(vip);
  await api("POST", "/api/sites", site("Plain", ["plain.test"], ["main"]));
  r = await apply(["main"]);
  ok(r.error === "", "apply a shared address", r);
  const visit = () => /"name":"one"/.test(spawnSync("docker", ["exec", NET + "-ctl", "curl", "-s", "-m", "1", "-H", "Host: plain.test", "http://" + vip + "/"], { env, encoding: "utf8" }).stdout);
  const holders = async () => (await state()).machines.filter(m => m.state !== "offline" && m.share?.holds).map(m => m.name);
  const one = async not => { const h = await holders(); return h.length === 1 && h[0] !== not && h[0]; };
  const first = await until("one holder", one);
  ok(first && visit(), "exactly one machine has it, and websites work there");
  // Its HAProxy keeps dying, while the machine itself is fine.
  d("exec", "-d", NET + "-" + first, "sh", "-c", "end=$(($(date +%s)+20)); while [ $(date +%s) -lt $end ]; do for p in /proc/[0-9]*; do grep -q '^Name:.haproxy' $p/status 2>/dev/null && kill -9 ${p#/proc/}; done; sleep .1; done");
  let t = Date.now();
  const second = await until("takeover after HAProxy fails", () => one(first));
  ok(second && !!await until("website on the shared address", async () => visit()), "another machine takes over when HAProxy stops");
  await sleep(Math.max(0, 24000 - (Date.now() - t)));
  ok(await one() === second, "it stays there when the first machine recovers", await holders());
  d("kill", NET + "-" + second); t = Date.now();
  while (!visit() && Date.now() - t < 30000);
  ok(Date.now() - t < 10000, "and moves within seconds when the whole machine stops", Date.now() - t);
  console.log("     took " + (Date.now() - t) + " ms");
  d("start", NET + "-" + second);
  await until("both back", async () => (await state()).machines.every(m => m.state === "current"));

  // Moving the holder to a location without a configuration of its own.
  const spare = (await api("POST", "/api/groups", { name: "Spare" })).id, mover = await until("a holder", one);
  const machine = (await state()).machines.find(m => m.name === mover);
  await api("PUT", "/api/machines/" + machine.id, { name: mover, group: spare });
  ok(!!await until("the other one has it", () => one(mover)) && !!await until("website still there", async () => visit()), "a machine that leaves gives the shared address up");
  await api("PUT", "/api/machines/" + machine.id, { name: mover, group: "main" });
  await until("it is back", async () => (await state()).machines.every(m => m.state === "current"));
  await share("");
  r = await apply(["main"]);
  ok(r.error === "" && !!await until("release", async () => !(await holders()).length && !visit()), "turning it off releases it", r);

  // ---- failover to another location
  const pub = { main: ip("a1"), [office]: ip("b1") };
  for (const g of (await state()).state.groups.filter(g => pub[g.id])) await api("PUT", "/api/groups/" + g.id, { ...g, publicAddress: pub[g.id] });
  ok((await api("PUT", "/api/groups/main", { ...main, sharedAddress: "", publicAddress: "127.0.0.1" }))._ === 400, "a public address that isn't one is refused");
  ok((await api("PUT", "/api/failover-token", { token: "bad" }))._ === 400 && (await api("PUT", "/api/failover-token", { token: "good-token" })).zones?.[0] === "dns.test", "the failover token is checked");
  const cf = (p, body) => JSON.parse(d("exec", NET + "-ctl", "curl", "-s", "-H", "Authorization: Bearer good-token", ...(body ? ["-d", JSON.stringify(body)] : []), "http://helper:8009" + p)).result;
  const points = () => cf("/zones/z1/dns_records")[0].content;
  cf("/seed", [{ id: "r1", type: "A", name: "fail.dns.test", content: pub.main, ttl: 60 }]);
  const failing = { failover: { main: "main", backup: office, manual: false } };
  ok((await api("POST", "/api/sites", site("Nowhere", ["nowhere.dns.test"], ["main"], failing)))._ === 400, "failover needs the website at both locations");
  const fo = (await api("POST", "/api/sites", site("Fail", ["fail.dns.test"], ["main", office], failing))).id;
  r = await apply(["main", office]);
  ok(r.error === "", "apply a website with failover", r);
  const view = async () => (await state()).failover[fo];
  ok(!!await until("watching", async () => { const v = await view(); return v?.at === "main" && v.mainOk && v.watching === 1 && !v.error; }), "the backup location watches the main one", await view());
  ok(!JSON.stringify(await state()).includes("good-token") && !d("exec", NET + "-a1", "ls", "/var/lib/hadeck-agent").includes("failover.json") && d("exec", NET + "-b1", "cat", "/var/lib/hadeck-agent/failover.json").includes("good-token"), "only the backup location's machines get the token, and the browser doesn't");
  const mailed = (what, re) => until(what, async () => JSON.parse(d("exec", NET + "-ctl", "curl", "-s", "http://helper:8026/")).find(m => re.test(m)), 60);
  ok((await api("PUT", "/api/alerts", { on: true, server: "helper", port: 8025, security: "none", user: "", from: "hadeck@example.com", to: ["me@example.com"], minutes: 3 }))._ === 200, "email alerts are on");
  d("stop", "-t", "1", NET + "-a1"); t = Date.now();
  ok(!!await until("DNS to switch", async () => points() === pub[office]), "DNS switches to the backup location when the main one stops answering", points());
  ok(!!await mailed("email about the switch", /fail\.dns\.test switched to Office/) && (await view()).at === "backup", "and an email says so", await view());
  d("start", NET + "-a1"); t = Date.now();
  // The wait is 15 seconds here, counted from the start of the first check that got an answer, and a check takes up to 8.
  ok(!!await until("DNS to go back", async () => points() === pub.main) && Date.now() - t > 6000, "it goes back once the main location has worked for a while", Date.now() - t);
  ok(!!await mailed("email about going back", /fail\.dns\.test is back at Main/), "and an email says that too");

  }
})().catch(e => { console.error(e.stderr || e); process.exit(1); });
