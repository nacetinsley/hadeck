// Stand-ins used by e2e.sh: echo web servers and a fake Cloudflare API that
// publishes records to pebble-challtestsrv.
const http = require("http");
for (const [port, name] of [[8001, "one"], [8002, "two"], [8003, "three"]])
  http.createServer((q, s) => { s.setHeader("content-type", "application/json"); if (q.url === "/fail") s.statusCode = 500; s.end(JSON.stringify({ name, url: q.url, auth: q.headers.authorization, host: q.headers.host, xff: q.headers["x-forwarded-for"], proto: q.headers["x-forwarded-proto"] }) + "\n"); }).listen(port);
// Says whether a connection began with the PROXY protocol, and for whom.
require("net").createServer(c => c.on("error", () => {}).once("data", d => {
  const proxied = d.subarray(0, 12).toString("hex") === "0d0a0d0a000d0a515549540a" && d[13] >> 4;
  c.end("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + (proxied === 1 ? "for " + d.subarray(16, 20).join(".") : proxied === 2 ? "for " + d.subarray(28, 32).join(".") : "plain"));
})).listen(8100);
// Keeps the emails it receives, and refuses them while /mail-down is on.
const mails = []; let mailDown = false;
require("net").createServer(c => {
  let buf = "", data = false;
  c.on("error", () => {}).write("220 helper\r\n");
  c.on("data", d => {
    buf += d;
    for (;;) {
      if (data) { const i = buf.indexOf("\r\n.\r\n"); if (i < 0) return; mails.push(buf.slice(0, i)); buf = buf.slice(i + 5); data = false; c.write("250 kept\r\n"); continue; }
      const i = buf.indexOf("\r\n"); if (i < 0) return;
      const l = buf.slice(0, i).toUpperCase(); buf = buf.slice(i + 2);
      if (l.startsWith("DATA")) { data = true; c.write("354 go on\r\n"); } else if (l.startsWith("QUIT")) c.end("221 bye\r\n");
      else c.write(l.startsWith("MAIL") && mailDown ? "451 try later\r\n" : "250 ok\r\n");
    }
  });
}).listen(8025);
http.createServer((q, s) => { if (q.url.startsWith("/mail-")) mailDown = q.url === "/mail-down"; s.end(JSON.stringify(mails)); }).listen(8026);
const recs = {}, addrs = []; let n = 0;
http.createServer((q, s) => {
  let b = ""; q.on("data", d => b += d).on("end", async () => {
    const ok = r => s.end(JSON.stringify({ success: true, errors: [], result: r }));
    if (q.headers.authorization !== "Bearer good-token") { s.statusCode = 403; return s.end('{"success":false,"errors":[{"message":"Invalid API token"}]}'); }
    const u = new URL(q.url, "http://x");
    if (u.pathname === "/zones") { const w = u.searchParams.get("name"); return ok(!w || w === "dns.test" ? [{ id: "z1", name: "dns.test", name_servers: [] }] : []); }
    // Address records, for failover. The test puts them there through /seed.
    if (u.pathname === "/seed") { addrs.length = 0; addrs.push(...JSON.parse(b)); return ok(addrs); }
    if (u.pathname === "/zones/z1/dns_records" && q.method === "GET") return ok(addrs);
    if (q.method === "PATCH") { const a = addrs.find(a => a.id === u.pathname.split("/").pop()); if (!a) { s.statusCode = 404; return s.end('{"success":false,"errors":[{"message":"Record not found"}]}'); } a.content = JSON.parse(b).content; return ok(a); }
    const chall = (p, d) => fetch("http://challtestsrv:8055/" + p, { method: "POST", body: JSON.stringify(d) });
    if (q.method === "POST") { const r = JSON.parse(b); recs[++n] = r.name; await chall("set-txt", { host: r.name + ".", value: r.content }); return ok({ id: String(n) }); }
    if (q.method === "DELETE") { const id = u.pathname.split("/").pop(); await chall("clear-txt", { host: recs[id] + "." }); delete recs[id]; return ok({ id }); }
    if (u.pathname === "/left") return ok(Object.keys(recs).length);
    s.statusCode = 404; s.end("{}");
  });
}).listen(8009);
