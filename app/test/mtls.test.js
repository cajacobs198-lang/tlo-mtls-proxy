"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const https = require("node:https");
const http = require("node:http");
const { execFileSync } = require("node:child_process");
const { createApp } = require("../proxy");

function certificates(dir) {
  const ssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: "pipe" });
  const read = name => fs.readFileSync(path.join(dir, name));
  ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Demo CA",
      "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.crt");
  function leaf(role, extensions) {
    const ext = role + ".ext";
    fs.writeFileSync(path.join(dir, ext), extensions);
    ssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + role,
        "-keyout", role + ".key", "-out", role + ".csr");
    ssl("x509", "-req", "-in", role + ".csr", "-CA", "ca.crt", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "1", "-extfile", ext, "-out", role + ".crt");
    return { ca: read("ca.crt"), key: read(role + ".key"), cert: read(role + ".crt") };
  }
  return { server: leaf("server", "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth"),
           client: leaf("client", "extendedKeyUsage=clientAuth") };
}

test("loopback demo requires mTLS and completes fictional SOAP lookups", async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "proxy-demo-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const keys = certificates(dir);
  async function listen(server) {
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    t.after(() => new Promise(resolve => { server.close(resolve); server.closeAllConnections(); }));
    return "127.0.0.1:" + server.address().port;
  }
  let requests = 0;
  const upstream = https.createServer({ ...keys.server, requestCert: true, rejectUnauthorized: true },
    (req, res) => {
      requests++;
      assert.ok(req.socket.authorized);
      req.resume();
      res.end('<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">' +
        '<soap:Body><PersonSearchResponse><PersonSearchResult><ErrorCode>0</ErrorCode>' +
        '<TransactionId>FICTION</TransactionId><NumberOfRecordsFound>0</NumberOfRecordsFound>' +
        '</PersonSearchResult></PersonSearchResponse></soap:Body></soap:Envelope>');
    });
  const tloUrl = "https://" + await listen(upstream);
  await assert.rejects(new Promise((resolve, reject) => {
    https.get(tloUrl, { ca: keys.server.ca, agent: false }, resolve).on("error", reject);
  }));
  assert.equal(requests, 0);
  const agent = new https.Agent({ ...keys.client, keepAlive: true });
  t.after(() => agent.destroy());
  const config = { tloUrl, sharedSecret: "demo".repeat(10), tloUsername: "fixture",
    tloPassword: "fixture", dppaPurpose: "1", glbPurpose: "1", timeoutMs: 5000, maxAttempts: 1 };
  const proxy = http.createServer(createApp({ config, agent, log: () => {} }));
  const base = "http://" + await listen(proxy);
  const timings = [];
  const start = performance.now();
  const batches = process.env.PROXY_BENCH === "1" ? 25 : 1;
  for (let i = 0; i < batches; i++) {
    await Promise.all(Array.from({length: 4}, async () => {
      const before = performance.now();
      const res = await fetch(base + "/tlo/person-search", {
        method: "POST", headers: {"Content-Type": "application/json", "x-shared-secret": config.sharedSecret},
        body: JSON.stringify({ firstName: "Demo", lastName: "Example", ssn: "000000000" })
      });
      assert.equal(res.status, 200);
      assert.equal((await res.json()).transactionId, "FICTION");
      timings.push(performance.now() - before);
    }));
  }
  assert.equal(requests, batches * 4);
  timings.sort((a,b) => a-b);
  t.diagnostic(JSON.stringify({ requests, concurrency: 4, elapsedMs: performance.now()-start,
    p95Ms: timings[Math.ceil(.95 * requests)-1] }));
});
