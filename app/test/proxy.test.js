"use strict";

// Runs against a local mock of the TLO SOAP endpoint over plain HTTP, so no
// credentials, certificates or network access are needed.

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const { loadConfig, createApp, ConfigError, secretMatches, validateInput, buildSoap } = require("../proxy");

const SECRET = "s".repeat(40);
const PERSON = { firstName: "Dana", lastName: "O'Brien & Sons", ssn: "123-45-6789" };

const ENVELOPE = (body, prefix = "soap") =>
  `<?xml version="1.0" encoding="utf-8"?><${prefix}:Envelope xmlns:${prefix}="http://schemas.xmlsoap.org/soap/envelope/"><${prefix}:Body>${body}</${prefix}:Body></${prefix}:Envelope>`;

const RESULT = (errorCode = "0") =>
  `<PersonSearchResponse xmlns="http://tlo.com/"><PersonSearchResult><ErrorCode>${errorCode}</ErrorCode>` +
  `<ErrorMessage>${errorCode === "0" ? "" : "Bad request"}</ErrorMessage><TransactionId>TX-123</TransactionId>` +
  `<NumberOfRecordsFound>2</NumberOfRecordsFound></PersonSearchResult></PersonSearchResponse>`;

const validEnv = (overrides = {}) => ({
  SHARED_SECRET: SECRET,
  TLO_USERNAME: "user",
  TLO_PASSWORD: "pass",
  CLIENT_CERT_PATH: "/x/c.crt",
  CLIENT_KEY_PATH: "/x/c.key",
  TLO_DPPA_PURPOSE: "1",
  TLO_GLB_PURPOSE: "1",
  ...overrides,
});

function listen(server) {
  return new Promise(resolve => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

function close(server) {
  if (server.closeAllConnections) server.closeAllConnections();
  return new Promise(resolve => server.close(() => resolve()));
}

// Mock TLO. `respond(req, body, res)` decides what to send; requests are recorded.
async function mockTlo(respond) {
  const requests = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", c => (body += c));
    req.on("end", () => {
      requests.push({ headers: req.headers, body });
      respond(req, body, res);
    });
  });
  const port = await listen(server);
  return { url: `http://127.0.0.1:${port}/TLOWebService.asmx`, requests, close: () => close(server) };
}

async function startProxy({ tloUrl, requestFn = http.request, timeoutMs = 300, maxAttempts = 3 } = {}) {
  const logs = [];
  const config = {
    sharedSecret: SECRET,
    tloUsername: "user",
    tloPassword: "pass",
    dppaPurpose: "1",
    glbPurpose: "1",
    tloUrl,
    timeoutMs,
    maxAttempts,
    retryBaseMs: 1,
    trustProxy: false,
  };
  const app = createApp({ config, agent: undefined, log: (level, msg, extra) => logs.push({ level, msg, ...extra }), requestFn });
  const server = http.createServer(app);
  const port = await listen(server);
  return { base: `http://127.0.0.1:${port}`, logs, close: () => close(server) };
}

function search(base, body = PERSON, headers = { "x-shared-secret": SECRET }) {
  return fetch(`${base}/tlo/person-search`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

function assertNoPersonalData(logs) {
  const all = JSON.stringify(logs);
  for (const needle of ["Dana", "O'Brien", "123456789", "123-45-6789"]) {
    assert.ok(!all.includes(needle), `logs must not contain ${needle}`);
  }
}

/* ---------------- configuration ---------------- */

test("loadConfig rejects a missing shared secret", () => {
  assert.throws(() => loadConfig(validEnv({ SHARED_SECRET: "" })), ConfigError);
  const env = validEnv();
  delete env.SHARED_SECRET;
  assert.throws(() => loadConfig(env), /SHARED_SECRET is required/);
});

test("loadConfig rejects a short secret, missing purpose codes and a non-https TLO URL", () => {
  assert.throws(() => loadConfig(validEnv({ SHARED_SECRET: "short" })), /at least 32/);
  assert.throws(() => loadConfig(validEnv({ TLO_DPPA_PURPOSE: "" })), /TLO_DPPA_PURPOSE is required/);
  assert.throws(() => loadConfig(validEnv({ TLO_URL: "http://example.com" })), /must use https/);
  assert.throws(() => loadConfig(validEnv({ SERVER_CERT_PATH: "/x/s.crt" })), /must be set together/);
});

test("loadConfig accepts a complete configuration and defaults to loopback", () => {
  const config = loadConfig(validEnv());
  assert.equal(config.host, "127.0.0.1");
  assert.equal(config.maxAttempts, 3);
});

test("createApp refuses to start without a shared secret", () => {
  assert.throws(() => createApp({ config: { sharedSecret: undefined }, log: () => {} }), ConfigError);
});

/* ---------------- authentication ---------------- */

test("secretMatches fails closed", () => {
  assert.equal(secretMatches(undefined, undefined), false);
  assert.equal(secretMatches("", ""), false);
  assert.equal(secretMatches(undefined, SECRET), false);
  assert.equal(secretMatches("wrong", SECRET), false);
  assert.equal(secretMatches(SECRET, SECRET), true);
});

test("requests without the header or with a wrong secret get 401 and never reach TLO", async t => {
  const tlo = await mockTlo((req, body, res) => res.end(ENVELOPE(RESULT())));
  const proxy = await startProxy({ tloUrl: tlo.url });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const missing = await search(proxy.base, PERSON, {});
  assert.equal(missing.status, 401);
  const wrong = await search(proxy.base, PERSON, { "x-shared-secret": "x".repeat(40) });
  assert.equal(wrong.status, 401);
  assert.equal(tlo.requests.length, 0);
});

/* ---------------- input ---------------- */

test("validateInput normalises the SSN and rejects bad fields", () => {
  assert.deepEqual(validateInput(PERSON).value.ssn, "123456789");
  assert.deepEqual(validateInput({ firstName: "A", lastName: "B", ssn: 123456789 }).problems, ["ssn"]);
  assert.deepEqual(validateInput({ firstName: "", lastName: "B\u0000", ssn: "12" }).problems, ["firstName", "lastName", "ssn"]);
  assert.deepEqual(validateInput(undefined).problems, ["firstName", "lastName", "ssn"]);
});

test("invalid input gets 400 with field names only", async t => {
  const tlo = await mockTlo((req, body, res) => res.end(ENVELOPE(RESULT())));
  const proxy = await startProxy({ tloUrl: tlo.url });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const res = await search(proxy.base, { ...PERSON, ssn: "12345" });
  assert.equal(res.status, 400);
  const json = await res.json();
  assert.deepEqual(json.fields, ["ssn"]);
  assert.equal(tlo.requests.length, 0);
});

test("malformed JSON gets 400 and oversized bodies get 413", async t => {
  const tlo = await mockTlo((req, body, res) => res.end(ENVELOPE(RESULT())));
  const proxy = await startProxy({ tloUrl: tlo.url });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const bad = await search(proxy.base, "{not json");
  assert.equal(bad.status, 400);
  assert.equal((await bad.json()).error, "INVALID_JSON");
  const big = await search(proxy.base, { ...PERSON, pad: "x".repeat(20000) });
  assert.equal(big.status, 413);
});

test("buildSoap escapes values and uses the configured purpose codes", () => {
  const xml = buildSoap({ tloUsername: "u", tloPassword: "p<>", dppaPurpose: "3", glbPurpose: "7" }, validateInput(PERSON).value);
  assert.match(xml, /<tlo:LastName>O&apos;Brien &amp; Sons<\/tlo:LastName>/);
  assert.match(xml, /<tlo:Password>p&lt;&gt;<\/tlo:Password>/);
  assert.match(xml, /<tlo:DPPAPurpose>3<\/tlo:DPPAPurpose>/);
  assert.match(xml, /<tlo:GLBPurpose>7<\/tlo:GLBPurpose>/);
});

/* ---------------- responses ---------------- */

test("a successful search returns parsed JSON and logs no personal data", async t => {
  const tlo = await mockTlo((req, body, res) => res.end(ENVELOPE(RESULT())));
  const proxy = await startProxy({ tloUrl: tlo.url });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const res = await search(proxy.base);
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.ok, true);
  assert.equal(json.transactionId, "TX-123");
  assert.equal(json.recordsFound, 2);
  assert.ok(json.requestId);
  assert.equal(tlo.requests.length, 1);
  assert.equal(tlo.requests[0].headers.soapaction, '"http://tlo.com/PersonSearch"');
  assert.match(tlo.requests[0].body, /<tlo:SSN>123456789<\/tlo:SSN>/);
  assertNoPersonalData(proxy.logs);
});

test("responses with a different namespace prefix still parse", async t => {
  const tlo = await mockTlo((req, body, res) => res.end(ENVELOPE(RESULT(), "s")));
  const proxy = await startProxy({ tloUrl: tlo.url });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const json = await (await search(proxy.base)).json();
  assert.equal(json.ok, true);
  assert.equal(json.recordsFound, 2);
});

test("a TLO business error is passed through without retrying", async t => {
  const tlo = await mockTlo((req, body, res) => res.end(ENVELOPE(RESULT("5"))));
  const proxy = await startProxy({ tloUrl: tlo.url });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const res = await search(proxy.base);
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.tloError, true);
  assert.equal(json.errorCode, "5");
  assert.equal(tlo.requests.length, 1);
});

test("a SOAP fault returns 502 TLO_SOAP_FAULT without retrying", async t => {
  const fault = "<soap:Fault><faultcode>soap:Client</faultcode><faultstring>Private fault detail</faultstring></soap:Fault>";
  const tlo = await mockTlo((req, body, res) => { res.statusCode = 500; res.end(ENVELOPE(fault)); });
  const proxy = await startProxy({ tloUrl: tlo.url });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const res = await search(proxy.base);
  assert.equal(res.status, 502);
  const json = await res.json();
  assert.equal(json.error, "TLO_SOAP_FAULT");
  assert.equal(json.faultCode, "soap:Client");
  assert.ok(!JSON.stringify(proxy.logs).includes("Private fault detail"));
  assert.equal(tlo.requests.length, 1);
});

test("an unexpected response returns 502 without echoing it and without retrying", async t => {
  const page = "<html><body>Gateway error for Dana O'Brien 123456789</body></html>";
  const tlo = await mockTlo((req, body, res) => { res.statusCode = 502; res.end(page); });
  const proxy = await startProxy({ tloUrl: tlo.url });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const res = await search(proxy.base);
  assert.equal(res.status, 502);
  const text = await res.text();
  assert.equal(JSON.parse(text).error, "TLO_UNEXPECTED_RESPONSE");
  assert.ok(!text.includes("Gateway"), "raw response must not be returned");
  assert.equal(tlo.requests.length, 1);
  assertNoPersonalData(proxy.logs);
});

/* ---------------- timeouts and retries ---------------- */

test("a hung upstream call times out with 504 and is not retried", async t => {
  const tlo = await mockTlo(() => { /* never respond */ });
  const proxy = await startProxy({ tloUrl: tlo.url, timeoutMs: 300 });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const started = Date.now();
  const res = await search(proxy.base);
  const elapsed = Date.now() - started;
  assert.equal(res.status, 504);
  assert.equal((await res.json()).error, "TLO_TIMEOUT");
  assert.ok(elapsed < 2000, `timed out after ${elapsed} ms`);
  assert.equal(tlo.requests.length, 1);
});

test("a slow trickle of bytes still hits the overall deadline", async t => {
  const tlo = await mockTlo((req, body, res) => {
    res.writeHead(200);
    const timer = setInterval(() => res.write(" "), 50);
    res.on("close", () => clearInterval(timer));
  });
  const proxy = await startProxy({ tloUrl: tlo.url, timeoutMs: 300 });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const res = await search(proxy.base);
  assert.equal(res.status, 504);
});

test("a refused connection is retried, then succeeds", async t => {
  const tlo = await mockTlo((req, body, res) => res.end(ENVELOPE(RESULT())));
  // A port with nothing listening on it.
  const spare = http.createServer();
  const closedPort = await listen(spare);
  await close(spare);

  let calls = 0;
  const requestFn = (url, opts, cb) => {
    calls += 1;
    const target = calls === 1 ? `http://127.0.0.1:${closedPort}/` : url;
    return http.request(target, opts, cb);
  };
  const proxy = await startProxy({ tloUrl: tlo.url, requestFn });
  t.after(async () => { await proxy.close(); await tlo.close(); });

  const res = await search(proxy.base);
  assert.equal(res.status, 200);
  assert.equal(calls, 2);
  assert.equal(tlo.requests.length, 1);
});

test("TLO that stays unreachable returns 502 after the configured attempts", async t => {
  const spare = http.createServer();
  const closedPort = await listen(spare);
  await close(spare);

  const proxy = await startProxy({ tloUrl: `http://127.0.0.1:${closedPort}/`, maxAttempts: 3 });
  t.after(() => proxy.close());

  const res = await search(proxy.base);
  assert.equal(res.status, 502);
  assert.equal((await res.json()).error, "TLO_UNAVAILABLE");
  assert.equal(proxy.logs.filter(l => l.msg === "tlo_call_failed").length, 3);
});

test("a reset on a reused socket never replays a delivered lookup", async t => {
  const agent = new http.Agent({keepAlive: true});
  const tlo = await mockTlo((req, body, res) => {
    if (tlo.requests.length === 1) res.end(ENVELOPE(RESULT()));
    else req.socket.destroy();
  });
  let reused = false;
  const proxy = await startProxy({ tloUrl: tlo.url, requestFn(url, options, done) {
    const req = http.request(url, { ...options, agent }, done);
    req.once("socket", () => { reused = req.reusedSocket; });
    return req;
  }});
  t.after(async () => { agent.destroy(); await proxy.close(); await tlo.close(); });
  assert.equal((await search(proxy.base)).status, 200);
  assert.equal((await search(proxy.base)).status, 502);
  assert.equal(reused, true);
  assert.equal(tlo.requests.length, 2);
});
