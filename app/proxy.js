"use strict";

/**
 * TLO mTLS proxy: request handling, upstream call and response parsing.
 *
 * server.js loads the configuration, the client certificate and the
 * listener; everything that decides how a request is treated lives here so
 * it can be tested without real credentials.
 */

const fs = require("fs");
const https = require("https");
const crypto = require("crypto");
const express = require("express");
const { parseStringPromise, processors } = require("xml2js");

const MIN_SECRET_LENGTH = 32;
const NAME_MAX_LENGTH = 100;
const MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
const DEFAULT_TLO_URL = "https://secureapi.tlo.com/TLOWebService.asmx";
const SOAP_ACTION = "http://tlo.com/PersonSearch";

// Errors raised before a connection exists, so the request never reached TLO
// and retrying cannot cause a second (billable) search.
const CONNECT_ERROR_CODES = new Set([
  "ECONNREFUSED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EHOSTUNREACH",
  "ENETUNREACH",
]);

/* ================= CONFIG ================= */

class ConfigError extends Error {
  constructor(errors) {
    super(`Invalid configuration: ${errors.join("; ")}`);
    this.errors = errors;
  }
}

function loadConfig(env = process.env) {
  const errors = [];
  const required = name => {
    const value = env[name];
    if (typeof value !== "string" || value.trim() === "") {
      errors.push(`${name} is required`);
      return null;
    }
    return value.trim();
  };

  const config = {
    host: env.HOST || "127.0.0.1",
    port: Number(env.PORT || 3000),
    trustProxy: env.TRUST_PROXY === "1",

    sharedSecret: required("SHARED_SECRET"),

    tloUsername: required("TLO_USERNAME"),
    tloPassword: required("TLO_PASSWORD"),
    clientCertPath: required("CLIENT_CERT_PATH"),
    clientKeyPath: required("CLIENT_KEY_PATH"),
    dppaPurpose: required("TLO_DPPA_PURPOSE"),
    glbPurpose: required("TLO_GLB_PURPOSE"),

    serverCertPath: env.SERVER_CERT_PATH || null,
    serverKeyPath: env.SERVER_KEY_PATH || null,

    tloUrl: env.TLO_URL || DEFAULT_TLO_URL,
    timeoutMs: Number(env.TLO_TIMEOUT_MS || 20000),
    maxAttempts: Number(env.TLO_MAX_ATTEMPTS || 3),
    retryBaseMs: 250,

    logFile: env.LOG_FILE || null,
  };

  if (config.sharedSecret && config.sharedSecret.length < MIN_SECRET_LENGTH) {
    errors.push(`SHARED_SECRET must be at least ${MIN_SECRET_LENGTH} characters`);
  }
  for (const [name, value] of [
    ["TLO_DPPA_PURPOSE", config.dppaPurpose],
    ["TLO_GLB_PURPOSE", config.glbPurpose],
  ]) {
    if (value && !/^\d{1,2}$/.test(value)) errors.push(`${name} must be a number`);
  }
  if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535) {
    errors.push("PORT must be a valid port number");
  }
  if (!Number.isInteger(config.timeoutMs) || config.timeoutMs < 1000) {
    errors.push("TLO_TIMEOUT_MS must be an integer of at least 1000");
  }
  if (!Number.isInteger(config.maxAttempts) || config.maxAttempts < 1 || config.maxAttempts > 5) {
    errors.push("TLO_MAX_ATTEMPTS must be between 1 and 5");
  }
  if (!config.tloUrl.startsWith("https://")) {
    errors.push("TLO_URL must use https");
  }
  if (Boolean(config.serverCertPath) !== Boolean(config.serverKeyPath)) {
    errors.push("SERVER_CERT_PATH and SERVER_KEY_PATH must be set together");
  }

  if (errors.length) throw new ConfigError(errors);
  return config;
}

/* ================= LOGGING ================= */

// Logs never contain names, SSNs, raw TLO responses or credentials.
function createLogger({ logFile = null, sink = line => console.log(line) } = {}) {
  return function log(level, msg, extra = {}) {
    const entry = JSON.stringify({ ts: new Date().toISOString(), level, msg, ...extra });
    sink(entry);
    if (logFile) {
      try {
        fs.appendFileSync(logFile, entry + "\n");
      } catch (e) {
        sink(JSON.stringify({ ts: new Date().toISOString(), level: "error", msg: "log_file_write_failed", error: e.message }));
      }
    }
  };
}

/* ================= AUTH AND INPUT ================= */

// Fails closed: a missing header or a missing configured secret never matches.
// Hashing both sides first gives equal-length buffers for timingSafeEqual.
function secretMatches(provided, expected) {
  if (typeof provided !== "string" || provided === "") return false;
  if (typeof expected !== "string" || expected === "") return false;
  const a = crypto.createHash("sha256").update(provided).digest();
  const b = crypto.createHash("sha256").update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

function validateInput(body) {
  const problems = [];
  const name = key => {
    const value = typeof body?.[key] === "string" ? body[key].trim() : "";
    if (!value || value.length > NAME_MAX_LENGTH || CONTROL_CHARS.test(value)) problems.push(key);
    return value;
  };

  const firstName = name("firstName");
  const lastName = name("lastName");
  // Strings only: a numeric SSN would already have lost its leading zeros.
  const ssn = typeof body?.ssn === "string" ? body.ssn.replace(/[\s-]/g, "") : "";
  if (!/^\d{9}$/.test(ssn)) problems.push("ssn");

  return problems.length ? { problems } : { value: { firstName, lastName, ssn } };
}

/* ================= SOAP ================= */

function xmlEscape(v) {
  return String(v)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function buildSoap(config, { firstName, lastName, ssn }) {
  return `<?xml version="1.0" encoding="utf-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:tlo="http://tlo.com/">
  <soapenv:Header/>
  <soapenv:Body>
    <tlo:PersonSearch>
      <tlo:genericSearchInput>
        <tlo:Username>${xmlEscape(config.tloUsername)}</tlo:Username>
        <tlo:Password>${xmlEscape(config.tloPassword)}</tlo:Password>
        <tlo:DPPAPurpose>${xmlEscape(config.dppaPurpose)}</tlo:DPPAPurpose>
        <tlo:GLBPurpose>${xmlEscape(config.glbPurpose)}</tlo:GLBPurpose>
        <tlo:NumberOfRecords>25</tlo:NumberOfRecords>
        <tlo:StartingRecord>1</tlo:StartingRecord>
        <tlo:Name>
          <tlo:FirstName>${xmlEscape(firstName)}</tlo:FirstName>
          <tlo:LastName>${xmlEscape(lastName)}</tlo:LastName>
        </tlo:Name>
        <tlo:SSN>${xmlEscape(ssn)}</tlo:SSN>
      </tlo:genericSearchInput>
    </tlo:PersonSearch>
  </soapenv:Body>
</soapenv:Envelope>`;
}

function text(node) {
  if (node == null) return null;
  if (typeof node === "string") return node;
  if (typeof node === "object" && typeof node._ === "string") return node._;
  return null;
}

// Namespace prefixes are stripped, so soap:, s:, soapenv: or a default
// namespace all parse the same way. SOAP 1.1 and 1.2 faults are recognised.
async function parseTloResponse(raw) {
  let doc;
  try {
    doc = await parseStringPromise(raw, {
      explicitArray: false,
      ignoreAttrs: true,
      tagNameProcessors: [processors.stripPrefix],
    });
  } catch {
    return { kind: "UNPARSEABLE" };
  }

  const body = doc?.Envelope?.Body;
  if (!body || typeof body !== "object") return { kind: "UNPARSEABLE" };

  if (body.Fault) {
    const f = body.Fault;
    return {
      kind: "FAULT",
      faultCode: text(f.faultcode) ?? text(f.Code?.Value),
      faultString: text(f.faultstring) ?? text(f.Reason?.Text),
    };
  }

  const result = body.PersonSearchResponse?.PersonSearchResult;
  if (!result || typeof result !== "object") return { kind: "UNEXPECTED_SHAPE" };
  return { kind: "RESULT", result };
}

/* ================= UPSTREAM CALL ================= */

class UpstreamError extends Error {
  constructor(kind, message, { code = null, retryable = false } = {}) {
    super(message);
    this.kind = kind;
    this.code = code;
    this.retryable = retryable;
  }
}

function callTlo(soapXml, { url, agent, timeoutMs, requestFn = https.request }) {
  const body = Buffer.from(soapXml, "utf8");

  return new Promise((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    let tooLarge = false;
    let req;

    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(value);
    };

    const onError = err => {
      if (timedOut) {
        return finish(reject, new UpstreamError("TIMEOUT", `No complete response from TLO within ${timeoutMs} ms`));
      }
      if (tooLarge) {
        return finish(reject, new UpstreamError("RESPONSE_TOO_LARGE", "TLO response exceeded the size limit"));
      }
      // A reset on a reused keep-alive socket means the server closed an idle
      // connection before reading the request, which Node documents as safe to retry.
      const retryable =
        CONNECT_ERROR_CODES.has(err.code) || (err.code === "ECONNRESET" && Boolean(req?.reusedSocket));
      finish(reject, new UpstreamError("NETWORK", err.message, { code: err.code || null, retryable }));
    };

    // One deadline for the whole exchange, so a slow trickle of bytes cannot
    // keep the request open past the timeout.
    const timer = setTimeout(() => {
      timedOut = true;
      req.destroy(new Error("timeout"));
    }, timeoutMs);

    req = requestFn(
      url,
      {
        method: "POST",
        agent,
        headers: {
          "Content-Type": "text/xml; charset=utf-8",
          SOAPAction: `"${SOAP_ACTION}"`,
          "Content-Length": body.length,
        },
      },
      res => {
        const chunks = [];
        let size = 0;
        res.on("data", chunk => {
          size += chunk.length;
          if (size > MAX_RESPONSE_BYTES) {
            tooLarge = true;
            req.destroy(new Error("response too large"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          finish(resolve, { httpStatus: res.statusCode, raw: Buffer.concat(chunks).toString("utf8") });
        });
        res.on("error", onError);
      }
    );

    req.on("error", onError);
    req.end(body);
  });
}

/* ================= APP ================= */

const sleep = ms => new Promise(r => setTimeout(r, ms));

function createApp({ config, agent, log, requestFn = https.request }) {
  if (!config?.sharedSecret || config.sharedSecret.length < MIN_SECRET_LENGTH) {
    throw new ConfigError(["sharedSecret is missing or too short"]);
  }

  const app = express();
  app.disable("x-powered-by");
  if (config.trustProxy) app.set("trust proxy", 1);

  app.get("/health", (_, res) => res.type("text/plain").send("ok"));

  app.use((req, res, next) => {
    req.requestId = crypto.randomUUID();
    res.set("X-Request-Id", req.requestId);
    next();
  });

  const requireSecret = (req, res, next) => {
    if (!secretMatches(req.get("x-shared-secret"), config.sharedSecret)) {
      log("warn", "unauthorized_request", { requestId: req.requestId, ip: req.ip });
      return res.status(401).json({ ok: false, error: "UNAUTHORIZED", requestId: req.requestId });
    }
    next();
  };

  // Authentication runs before the body is parsed.
  app.post("/tlo/person-search", requireSecret, express.json({ limit: "10kb" }), (req, res, next) => {
    // Express 4 doesn't catch rejected promises, so route them to the error handler.
    handleSearch(req, res).catch(next);
  });

  async function handleSearch(req, res) {
    const { requestId } = req;
    const reply = (status, payload) => res.status(status).json({ ...payload, requestId });

    const input = validateInput(req.body);
    if (input.problems) {
      log("warn", "invalid_input", { requestId, fields: input.problems });
      return reply(400, { ok: false, error: "INVALID_INPUT", fields: input.problems });
    }

    log("info", "request_accepted", { requestId, ip: req.ip });
    const soap = buildSoap(config, input.value);

    for (let attempt = 1; attempt <= config.maxAttempts; attempt++) {
      let response;
      try {
        response = await callTlo(soap, { url: config.tloUrl, agent, timeoutMs: config.timeoutMs, requestFn });
      } catch (err) {
        log("error", "tlo_call_failed", {
          requestId,
          attempt,
          kind: err.kind || "UNKNOWN",
          code: err.code || null,
          retryable: Boolean(err.retryable),
        });
        if (err.retryable && attempt < config.maxAttempts) {
          await sleep(config.retryBaseMs * 2 ** (attempt - 1));
          continue;
        }
        if (err.kind === "TIMEOUT") return reply(504, { ok: false, error: "TLO_TIMEOUT" });
        if (err.kind === "RESPONSE_TOO_LARGE") return reply(502, { ok: false, error: "TLO_RESPONSE_TOO_LARGE" });
        return reply(502, { ok: false, error: "TLO_UNAVAILABLE" });
      }

      const parsed = await parseTloResponse(response.raw);
      log("info", "tlo_response_received", {
        requestId,
        attempt,
        httpStatus: response.httpStatus,
        bytes: Buffer.byteLength(response.raw),
        outcome: parsed.kind,
      });

      // From here on TLO answered, so nothing is retried: a second call
      // could be a second billable search.
      if (parsed.kind === "FAULT") {
        log("warn", "tlo_soap_fault", {
          requestId,
          faultCode: parsed.faultCode,
          faultString: parsed.faultString ? parsed.faultString.slice(0, 200) : null,
        });
        return reply(502, { ok: false, error: "TLO_SOAP_FAULT", faultCode: parsed.faultCode });
      }

      if (parsed.kind !== "RESULT") {
        // Keep the raw body out of logs and replies; a hash lets operators
        // match repeats without storing the content.
        log("error", "tlo_unexpected_response", {
          requestId,
          httpStatus: response.httpStatus,
          bytes: Buffer.byteLength(response.raw),
          sha256: crypto.createHash("sha256").update(response.raw).digest("hex"),
        });
        return reply(502, { ok: false, error: "TLO_UNEXPECTED_RESPONSE" });
      }

      const { result } = parsed;
      const errorCode = text(result.ErrorCode);
      if (errorCode && errorCode !== "0") {
        log("warn", "tlo_business_error", { requestId, errorCode });
        return reply(200, { ok: false, tloError: true, errorCode, errorMessage: text(result.ErrorMessage) });
      }

      const recordsFound = Number(text(result.NumberOfRecordsFound));
      const transactionId = text(result.TransactionId);
      log("info", "tlo_success", { requestId, transactionId, recordsFound: Number.isFinite(recordsFound) ? recordsFound : null });
      return reply(200, {
        ok: true,
        transactionId,
        recordsFound: Number.isFinite(recordsFound) ? recordsFound : null,
        data: result,
      });
    }
  }

  // Malformed or oversized JSON: answer without echoing the body.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    const status = err.type === "entity.too.large" ? 413 : err.type === "entity.parse.failed" ? 400 : 500;
    const error = status === 413 ? "PAYLOAD_TOO_LARGE" : status === 400 ? "INVALID_JSON" : "INTERNAL_ERROR";
    log(status === 500 ? "error" : "warn", "request_error", { requestId: req.requestId, status, error });
    res.status(status).json({ ok: false, error, requestId: req.requestId });
  });

  return app;
}

module.exports = {
  ConfigError,
  UpstreamError,
  loadConfig,
  createLogger,
  createApp,
  secretMatches,
  validateInput,
  buildSoap,
  parseTloResponse,
  callTlo,
  MIN_SECRET_LENGTH,
};
