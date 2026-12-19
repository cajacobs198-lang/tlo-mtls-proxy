"use strict";

/**
 * TLO mTLS proxy: entry point.
 * Loads and checks configuration, reads certificates, and starts the listener.
 * Request handling lives in proxy.js.
 */

const fs = require("fs");
const http = require("http");
const https = require("https");
const { loadConfig, createLogger, createApp, ConfigError } = require("./proxy");

function fatal(msg, extra = {}) {
  console.error(JSON.stringify({ ts: new Date().toISOString(), level: "fatal", msg, ...extra }));
  process.exit(1);
}

let config;
try {
  config = loadConfig(process.env);
} catch (e) {
  if (e instanceof ConfigError) fatal("invalid_config", { errors: e.errors });
  throw e;
}

function readFile(path, label) {
  try {
    return fs.readFileSync(path);
  } catch (e) {
    return fatal("unreadable_file", { file: label, error: e.code || e.message });
  }
}

const log = createLogger({ logFile: config.logFile });

// Client certificate for mutual TLS to TLO.
const agent = new https.Agent({
  cert: readFile(config.clientCertPath, "CLIENT_CERT_PATH"),
  key: readFile(config.clientKeyPath, "CLIENT_KEY_PATH"),
  keepAlive: true,
  minVersion: "TLSv1.2",
});

const app = createApp({ config, agent, log });

const useTls = Boolean(config.serverCertPath);
const server = useTls
  ? https.createServer(
      {
        cert: readFile(config.serverCertPath, "SERVER_CERT_PATH"),
        key: readFile(config.serverKeyPath, "SERVER_KEY_PATH"),
        minVersion: "TLSv1.2",
      },
      app
    )
  : http.createServer(app);

server.listen(config.port, config.host, () => {
  log("info", "proxy_started", { host: config.host, port: config.port, tls: useTls });
  const loopback = ["127.0.0.1", "::1", "localhost"].includes(config.host);
  if (!useTls && !loopback) {
    log("warn", "listening_without_tls", {
      note: "Plain HTTP on a non-loopback address. Only run this way behind a TLS-terminating proxy or on a private network.",
    });
  }
});

function shutdown(signal) {
  log("info", "shutdown", { signal });
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 10000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
