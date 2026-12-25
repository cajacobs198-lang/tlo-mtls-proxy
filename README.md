# TLO mTLS Proxy

**When is it safe to retry a billable lookup?** A sales workflow sends a request and gets no answer. The provider may have completed the search and charged for it before the connection dropped. Retrying every timeout can turn one request into two charges.

I built this Node.js gateway to connect JSON clients to TransUnion’s TLO PersonSearch SOAP service over mutual TLS. This public rebuild uses a fictional service for its tests. The proxy decides whether to retry based on what it knows about delivery.

| Observation | Decision | Reason |
| --- | --- | --- |
| DNS failure or refused connection | Retry with backoff | Connection never established |
| Reset on a reused socket | Stop | Delivery uncertain |
| Timeout | Stop | The upstream may have billed the request |
| SOAP fault or malformed reply | Stop | The service already responded |

The [integration tests](app/test/proxy.test.js#L257-L339) count requests received by the upstream service. A refused connection followed by a successful retry reaches the service once. In the timeout test, the service receives the request once and never responds.

## Run a local mutual TLS exchange

```sh
docker compose -f compose.demo.yml run --build --rm demo
```

The proxy and fictional service run on loopback with external networking disabled at runtime. The test creates a temporary certificate authority, checks that a connection without a client certificate fails, then sends four concurrent requests through the proxy. It deletes the keys on exit. No vendor credentials are required.

[OpenAPI contract](openapi.yaml)

```mermaid
sequenceDiagram
  participant C as Client
  participant P as Proxy
  participant S as SOAP service
  C->>P: JSON and shared secret
  P->>P: Validate fields and escape XML
  P->>S: SOAP over mutual TLS
  alt Connection refused before delivery
    P->>S: Retry within the attempt limit
  else Deadline or connection reset
    P-->>C: Return error without replay
  else SOAP response
    S-->>P: Result or fault
    P-->>C: JSON with request ID
  end
```

For a local timing run, install dependencies with `npm ci` in `app/`, then run `PROXY_BENCH=1 node --test test/mtls.test.js` with OpenSSL installed. A Linux Node 24 run completed 100 fictional requests in 454 ms with p95 of 33.8 ms across 25 batches of four. This includes the first handshake and excludes certificate generation. External network latency and vendor processing are absent.

## Engineering highlights

- **API integration**: Translates REST/JSON requests into SOAP XML and converts upstream responses into structured JSON. Validates and normalizes input (names, a 9-digit SSN) and escapes every value before building XML.
- **Authentication**: Requires a shared-secret header, compared in constant time, and fails closed: the service won't start without a secret of at least 32 characters, and a request without the header is always rejected. Authenticates to TLO with a client certificate, private key and API credentials.
- **Reliability**: One overall deadline per upstream call, so a hung or slow connection is aborted. Retries only when the request provably never reached TLO (connection refused, DNS failure, unreachable host), so a retry can't cause a second billable search.
- **Parsing**: Namespace-tolerant SOAP parsing (any prefix or a default namespace), SOAP 1.1 and 1.2 faults, and a size limit on responses.
- **Privacy in logs**: Structured JSON logs with a request ID, outcome, upstream status and transaction ID. Names, SSNs, credentials and raw TLO responses are never logged or echoed back to the caller.
- **Deployment**: Docker Compose with a non-root, read-only container, dropped capabilities, read-only certificate mounts, and a port published on loopback only.

## Architecture

The proxy serves as an adapter between an automation client (for example n8n, or Salesforce through a Named Credential) and an upstream enterprise API. Callers work with JSON while the service manages SOAP formatting and certificate-based HTTPS connections.

~~~mermaid
flowchart LR
    A["Automation client"] -->|"HTTPS / JSON + shared secret"| B["Express proxy"]
    B --> C["Auth, input checks, SOAP builder"]
    C -->|"HTTPS / mTLS"| D["TransUnion TLO API"]
    D -->|"SOAP XML"| E["Namespace-tolerant parser"]
    E -->|"Structured JSON"| A
    B --> F["Structured logs (no personal data)"]
    C --> F
    E --> F
~~~

## Technology stack

| Technology | Role |
| --- | --- |
| Node.js & Express | HTTP service, routing, and JSON responses |
| Node.js HTTPS & TLS | Certificate-authenticated upstream requests and connection reuse |
| xml2js | SOAP response parsing |
| node:test | Tests against a mock TLO endpoint |
| Docker & Compose | Container packaging, configuration, and deployment |

## API overview

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Check whether the local service is responding |
| POST | `/tlo/person-search` | Submit an authorized PersonSearch request through the proxy |

The search endpoint takes the `x-shared-secret` header and a JSON body with `firstName`, `lastName` and `ssn` (a string, 9 digits; dashes and spaces are removed). Every response carries a `requestId`, also sent as the `X-Request-Id` header, that matches the log entries for that request.

| Status | `error` | Meaning | Retried? |
| --- | --- | --- | --- |
| 200 | (none, `ok: true`) | Search succeeded: `transactionId`, `recordsFound`, `data` | – |
| 200 | `tloError: true` | TLO rejected the search: `errorCode`, `errorMessage` | No |
| 400 | `INVALID_INPUT` / `INVALID_JSON` | Bad body; `fields` lists which inputs failed | No |
| 401 | `UNAUTHORIZED` | Missing or wrong shared secret | No |
| 413 | `PAYLOAD_TOO_LARGE` | Body over 10 KB | No |
| 502 | `TLO_SOAP_FAULT` | TLO returned a SOAP fault; `faultCode` included | No |
| 502 | `TLO_UNEXPECTED_RESPONSE` | TLO's reply wasn't a recognizable SOAP response | No |
| 502 | `TLO_UNAVAILABLE` | TLO couldn't be reached after the configured attempts | Yes, connection errors only |
| 504 | `TLO_TIMEOUT` | No complete reply within `TLO_TIMEOUT_MS` | No |

Timeouts aren't retried because TLO may already have run the search.

## Local setup

Requires Docker with Compose and authorized TLO API credentials, including a valid client certificate and its matching private key.

1. Copy the environment template and create the secrets directory.

   ~~~sh
   cp .env.example .env
   chmod 600 .env
   mkdir -p secrets
   ~~~

2. In `.env`, set `TLO_USERNAME`, `TLO_PASSWORD`, `SHARED_SECRET` (for example `openssl rand -hex 32`), and the `TLO_DPPA_PURPOSE` and `TLO_GLB_PURPOSE` codes that match your organization's documented permissible purpose.

3. Install the issued certificate and matching private key in `secrets/`. The container runs as the `node` user (UID 1000), so that user must be able to read them.

   - `tlo_client.crt`
   - `tlo_client.key`

4. Build and start the container.

   ~~~sh
   docker compose up -d --build
   ~~~

5. Check the service health endpoint.

   ~~~sh
   curl http://localhost:3000/health
   ~~~

   Expected response is `ok`. If configuration is missing or invalid, the container exits and `docker compose logs` lists what to fix.

## Exposing the service

Requests carry SSNs, so they must never cross a network in plain text.

- By default the port is published on the host's loopback address only, for a caller on the same machine.
- For a remote caller (such as a Salesforce callout), either put a TLS-terminating reverse proxy in front, or set `SERVER_CERT_PATH` and `SERVER_KEY_PATH` so the service serves HTTPS itself, then change the port mapping deliberately.
- Restrict inbound traffic to known caller addresses where possible. The proxy's own fixed outbound IP is what TLO allowlists.
- Set `TRUST_PROXY=1` only behind a reverse proxy, so client IPs in logs come from `X-Forwarded-For`.

## Testing

~~~sh
cd app
npm install
npm test
~~~

The tests run against a local mock of the TLO endpoint, with no credentials or network access. They cover fail-closed auth, input validation, XML escaping, namespace variants, SOAP faults, timeouts (including a slow trickle of bytes), retry rules, and checks that no personal data reaches the logs. GitHub Actions runs them on Node 20 and 22.

## Project structure

~~~text
.
├── app/
│   ├── Dockerfile
│   ├── package.json
│   ├── proxy.js          # auth, validation, SOAP, upstream call, routes
│   ├── server.js         # config, certificates, listener
│   └── test/
│       └── proxy.test.js
├── .github/workflows/test.yml
├── docker-compose.yml
├── .env.example
└── README.md
~~~

## Design decisions

- **Fail closed.** A proxy that runs SSN lookups should refuse to start, not run open, when its secret is missing.
- **No retry once TLO has answered, or might have.** Each search can be billable, so timeouts, SOAP faults and unreadable replies are reported rather than retried. Only connection errors that prove the request never arrived are retried.
- **One deadline for the whole call.** A socket-idle timeout alone lets a slow trickle of bytes hold a request open indefinitely.
- **Nothing personal in logs.** Request IDs and hashes give enough to trace a failure without storing names, SSNs or raw replies.
- **Purpose codes are configuration.** The DPPA and GLBA permissible-purpose codes depend on who runs the service and why, so they can't be defaults.

Runtime credentials, certificates, and logs belong in local configuration and mounted directories. Restrict access to those files and use the service only with authorized API access and a documented permissible purpose.
