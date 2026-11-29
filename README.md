# Bastion WAF

Bastion is a self-hosted web application firewall for HTTP services. Put it in front of an application to inspect incoming requests, enforce traffic limits, and see which rule made a decision. The native gateway runs on Node.js with no third-party npm runtime dependencies. The Docker stack adds ModSecurity and the OWASP Core Rule Set (CRS) between the gateway and the application.

## Try it in a minute

Install **Node.js 24.14 or later**, open a terminal in this directory, and run:

```sh
npm run demo
```

Open **http://127.0.0.1:9090** and enter the temporary operator token printed in that terminal. The demo includes a local origin, a live gateway and clearly labeled sample history. These two requests demonstrate forwarding and blocking using a harmless header:

```sh
curl -i http://127.0.0.1:8080/shop
curl -i -H 'X-Demo: bastion-demo-block' http://127.0.0.1:8080/shop
```

The first returns the sample application’s JSON and HTTP 200. The second returns HTTP 403 before the origin receives it. Open **Event log**, select the request ID, and look for rule `USR-DEMO`. In **Policy editor**, change the signature mode to **Monitor**, save, and repeat the second request. It now reaches the origin and appears as **Flagged**. Use **Revision history** to restore blocking. Ctrl+C ends the demo and removes its temporary state.

## What ships

| Capability | Implementation |
| --- | --- |
| Request inspection | Path, query parameters, application headers, UTF-8 JSON, URL-encoded forms and text. Built-in signatures cover selected injection, traversal, file exposure and scanner indicators. |
| Layered inspection | Compose adds an independent CRS engine with configurable paranoia level, inbound/outbound anomaly thresholds and selected response body inspection. |
| Traffic controls | Per-IP token buckets, IPv4/IPv6 access lists, method restrictions, size ceilings, concurrency caps and timeouts. |
| Policy management | Weighted scores, monitor/block modes, literal custom rules, narrow rule exclusions, validation, conflict detection and restorable revisions. |
| Operator console | Traffic charts, event filtering and pagination, request details, live policy editing and NDJSON export. |
| Operations | Authenticated Prometheus metrics, HMAC client aliases, SQLite persistence, distinct data/admin listeners, optional native gateway TLS and verified HTTPS upstreams. |

## Run the layered Docker stack

With Docker Engine and Compose v2 installed, stop any running demo and start the gateway, CRS and example origin:

```sh
docker compose up --build -d
docker compose exec gateway node scripts/token.js
curl -i http://127.0.0.1:8080/shop
```

Use the token at **http://127.0.0.1:9090**. Compose publishes both host ports on loopback. The sample origin and CRS service have no host-published ports. The first startup downloads container images and can take a minute. To use your own application, set `APP_ORIGIN` to an origin reachable from the CRS container and recreate the stack. Set `CRS_BACKEND_TLS=on` for an HTTPS origin. Inside a container, `localhost` refers to that container.

```mermaid
flowchart TD
  Client["HTTP client"] --> Gateway["Bastion gateway"]
  Gateway -->|forward| CRS["ModSecurity + OWASP CRS"]
  CRS -->|forward| App["Application"]
  Gateway -->|decision| DB[("SQLite")]
  Operator["Operator"] --> Admin["Private admin console"]
  Admin -->|policy and telemetry| DB
```

**Reading a block correctly:** the console records the gateway decision and the HTTP response status separately. If CRS or the application returns 403, the gateway event can say **Forwarded · 403**. Inspect `docker compose logs crs` to identify CRS rule matches.

`docker compose down` stops the stack and preserves its state volume.

## Run against a native application

Run your application locally on port 9000, or use `npm run origin:demo` in a separate terminal. Start the persistent gateway:

```sh
UPSTREAM=http://127.0.0.1:9000 npm start
```

From a second terminal, run `npm run --silent token` to retrieve the generated operator credential. The gateway and console use the same addresses as the demo. This mode starts with an empty traffic history and uses the local gateway rule engine. New traffic and policy revisions persist in `state/`.

## Tests and CI

```sh
npm run policy:check
npm test
```

The tests create disposable origins and databases. They cover forwarding, denied requests, body and header handling, rate limiting, policy changes, access control, restart persistence and audit reporting. GitHub Actions also defines a browser workflow and a Docker integration job.

To exercise the real ModSecurity engine, use the CI overlay and its benign canary rule. These commands use a dedicated Compose project and require ports 8080 and 9090 to be free:

```sh
docker compose -p bastion-ci -f compose.yaml -f tests/compose.smoke.yaml up --build -d
bash scripts/compose-smoke.sh
docker compose -p bastion-ci -f compose.yaml -f tests/compose.smoke.yaml down -v
```

The final command removes the **bastion-ci** test volume. The normal Compose configuration omits the canary rule.

## Operating scope

Bastion targets a **single gateway instance** in front of an HTTP application. Validate both rule layers against representative traffic and load-test your deployment before relying on it for production. Upload-heavy applications, WebSockets, gRPC, distributed rate limiting, and volumetric DDoS protection need different or additional controls. The native signatures cover selected patterns. Application authentication, authorization and secure query handling remain the application’s responsibility.

- [Operator guide and deployment limits](docs/operations.md)
- [Administrative API and metrics](docs/api.md)
- [Contribution guide](CONTRIBUTING.md)
- [Security reporting](SECURITY.md)

Bastion’s source is available under the [MIT License](LICENSE). The separately distributed CRS and container components retain their upstream licenses.
