# Operator guide

## Choose a deployment

| Setting | Native gateway | Docker Compose |
| --- | --- | --- |
| Public request path | Client → Bastion → application | Client → Bastion → ModSecurity / CRS → application |
| Origin selection | `UPSTREAM=https://app.example` | `APP_ORIGIN` sets the CRS backend. For HTTPS also set `CRS_BACKEND_TLS=on`. |
| Gateway listener | `BIND` and `PORT`, default `127.0.0.1:8080` | Published on host loopback port 8080 |
| Admin listener | `ADMIN_BIND` and `ADMIN_PORT`, default `127.0.0.1:9090` | Published on host loopback port 9090 |
| State | `STATE_DIR`, default `./state` | Named volume mounted at `/var/lib/bastion` |
| Frontend TLS | Set both `TLS_CERT` and `TLS_KEY` to PEM files | Mount both files and pass those env vars to the gateway, or terminate TLS at a trusted edge |

The native gateway validates HTTPS upstream certificates through Node's trust store. Use `NODE_EXTRA_CA_CERTS` at process startup for a private CA. For CRS, mount the trusted CA bundle and set `PROXY_SSL_CA_CERT_FILE`. Define a private application network and give the origin no public port or alternate ingress. The sample origin answers every route with a fixed JSON message.

Keep administration on a trusted path. For remote operation, forward local port 9090 through SSH to the host's loopback port 9090 and open the console locally. The admin listener uses HTTP. The client-facing TLS settings apply to the gateway listener. Each browser tab holds the operator token in memory until refresh or sign-out. The API uses the same bearer credential.

## Policy changes

A new database starts with [config/policy.json](../config/policy.json) or the document at `POLICY_FILE`. On restart, the saved revision takes precedence. Use the console or API to change an existing deployment. Run `npm run policy:check -- path/to/policy.json` before importing. The first request byte and the final response may span a configuration change. Each request uses the revision selected when its HTTP request handler starts.

| Field | Behavior |
| --- | --- |
| `mode` | `block` enforces the signature threshold. `monitor` records and forwards matches. Both modes enforce structural and resource limits. |
| `threshold` | Sum of distinct rule scores needed to block, 1–100. Each rule contributes once per request. |
| `methods` | Nonempty subset of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS |
| `bodyLimit` | Maximum bytes buffered for inspection, 1–1,048,576. Default 131,072. |
| `ratePerMinute`, `burst` | Per-peer token refill per minute and bucket capacity. Default 240 and 60. |
| `allowNetworks`, `denyNetworks` | IPv4/IPv6 IPs or CIDRs. Empty allowlist admits every peer outside the denylist. Deny wins. |
| `customRules` | Up to 32 case-insensitive literal matches with a stable `USR-` ID, a name, one field, and a score of 1–25 |
| `disabledRules` | List of rule IDs disabled globally |
| `exclusions` | Skip one rule in one field for one exact decoded path. Other rules and hard limits continue to run. |

A harmless example custom rule is shown below. Add this object to the `customRules` array in the advanced editor.

```json
{"id":"USR-CANARY","name":"Deployment canary","field":"header","literal":"bastion-demo-block","score":5}
```

Fields are `path`, `query`, `header` and `body`. Header inspection covers forwardable application headers, including cookies and authorization. For a narrow false positive on a specific form, an exclusion looks like `{"ruleId":"XSS-201","path":"/editor/preview","field":"body"}`. Review legitimate traffic when tuning. Changing a global threshold affects every request.

The console maintains up to 100 policy snapshots. Saving requires the active revision number. A stale update returns 409. Restoring a previous snapshot creates a new revision. A single gateway process must own each state directory.

## Core Rule Set

Compose starts the CRS layer in blocking mode at paranoia level 1. For a new application, set `CRS_MODE=DetectionOnly` and switch the gateway to Monitor to observe signature matches across both layers. Recreate the CRS service after changes to its environment. Roll out blocking after reviewing normal application traffic. Pin the selected image by digest in an externally deployed release and review CRS and Node updates regularly.

The two engines have independent settings and logs. A gateway event marked **Forwarded** with HTTP 403 means the next service returned 403. Consult the CRS audit log to determine whether CRS denied it. An application can also return 403. The gateway's **Blocked** metric counts only its own enforcement. CRS audit messages can contain matched text or identifying information. Limit access and configure container log rotation and retention separately.

See the upstream guides for more detail. [CRS image configuration](https://github.com/coreruleset/modsecurity-crs-docker), [CRS tuning guide](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/).

## HTTP behavior and limits

- The gateway accepts origin-form HTTP/1.1 request targets and dispatches only to its configured origin. It replaces the Host header, generates an `X-Request-ID` and sets forwarding identity from the socket. Incoming `Forwarded`, `X-Forwarded-*` and common forwarding aliases are discarded. Configure the application to trust only the chosen identity headers from its immediate proxy.
- UTF-8 JSON (including structured `+json` types), URL-encoded forms and plain text are inspected. Nonempty bodies need a supported media type. JSON keys and decoded string values are inspected, with depth and cardinality bounds. Ambiguous or invalid inputs, compressed request bodies, multipart uploads, binary uploads, request trailers and GET/HEAD bodies are rejected. The composed CRS allowlist is stricter about media types. Tune both layers for the application.
- The header budget is 16 KiB and the request-target budget is 8 KiB. The gateway permits up to 64 active requests and 512 connections. Body reads have a 10-second deadline, and upstream work has a 15-second deadline. Responses stream from the origin. If delivery has already begun, an upstream interruption closes the response.
- HTTP/2, HTTP/3, WebSocket upgrades, CONNECT, and long-lived streaming endpoints require a different integration. Parser-level rejects, handshake failures, upgrades and expectations can terminate before application event recording.
- Rate buckets use the TCP peer. A preceding proxy, load balancer or container NAT may share one bucket among many clients. The table holds up to 10,000 peers and declines new identities when full until idle entries are reclaimed. Buckets reset on restart. Multiple replicas need an external rate-limit and policy-coordination design.
- Bastion runs on one Node process and writes SQLite transactions synchronously. Measure throughput and latency using representative traffic on your hardware. Volumetric DDoS mitigation, bot reputation, identity-based authorization and application-specific business rules require additional controls.

## Telemetry and recovery

Event records store a request ID, time, method, pseudonymous client alias, gateway decision, HTTP status, rule IDs, score, policy revision and elapsed time. The alias is a truncated keyed HMAC that remains stable within a state directory. Events omit request paths, queries, application headers and bodies. Five-minute aggregates drive the dashboard. Windows group aligned time buckets and include the current partial bucket. End-to-end latency includes origin processing and response delivery.

Retention targets seven days and 10,000 recent detailed events. Periodic pruning and batched cleanup can briefly exceed the count. Aggregates age out after seven days. Instance-wide cumulative counters persist across restarts. Policy snapshots contain custom rules and network lists. Protect the state directory, its backups and generated exports.

For a consistent offline backup, stop the gateway cleanly, copy the entire state directory or volume, and restart. Restore into a dedicated directory owned by the gateway user. To rotate the operator credential, supply a new 32–256 character high-entropy secret via `ADMIN_TOKEN_FILE` and restart. A file setting takes precedence over `ADMIN_TOKEN`, then the locally generated token. Changing the active credential invalidates previous browser and API access. Preserve restricted permissions and protect any backup that contains a generated token.
