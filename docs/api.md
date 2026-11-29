# Administrative API

Use the private admin listener (default `127.0.0.1:9090`). Send `Authorization: Bearer <operator-token>` on data, mutation, export and metrics requests. The console assets and the liveness probe are public on that listener. Failed credential checks are rate-limited per peer. Mutation bodies must be JSON and fit within 64 KiB.

| Method | Path | Result |
| --- | --- | --- |
| GET | `/healthz` | Admin process liveness |
| GET | `/api/status` | Version, configured upstream, uptime and demo flag |
| GET | `/api/summary?range=24h` | Counts, mean elapsed time, binned series, active revision and mode. Ranges are `1h`, `24h` and `7d`. |
| GET | `/api/events?outcome=blocked&limit=25` | Recent matching event records and a `nextBefore` cursor. Set `before` to the last seen sequence number for the next page. Maximum 100 rows. |
| GET | `/api/export?outcome=flagged&limit=1000` | Matching records in newline-delimited JSON. Paging also accepts `before`. |
| GET | `/api/policy` | Active revision, full gateway policy and built-in rule catalog |
| PUT | `/api/policy` | Validate and activate a complete policy. Body contains `expectedRevision` and `policy`. |
| GET | `/api/revisions` | Recent revision numbers and timestamps |
| GET | `/api/revisions/{revision}` | Complete policy snapshot for a retained revision |
| POST | `/api/restore` | Activate a retained snapshot as a new revision. Body contains `expectedRevision` and `revision`. |
| GET | `/metrics` | Prometheus request counters by outcome and active policy revision gauge |

Event outcomes are `passed`, `flagged`, `blocked` and `error`. A flagged request was forwarded with one or more signature matches. Scores below the blocking threshold also produce this outcome. Omit the filter for all outcomes. Timestamps use Unix milliseconds. HTTP 499 is an internal event status for an interrupted client connection.

For a script fetching the active mode, read the generated token through a private environment and keep it out of logs. This example runs in the native project's working directory.

```sh
node --input-type=module <<'JS'
import {readFileSync} from 'node:fs';
const token = readFileSync('state/operator.token', 'utf8').trim();
const response = await fetch('http://127.0.0.1:9090/api/policy', {
  headers: {Authorization: 'Bearer ' + token}
});
if (!response.ok) throw new Error('HTTP ' + response.status);
const {rev, policy} = await response.json();
console.log({revision: rev, mode: policy.mode});
JS
```

Policy writes return the new `rev`. A stale revision returns 409. Invalid policy documents return 400. After a conflict, fetch the latest policy, reconcile the edit and submit the current revision. Metrics and exports use the same private token as policy writes.
