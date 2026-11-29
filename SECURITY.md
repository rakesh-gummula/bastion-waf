# Security reporting

If private vulnerability reporting is enabled for the GitHub repository, use **Security → Report a vulnerability**. Otherwise, contact a maintainer privately using the contact method on their GitHub profile. Include the affected revision, configuration, observed impact and a minimal benign regression case. Redact tokens, cookies, private URLs and real customer data.

## Deployment boundary

Bastion is a single-instance HTTP/1.1 gateway for a fixed upstream. Only the admin listener serves the console, policy API and metrics. Keep it on loopback, or reach it through a private authenticated tunnel. Anyone with the operator token can change policy and read events. Keep the origin reachable only through the intended inspection chain.

The gateway uses the socket peer for rate limiting and access policy. A load balancer or container networking layer can collapse multiple clients to one address. Verify the observed identity in your deployment before relying on per-client controls.

See [operations and limits](docs/operations.md) for supported request formats, logging boundaries, credential rotation and backups.
