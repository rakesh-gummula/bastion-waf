#!/usr/bin/env bash
set -euo pipefail
# Use a project-scoped volume. The caller owns stack startup and teardown.
base=http://127.0.0.1:8080
body=$(curl --noproxy '*' --fail --silent --show-error --retry 45 --retry-all-errors --retry-delay 2 --max-time 4 "$base/shop")
[[ "$body" == *'Bastion sample origin'* ]]
code=$(curl --noproxy '*' --silent --show-error --max-time 5 --output /dev/null --write-out '%{http_code}' -H 'X-Bastion-CI: policy-canary' "$base/shop")
[[ "$code" == 403 ]]
code=$(curl --noproxy '*' --silent --show-error --max-time 5 --output /dev/null --write-out '%{http_code}' http://127.0.0.1:9090/api/policy)
[[ "$code" == 401 ]]
echo 'Verified the protected origin, ModSecurity deny rule, and private admin API.'
