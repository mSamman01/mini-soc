#!/usr/bin/env bash
# minisoc-queue-report.sh: read-only look at Shuffle's database (OpenSearch) on soc-tools.
# Shows every index with its document count, the workflow runs by status, and the newest
# documents of any run-queue index. Changes nothing, and prints no secrets: the OpenSearch
# admin password is read inside the container and passed to curl through a pipe, never shown.
#
# Run on soc-tools:  sudo bash minisoc-queue-report.sh
set -uo pipefail
[ "$(hostname)" = "soc-tools" ] || { echo "STOP: this is $(hostname), not soc-tools"; exit 1; }
[ "$(id -u)" = "0" ] || { echo "STOP: run it with sudo"; exit 1; }

# Same helper as the session-end routine: curl inside the OpenSearch container, GET only here.
os() { docker exec shuffle-opensearch sh -c 'printf "user = \"admin:%s\"\n" "$OPENSEARCH_INITIAL_ADMIN_PASSWORD" | curl -sk -K - -X GET "https://localhost:9200/$1"' _ "$1"; echo; }

echo "== Indices and document counts"
os "_cat/indices?h=index,docs.count&s=index"

echo "== Workflow runs by status (workflowexecution-000001)"
for status in EXECUTING WAITING FINISHED ABORTED FAILURE; do
  printf '%-10s ' "$status"
  os "workflowexecution-000001/_count?q=status:$status"
done

echo "== Queue indices (name contains 'queue'): count, then the field names of one document"
for idx in $(os "_cat/indices?h=index" | grep -i queue); do
  printf '%s  ' "$idx"; os "$idx/_count"
  os "$idx/_search?size=1" | grep -o '"_source":{[^}]*' | grep -o '"[a-z_]*":' | sort -u | tr '\n' ' '; echo
done
