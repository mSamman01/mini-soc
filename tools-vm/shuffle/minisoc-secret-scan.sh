#!/usr/bin/env bash
# minisoc-secret-scan: checks whether a secret (an API key, a token, a webhook
# URL) is stored in plain text anywhere Shuffle keeps data on soc-tools.
#
# It never prints the secret. It reads it from a hidden prompt, hands it to
# grep through a pipe (never as a command-line argument), and prints only
# counts and the names of the places where it was found.
#
# Install (Mini SOC lab): copy to soc-tools, check the sha256, then
#   sudo install -o root -g root -m 750 /tmp/minisoc-secret-scan.sh /usr/local/sbin/minisoc-secret-scan
# Use:
#   sudo minisoc-secret-scan "VirusTotal key"
# Exit code: 0 = not found anywhere, 1 = found somewhere, 2 = check not possible.

set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then echo "Run it with sudo." >&2; exit 2; fi
if [ "$(hostname)" != "soc-tools" ]; then echo "Wrong machine: $(hostname)" >&2; exit 2; fi

label="${1:-secret}"
read -rs -p "Paste the $label (hidden), then press Enter: " SECRET < /dev/tty; echo
if [ "${#SECRET}" -lt 16 ]; then
  echo "Too short (${#SECRET} characters): nothing checked." >&2
  unset SECRET; exit 2
fi
echo "Looking for a ${#SECRET}-character $label ..."

# The secret only ever travels through pipes.
pattern()     { printf '%s\n' "$SECRET"; }
count_lines() { grep -c -F -f <(pattern); }
count_hits()  { grep -o -F -f <(pattern) | wc -l; }

# Ask OpenSearch from inside its own container. Its admin password is read
# there from the container's environment and also goes to curl through a pipe.
os() {
  docker exec shuffle-opensearch sh -c \
    'printf "user = \"admin:%s\"\n" "$OPENSEARCH_INITIAL_ADMIN_PASSWORD" | curl -sk -K - "https://localhost:9200/$1"' _ "$1"
}

places=0
report() { echo "  FOUND: $1"; places=$((places + 1)); }

echo "== 1. OpenSearch indices (Shuffle's database)"
indices=$(os '_cat/indices?h=index' | grep -v '^\.' | grep -E '^[a-z0-9_.-]+$' | sort)
if [ -z "$indices" ]; then
  echo "  Could not list the indices (is OpenSearch up?). Check not complete." >&2
  unset SECRET; exit 2
fi
n_idx=0
for i in $indices; do
  n_idx=$((n_idx + 1))
  n=$(os "$i/_search?size=10000" | count_hits)
  if [ "$n" -ne 0 ]; then report "index $i ($n times)"; fi
done
echo "  $n_idx indices checked"

echo "== 2. Containers: their settings (environment) and their logs"
n_ct=0
for c in $(docker ps -a --format '{{.Names}}'); do
  n_ct=$((n_ct + 1))
  vars=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$c" \
         | grep -F -f <(pattern) | cut -d= -f1 | tr '\n' ' ')
  if [ -n "$vars" ]; then report "container $c, setting(s): $vars"; fi
  n=$(docker logs "$c" 2>&1 | count_lines)
  if [ "$n" -ne 0 ]; then report "container $c, logs ($n lines)"; fi
done
echo "  $n_ct containers checked"

echo "== 3. Files under /opt/shuffle (only file names are shown)"
n_files=$(find /opt/shuffle -type f 2>/dev/null | wc -l)
while IFS= read -r f; do
  report "file $f"
done < <(grep -rlF -f <(pattern) /opt/shuffle 2>/dev/null)
echo "  $n_files files checked"

unset SECRET
echo "== Result: the $label was found in $places place(s)"
if [ "$places" -gt 0 ]; then exit 1; fi
exit 0
