#!/usr/bin/env bash
set -euo pipefail

host=eruin.mooo.com
curl_args=(--noproxy '*' --silent --show-error --connect-timeout 4 --max-time 10 --output /dev/null)
case "${1:-}" in
  --mini) curl_args+=(--resolve "$host:80:192.168.0.5" --resolve "$host:443:192.168.0.5") ;;
  --public) ;;
  *) echo "Usage: $0 --mini|--public" >&2; exit 2 ;;
esac
if (( $# != 1 )); then
  echo "Select exactly one ingress path." >&2
  exit 2
fi

base=/google-automation/
redirect=$(curl "${curl_args[@]}" --write-out '%{http_code} %{redirect_url}' "http://$host$base")
case "$redirect" in
  "301 https://$host$base"|"308 https://$host$base") ;;
  *) echo "HTTP did not redirect permanently to the public HTTPS URL." >&2; exit 1 ;;
esac

for path in "$base" "${base}privacy.html" "${base}terms.html"; do
  status=$(curl "${curl_args[@]}" --write-out '%{http_code}' "https://$host$path")
  if [[ "$status" != 200 ]]; then
    printf 'HTTPS returned %s for %s\n' "$status" "$path" >&2
    exit 1
  fi
  printf 'HTTPS 200 %s\n' "$path"
done
