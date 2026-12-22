#!/usr/bin/env bash
set -euo pipefail
umask 077
script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec 9>"$script_dir/.renew.lock"
flock -n 9 || exit 0
timeout 10m docker run --rm \
  -v /home/eruin/project/infra/nginx/letsencrypt:/etc/letsencrypt \
  -v /home/eruin/project/infra/nginx/certbot:/var/www/certbot \
  certbot/certbot:latest renew --cert-name eruin.mooo.com \
  --webroot -w /var/www/certbot --no-random-sleep-on-renew --non-interactive --quiet
docker exec google-server-site nginx -t -c /etc/nginx/task/nginx.conf
docker exec google-server-site nginx -c /etc/nginx/task/nginx.conf -s reload
