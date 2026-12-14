# Google OAuth 안내 사이트 — miniPC 운영

> **2026-12-06**: 80/443 바인딩을 `0.0.0.0` → `192.168.0.3`으로 축소했다(18082는 원래 LAN 전용). Tailscale 주소
> `eruinserver.your-tailnet.ts.net:443`에서 공개 사이트가 인증서 불일치로 뜨던 것을 없앴다. LAN 복구 경로·Antigrid 전달은 유지.
> 이전 compose: `docker-compose.yml.bak-20261206`. 외부 네트워크는 재생성되지 않았다(ID 불변 확인).
> ⚠️ `renew_cert.sh`는 이전 구성(.3에서 TLS 종료) 잔재다. 실행하면 컨테이너가 `nginx.conf`(HTTP)로 다시 로드돼 TCP 전달이 깨진다.
> 인증서 갱신은 miniPC의 `certbot.timer`가 한다. 이 스크립트는 실행하지 않는다(예약 없음 확인).

2026-11-08에 정적 문서와 HTTPS 처리를 miniPC `miniserver` (`192.168.0.5`)로 이전했다.

공개 주소는 유지한다.

- https://eruin.mooo.com/google-automation/
- https://eruin.mooo.com/google-automation/privacy.html
- https://eruin.mooo.com/google-automation/terms.html

이 사이트는 개인 Google OAuth 앱의 안내·개인정보처리방침·이용약관을 제공한다.

## 현재 역할

2026-11-18부터 공유기가 공개 TCP 80/443을 miniPC `192.168.0.5`의 같은 포트로 직접 전달한다.
Proton VPN 외부 경로에서 HTTP→HTTPS 리다이렉트와 HTTPS 세 페이지를 확인했고,
miniPC 접근 로그에는 외부 요청 주소가 직접 기록됐다.

본 서버의 `google-server-site` 컨테이너는 기존 LAN 경로와 복구용 TCP 전달을 유지한다.
`.3:18082`는 miniPC의 Antigrid로 전달한다. TLS 인증서와 Antigrid 토큰은 miniPC에서 처리한다.

```bash
docker compose up -d
docker exec google-server-site nginx -t -c /etc/nginx/task/ingress.conf
docker exec google-server-site nginx -c /etc/nginx/task/ingress.conf -s reload
```

외부 Docker 네트워크 `google-server-site_default`를 유지한다. 본 서버 `lan_guard`의 miniPC 전달 허용 규칙이 해당 네트워크와 연결돼 있으므로 임의로 삭제·재생성하지 않는다.

## 문서 수정 및 인증서

이 디렉터리의 `public/`과 `nginx/native.conf`를 본 서버에서 편집하고 검증한다.
변경을 공개 사이트에 반영하려면 miniPC의 `/home/eruin/project/google-server-site/`로 배포한다.

miniPC에서 사용하는 명령:

```bash
sudo systemctl status google-server-site.service
sudo systemctl reload google-server-site.service
sudo systemctl list-timers certbot.timer
sudo certbot renew --cert-name eruin.mooo.com --dry-run --no-random-sleep-on-renew
```

인증서는 miniPC `/etc/letsencrypt`에서 관리한다. 해당 사이트만 갱신하도록 `certbot.service` override를 설치했으며 갱신 성공 후 웹서비스를 reload한다. 공개 경로를 통한 모의 갱신 및 deploy hook 실행을 검증했다.
본 서버의 매일 03:17 갱신 cron은 해제했다. 본 서버의 이전 인증서 및 `renew_cert.sh`는 복구용 기록이며 현재 갱신 경로가 아니다.

## 백업

이전 작업 기록은 `/home/eruin/project/infra/migrations/20261108-minipc`에 있다.
인증서와 이전 구성의 복구 아카이브는 별도 디스크의
`/srv/backup/eruin-archives/minipc-migration-20261108`에 소유자 전용으로 보관한다.
LAN에서 `bash tools/verify-ingress.sh --mini`로 miniPC의 HTTP 리다이렉트와
세 페이지의 TLS를 확인할 수 있다. 공개 경로는 집 LAN 밖에서
`bash tools/verify-ingress.sh --public`으로 검증한다.

## Code antislop

Run `python3 tools/antislop.py .` (or a file/directory path); add `--json` for
machine-readable findings. All patterns, severities, language mappings, and path
exclusions live in `tools/antislop.json`; use `--config PATH` to override it.
Exit 0 means no errors, 1 means findings at error severity (secrets/stubs), and 2
means an input/configuration failure. `--strict` also fails on warnings.
Diagnostics include locations and rule names, never source snippets or secrets.
Intentional exceptions use `antislop: ignore — reason` in a comment on the same
line or immediately before the affected line; abstract hooks and license comments
are recognized automatically. Fixture sources, generated and vendored paths are
excluded by config. Run the offline checker tests with
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v`.
