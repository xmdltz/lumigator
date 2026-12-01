# Threat model: NGINX2Root exposure in xmdltz/logseq and xmdltz/lumigator

Scope: the NGINX2Root nginx memory-corruption CVEs (CVE-2026-123007, -123633, -121810, -123634, -113425) plus the chained Linux SCTP kernel bug. Of the user's 38 GitHub repositories, only these two ship nginx; the other 36 were checked file by file and dropped (no nginx in any build/deploy definition). No infrastructure repository exists (user-confirmed).

## System overview and trust boundaries
Both repositories are **unmodified forks** (logseq/logseq, mozilla-ai/lumigator). **User-provided: the user does not deploy either image anywhere and uses the configs only as they are in the repos.** Any real-world exposure belongs to upstream projects and third parties who run the upstream images, not to the user.

| Component | Code | What it is |
|---|---|---|
| **logseq-webapp** | `logseq/Dockerfile`, `logseq/.github/workflows/build-docker.yml`, `logseq/docs/docker-web-app-guide.md` | Static Logseq web app served by `nginx:1.24.0-alpine3.17` (stock `default.conf`, port 80). Workflow pushes `ghcr.io/<owner>/logseq-webapp:latest` on release/dispatch. |
| **lumigator-frontend** | `lumigator/lumigator/frontend/Dockerfile`, `lumigator/frontend/nginx/default.conf.template` | Vue SPA served by `nginx:1.27.2-alpine-slim`; `location /api` reverse-proxies to the backend. |
| **lumigator-deploy** | `lumigator/docker-compose.yaml`, `lumigator/infra/mzai/helm/lumigator/charts/frontend/` (ConfigMap `nginx-conf`), `.github/workflows/lumigator_pipeline.yaml` | Compose publishes the frontend on host port 80; Helm ships the same server block; CI pushes `mzdotai/lumigator-frontend` (upstream's Docker Hub, needs upstream secrets). |
| **lumigator-backend** | `lumigator/lumigator/backend` | FastAPI upstream of `/api` (out of NGINX2Root scope except as the proxied upstream). |

Trust boundary of interest: network client -> nginx worker (unauthenticated, pre-request parsing). Secondary: nginx worker -> host kernel (SCTP chain, container escape).

## Entry points
- logseq: HTTP/1.1 on :80 (stock config); the guide adds `listen 443 ssl` via a mounted `ssl.conf` (no `http2`, no `quic`).
- lumigator: HTTP/1.1 on :80 / [::]:80; `proxy_pass http://$LUMIGATOR_API_HOST:$LUMIGATOR_API_PORT` — these are envsubst-rendered at container start (nginx image templates), so nginx sees a literal host, not a runtime variable.
- Neither config enables `http2`, `http3`/`quic`, `resolver`, `mirror`, `ssi`, or the `mail` module.

## Assets
- Host running a container (worker RCE -> kernel root via SCTP). **User-provided: no such host exists for these images.**
- lumigator backend API keys (Helm `openai-secret`, `mistral-secret`) reachable from a compromised frontend pod — only if deployed.

## Attacker profiles
- Unauthenticated remote attacker on the network path to nginx. **User-provided: none — the user runs neither image, so no attacker can reach them.**
- Third parties who build/run these forks' images: possible in principle (public repos), but not the user's exposure.

## Existing controls
- Configs avoid every NGINX2Root trigger: no HTTP/2 (blocks -123007, -123633), no QUIC (-121810), no resolver/variable proxy_pass with mirror/SSI (-123634), no mail proxy (-113425).
- No control pins nginx to a fixed version: base tags 1.24.0 and 1.27.2 are both inside the affected range (1.9.5–1.31.8); fix is >=1.31.9 / 1.30.7.

## Security invariants
- **Memory-safety of the edge server (CWE-190/787/416, NGINX2Root):** nginx base images must be pinned at or above 1.31.9 (mainline) / 1.30.7 (stable). Gap: `logseq/Dockerfile` (`nginx:1.24.0-alpine3.17`) and `lumigator/lumigator/frontend/Dockerfile` (`nginx:1.27.2-alpine-slim`) both pin affected versions.
- **Protocol surface minimisation:** server blocks must not add `http2`, `quic`/`http3`, `resolver` with variable `proxy_pass` plus `mirror`/SSI, or a `mail {}` block unless on a fixed nginx. Holds today in `default.conf.template`, Helm `nginx-cm.yaml`, and the guide's `ssl.conf`; the escape hatch is an operator-mounted conf.d file, as the logseq guide already encourages.
- **Upstream addressing (CWE-416 via resolver):** `proxy_pass` targets must resolve at config time. Holds: lumigator uses envsubst templating, not nginx variables.
- **Container/kernel isolation:** containers should not run with SCTP available on the host; no repo definition controls this (no infra repo).
- Other classes (authz, injection, SSRF, XSS, secrets) are outside this threat-scoped scan.

## Out of scope / accepted risk (user-provided)
- The user deploys neither image; exposure of these stale forks is accepted as not theirs to fix beyond optionally bumping the base tags.
- No infrastructure repository; deployment facts are limited to the compose/Helm files in lumigator.

## Open questions
- Should the forks be bumped/archived so nobody pulls a vulnerable image built from them?
