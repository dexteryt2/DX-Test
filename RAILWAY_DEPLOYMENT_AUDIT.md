# 3x-ui Railway Modernization — Deployment Audit (Phase 1)

Scope: deployment-only. No renaming, rebranding, or unrelated refactors were made.
Three files changed/added; everything else in the repo is untouched.

| File | Status |
|---|---|
| `Dockerfile` | Modified — 2 additive lines only (copies `railway-entrypoint.sh` into the final image and marks it executable). Every existing line is unchanged. |
| `railway-entrypoint.sh` | New. Only ever executed on Railway. |
| `railway.toml` | New. Did not previously exist in the repo. |

---

## 1. Source evidence gathered before designing anything

- **Port**: `internal/web/service/setting.go` stores the panel's port as a DB row, `defaultValueMap["webPort"] = "2053"`, read/written via `SettingService.GetPort()/SetPort()`. There is **no** `PORT` env var anywhere in the Go source or shell scripts (`grep -rn "PORT"` across `*.go`/`*.sh` returned nothing) — Railway's injected `$PORT` is not wired to anything today.
- **Listen address**: `web.go` builds the listener with `net.JoinHostPort(listen, port)` where `listen` comes from `SettingService.GetListen()` (default `""`). An empty host in Go's `net.Listen("tcp", ...)` already binds all interfaces, so the app already listens on all interfaces by default — no code change needed there, only the port needs to move.
- **CLI already has the exact tool needed**: `main.go`'s `setting` subcommand supports `-port` and `-listenIP`, and `DockerEntrypoint.sh` already shells out to `x-ui setting -show true` to read the configured port for fail2ban's exempt-ports list. This is the same mechanism I reused, so the Railway path exercises no new code inside the Go binary.
- **DB location**: `config.go`'s `GetDBFolderPath()` defaults to `/etc/x-ui` on non-Windows, and the Dockerfile already declares `VOLUME [ "/etc/x-ui" ]`. This is the directory that must become a Railway Volume.
- **Frontend → Go embed pipeline**: `frontend/vite.config.js` builds to `internal/web/dist` (`path.resolve(__dirname, '../internal/web/dist')`), and `internal/web/*.go` embeds it with `//go:embed all:dist`. The Dockerfile's frontend stage already builds to that exact path and copies it into the builder stage before `go build`. This pipeline is correct as-is — I did not touch it.
- **Node base image**: the Dockerfile uses `node:22-alpine`. I checked whether this needed to move to Debian per the "avoid Alpine unless justified" instruction. `frontend/package-lock.json` explicitly lists musl-target optional native binaries (`@rolldown/binding-linux-x64-musl`, `lightningcss-linux-x64-musl`, etc.) — i.e., this exact dependency tree already resolves and ships musl binaries for Alpine. That's direct evidence Alpine is compatible with the current lockfile, so I left it unchanged.
- **fail2ban**: `DockerEntrypoint.sh` starts fail2ban only when `XUI_ENABLE_FAIL2BAN=true` (the Dockerfile's default), and `docker-compose.yml` documents that fail2ban's iptables actions require `NET_ADMIN`/`NET_RAW`. Railway containers don't grant these capabilities, so fail2ban must be off there.
- **Railway's ENTRYPOINT override semantics**: confirmed against Railway's own docs — for Dockerfile/image deployments, a service's `startCommand` overrides the image's `ENTRYPOINT` *for that service*, in exec form. It does not touch the Dockerfile itself or any other deployment target. This is what makes it safe to point Railway at a different entrypoint without touching the Dockerfile's `ENTRYPOINT`/`CMD`, which every other deployment target (Docker, docker-compose, VPS via the `x-ui.service.*` units, systemd) continues to use unmodified.
- **Go build**: already multi-stage, builds `x-ui` from source in the `golang:1.26-alpine` stage — no change needed. Note: `DockerInit.sh` separately downloads pre-built `Xray-core`/`mtg` release binaries and geo-data files; this is existing upstream design (3x-ui is a management UI around the third-party Xray-core binary, not a reimplementation of it) and is unrelated to “build the Go binary from source,” which the Dockerfile already does. I left this untouched since it's out of scope for a deployment-only phase and isn't something this repo can build from source itself.

## 2. Design decisions and why

**Why a separate `railway-entrypoint.sh` instead of editing `DockerEntrypoint.sh`:**
Editing the shared entrypoint would mean every Docker/VPS/compose user's container now runs Railway-detection logic on every boot, however harmless. Keeping it as a separate file that only Railway's `startCommand` invokes means Docker, docker-compose, and VPS deployments are provably unaffected — they never read `railway.toml` and their `ENTRYPOINT` is untouched.

**Why the Railway script execs into `DockerEntrypoint.sh` rather than duplicating logic:**
Per the "reuse existing startup flow" requirement — signal handling, logging, and the actual `x-ui` launch stay on one code path shared by every deployment target. The only things `railway-entrypoint.sh` does on its own are the two things that are genuinely Railway-specific: syncing `$PORT` and forcing fail2ban off.

**Why sync `$PORT` into the DB instead of making the Go app read `$PORT` directly:**
The app's port is a runtime, user-editable panel setting (changeable from the web UI itself), not a static config value — baking in `$PORT`-awareness at the Go level would mean the panel's own "change port" UI and Railway's injected variable could fight each other after the first boot. Using the existing `x-ui setting -port` CLI (the same one already used for fail2ban's exempt list) makes the sync idempotent and keeps a single source of truth (the DB) for "what port is the panel on," on every platform.

**Why `-listenIP 0.0.0.0` is set explicitly for Railway even though the default already binds all interfaces:**
The default is `""` (all interfaces) only until someone runs `x-ui setting -listenIP <something>` for another reason (e.g., following a VPS hardening guide). Explicitly forcing `0.0.0.0` on every Railway boot guarantees Railway's routing layer can always reach the container regardless of prior settings, without touching the `listen` behavior anywhere else.

**Why fail2ban is force-disabled rather than left to the Railway operator to toggle:**
The spec's rule was to disable it specifically because Railway containers lack `NET_ADMIN`/`NET_RAW`, which is a platform capability constraint, not a preference. Leaving it toggleable would just reintroduce the crash-prone iptables path the requirement was trying to avoid.

## 3. Files

### `railway.toml`
- `builder = "DOCKERFILE"` — Railway always builds from a Dockerfile if one exists at the root, but this makes the choice explicit and future-proof.
- `startCommand` — points at the new entrypoint, in shell form (`/bin/sh /app/railway-entrypoint.sh`) rather than exec/JSON-array form, since the script itself does variable handling (`$PORT`) that only needs to be readable by the shell running *inside* the script, not by Railway's start-command parser — this avoids the exec-form variable-expansion pitfall Railway's own docs warn about.
- `healthcheckPath = "/"` — the panel's login page renders at the configured `webBasePath` (default `/`) without requiring auth, so it's a valid, free liveness check. Documented the caveat if `webBasePath` is customized.
- `restartPolicyType = "ON_FAILURE"` with a small retry cap — avoids infinite restart loops if misconfiguration causes an immediate crash.

### `railway-entrypoint.sh`
POSIX `sh`, no bashisms — matches `DockerEntrypoint.sh`'s own shebang (`#!/bin/sh`) and the Alpine final image, which doesn't ship `bash` for the entrypoint. Idempotent: safe on every restart/redeploy. See the file for full inline comments on the three responsibilities (sync port, force fail2ban off, `exec` into the shared entrypoint).

### `Dockerfile`
Only two lines added (one `COPY`, one addition to the existing `chmod +x` list) to place `railway-entrypoint.sh` in the final image. `ENTRYPOINT`, `CMD`, `EXPOSE`, `VOLUME`, and every `ENV` default are byte-for-byte unchanged, so `docker build`, `docker run`, `docker-compose up`, and the VPS `install.sh`/systemd path (which don't use this Dockerfile's runtime image at all) are all unaffected.

### `.dockerignore`
Audited — no changes needed. It already excludes `.git`, `node_modules`, build output, and local data/cert directories; nothing in this phase adds files that need to be excluded (the new shell script and toml file are small, non-sensitive, and belong in the image/build context).

---

## 4. Persistent storage

Mount a **Railway Volume at `/etc/x-ui`**. This is the exact directory `config.GetDBFolderPath()` defaults to and the same path the Dockerfile already declares as `VOLUME`. It holds the SQLite database (`x-ui.db`) with all panel settings, inbounds, and user data. Without a volume here, every redeploy loses all panel configuration.

If you switch to Postgres (`XUI_DB_TYPE=postgres` + `XUI_DB_DSN=...`, supported by the existing `docker-compose.yml` `postgres` profile and `config.GetDBKind()`), the volume requirement moves to whatever Postgres instance you point at (e.g., a Railway Postgres plugin) and `/etc/x-ui` no longer needs to persist the DB itself — though certs (`webCertFile`/`webKeyFile`, if used) may still live under `/etc/x-ui` or wherever you point them, so keep the volume unless you've confirmed you don't store anything else there.

---

## 5. Railway dashboard setup steps

1. Create a new Railway service from this repo. Railway will detect the root `Dockerfile` and the new `railway.toml` automatically.
2. Add a **Volume**, mount path `/etc/x-ui`.
3. In the service's **Variables** tab, set anything you'd normally set via `docker-compose.yml`'s `environment:` block if you want non-default behavior, e.g.:
   - `XRAY_VMESS_AEAD_FORCED=false` (matches the existing compose file's default)
   - `XUI_INIT_WEB_BASE_PATH=/some-path` if you want a non-root base path on **first boot only** (it's a one-time default, per `setting.go`'s `defaultValueMap`)
   - Postgres vars (`XUI_DB_TYPE`, `XUI_DB_DSN`) if you're using an external Postgres instead of the SQLite volume.
   - Do **not** set `XUI_ENABLE_FAIL2BAN` — `railway-entrypoint.sh` forces it to `false` unconditionally on Railway regardless of this variable, since the platform doesn't grant the capabilities fail2ban needs.
4. Generate a Railway domain (or attach a custom one) once the first deploy is healthy.
5. After first deploy, log in with the default `admin`/`admin` credentials shown in `install.sh`'s equivalent first-run flow, and immediately change the username/password and 2FA from the panel UI (same as any other deployment).

---

## 6. Compatibility notes

- **Docker / `docker run`**: unaffected. `ENTRYPOINT`/`CMD` unchanged; `railway-entrypoint.sh` sits in the image unused unless something explicitly runs it.
- **docker-compose**: unaffected — `docker-compose.yml` was not modified and doesn't reference the new files.
- **VPS (`install.sh`) / systemd (`x-ui.service.*`)**: completely separate code path (native binary + systemd unit), never touches the Dockerfile or `railway.toml` at all.
- **Railway**: the only target that reads `railway.toml` and therefore the only one where `startCommand` overrides the image's default `ENTRYPOINT`.

---

## 7. Final audit

- [x] Every deployment-related file inspected (`Dockerfile`, `docker-compose.yml`, `DockerEntrypoint.sh`, `DockerInit.sh`, `install.sh`, `.dockerignore`, `x-ui.service.*`, `.env.example`).
- [x] Go build flow verified: multi-stage, `CGO_ENABLED=1`, builds from source, unchanged.
- [x] Frontend build flow verified: Vite → `internal/web/dist` → Go embed, unchanged and confirmed correct.
- [x] Runtime startup verified: port/listen are DB-backed settings, not env-driven, confirmed via `setting.go` and `web.go`.
- [x] Docker stages verified: frontend → builder → final, unchanged except the two additive lines.
- [x] Railway startup sequence verified against Railway's documented `startCommand` override semantics.
- [x] No renaming, rebranding, or unrelated refactors performed.
- [x] No dependency lockfiles or generated metadata touched.

## 8. Shared-port inbounds: Railway TCP Proxy requirement

Railway's free-tier HTTP domain is pointed at port 8880 only (nginx merges panel + sub-server onto that port). The `stream{}` block generated by the shared-port renderer binds arbitrary public ports like 443 or 8443 inside the container for SNI/Path-based routing of Xray inbounds. **However, Railway's TCP Proxy is a separate, per-port resource that must be manually added in the Railway dashboard for each public port you want reachable from the internet.**

Without a Railway TCP Proxy pointed at the shared port, traffic to that port from the internet never reaches the container at all — the nginx config can be perfectly correct and `nginx -t` can pass, but the connection simply never arrives.

**Action required for each shared-port inbound:** In the Railway service dashboard, go to **Settings → Networking → TCP Proxy** and add a proxy for the public port number (e.g. 443, 8443). This is a one-time, per-port manual action. The application has no Railway API access to provision this itself.

The diagnostic endpoint `GET /panel/api/inbounds/sharedPortNginxState` (available to admin users via the panel UI or Bearer token) returns the last render outcome (success/failure, timestamp, nginx stderr on failure) and the live generated routing configs, so you can verify the nginx side is correct before debugging the TCP Proxy side.

## 9. Checklist before merging

- [ ] `docker build .` still succeeds unmodified (sanity check that the two added lines don't break the build context).
- [ ] `docker run` / `docker-compose up` still boots normally and the panel is reachable on port 2053 as before.
- [ ] Deploy to a Railway staging environment; confirm the healthcheck passes and the generated domain reaches the login page.
- [ ] Restart the Railway service (redeploy) and confirm the panel port didn't get reset or duplicated (idempotency check on `railway-entrypoint.sh`).
- [ ] Confirm fail2ban does **not** start on Railway (check logs for the "Disabling fail2ban" line) and confirm it still **does** start on a plain `docker run -e XUI_ENABLE_FAIL2BAN=true ...`.
- [ ] Attach the Railway Volume at `/etc/x-ui`, redeploy, and confirm settings/inbounds persist across a redeploy.
- [ ] Confirm VPS install (`install.sh`) and the systemd unit still work unmodified on a scratch VM (regression check, since these were never touched but are the highest-risk-if-broken path).
- [ ] If you use a custom `webBasePath`, update `railway.toml`'s `healthcheckPath` to match before relying on the healthcheck.
