# OSAK operations runbook

This runbook covers the Docker Compose origin, the GitHub Actions release, and
the Cloudflare edge. It is intentionally written so a new operator can run it
without access to this development checkout.

## Safety boundaries

- The origin has no published API or PostgreSQL port in production. Only the
  `cloudflared` container makes outbound tunnel connections.
- Keep the production `.env` on the origin host with mode `0600`. It contains
  the database password, key pepper, Resend key, Turnstile secret and tunnel
  token. It never belongs in Git, an image, or a GitHub issue.
- Request bodies are not part of OSAK request logs. Do not paste an asset
  inventory into `docker compose logs`, CI output or an incident ticket.
- Backups contain the database. Store the backup volume on encrypted storage
  and restrict the Docker host account; retain only the documented period.

## Local stack

From the repository root:

```sh
cp .env.example .env
docker compose up --build
```

The root `compose.yaml` includes `deploy/docker-compose.yml` and uses the
isolated project name `osak-local`. API and Mailpit are loopback-only:

- API: <http://127.0.0.1:8000>
- Swagger: <http://127.0.0.1:8000/docs>
- Mailpit: <http://127.0.0.1:8025>
- PostgreSQL: `127.0.0.1:5433`

The one-shot `migrate` service waits for PostgreSQL, runs `alembic upgrade
head`, and must exit successfully before Compose starts the API and worker.
The worker must update
`OSAK_WORKER_HEARTBEAT_FILE` after each completed ingestion poll; a stale file
marks the worker unhealthy.

The worker image pins gocsaf `v3.7.1` and includes the upstream
`csaf_downloader` and `csaf_validator` binaries. A local tool check is:

```sh
docker compose exec worker csaf_downloader --version
docker compose exec worker csaf_validator --version
```

Connectors should invoke the downloader with a destination under
`/var/lib/osak/data`, strict validation, a descriptive User-Agent and an
explicit `--log_file` under that directory; the default current-directory log
would be read-only in the hardened image.

Create a local key in a second terminal. The plaintext is printed once:

```sh
docker compose run --rm api osak seed --dev
export OSAK_TEST_KEY='osak_test_<printed-value>'
curl -H "Authorization: Bearer $OSAK_TEST_KEY" http://127.0.0.1:8000/api/v1/vendors
```

Use `docker compose -p osak-local ...` explicitly if another checkout is using
the default project name. Production uses `osak-prod` and must not share local
volumes.

## Backups and restore

The production `backup` service writes PostgreSQL custom-format dumps and
SHA-256 sidecars to the Compose `backup-data` volume every 24 hours, retaining
14 days by default. A manual host backup is:

```sh
./deploy/scripts/backup.sh
```

Verify a dump before relying on it:

```sh
sha256sum -c backups/osak-<timestamp>.dump.sha256
docker run --rm -v "$PWD/backups:/backups:ro" \
  postgres:16.6-alpine pg_restore --list /backups/osak-<timestamp>.dump >/dev/null
```

On srv2 CT 203, use both Compose files so the commands target the production
services and PostgreSQL port. If the selected dump is in the scheduled
backup volume, copy it to the host with `docker compose cp` and verify its
checksum inside the backup service before restoring it.

```bash
cd /opt/osak
compose=(docker compose --env-file .env -f deploy/docker-compose.prod.yml \
  -f deploy/docker-compose.ct203.production.yml --profile public)
dump_name=osak-YYYYMMDDTHHMMSSZ.dump
umask 077
mkdir -p backups
"${compose[@]}" exec -T backup sha256sum -c "/backups/$dump_name.sha256"
"${compose[@]}" cp "backup:/backups/$dump_name" "backups/$dump_name"
```

After incident approval, stop API, worker and cloudflared, then take a current
backup with `./deploy/scripts/backup.sh`. Restore a dump into a fresh database
when its schema differs from the current one so objects created by later
migrations cannot interfere. Keep the original database available until the
restored service passes smoke tests.

```bash
restore_db=osak_restore_YYYYMMDD
"${compose[@]}" stop api worker cloudflared
./deploy/scripts/backup.sh
"${compose[@]}" exec -T postgres sh -ec '
  createdb --port "${POSTGRES_PORT:-5432}" --username "$POSTGRES_USER" \
    --template template0 "$1"
' sh "$restore_db"
"${compose[@]}" exec -T postgres sh -ec '
  pg_restore --port "${POSTGRES_PORT:-5432}" --username "$POSTGRES_USER" \
    --dbname "$1" --single-transaction --no-owner --no-privileges
' sh "$restore_db" < "backups/$dump_name"
```

Set `POSTGRES_DB` in the protected `.env` to the restored database name.
Update the database name in any explicit database URL set there. Run the
migration gate with the intended release image, then smoke-test REST and MCP
before closing the incident.

```bash
"${compose[@]}" up -d --wait postgres
"${compose[@]}" up -d --force-recreate migrate
"${compose[@]}" wait migrate
"${compose[@]}" run --rm --no-deps --entrypoint python api -c '
from osak.accounts.service import roll_up_usage
from osak.core.db import session_scope

with session_scope() as session:
    roll_up_usage(session)
'
"${compose[@]}" up -d api worker backup cloudflared
```

## Secret rotation

1. Generate replacement values in a secure password manager; do not put them
   in a pull request.
2. Update the host `.env` atomically and `chmod 600` it.
3. For `OSAK_ORIGIN_SHARED_SECRET`, update the Worker secret binding and the
   origin in one controlled window. The Worker sends it as the
   `x-osak-origin-secret` header; a mismatch should fail closed.
4. For `CLOUDFLARED_TUNNEL_TOKEN`, create/revoke the token in Cloudflare and
   recreate only the cloudflared container.
5. For `RESEND_API_KEY` or `TURNSTILE_SECRET_KEY`, update the provider and
   recreate API/worker.
6. Rotating `OSAK_KEY_PEPPER` invalidates stored key
   hashes. Plan a maintenance window to issue replacement keys; never log or
   email the old plaintext again.
7. Run the authenticated smoke test and inspect only metadata logs.

```sh
docker compose --env-file .env -f deploy/docker-compose.prod.yml up -d --force-recreate api worker cloudflared
```

## Troubleshooting checks

```sh
docker compose --env-file .env -f deploy/docker-compose.prod.yml ps
docker compose --env-file .env -f deploy/docker-compose.prod.yml logs --since=10m api worker migrate
docker inspect --format '{{json .State.Health}}' "$(docker compose --env-file .env -f deploy/docker-compose.prod.yml ps -q worker)"
```

The worker is unhealthy when its heartbeat is older than five minutes. Check
the connector schedule and source rate limits before restarting it. Never use
debug logging that includes request bodies.

