#!/bin/sh
set -e

# Wait for PostgreSQL if a remote/container host is specified
if [ -n "$POSTGRES_HOST" ] && [ "$POSTGRES_HOST" != "localhost" ] && [ "$POSTGRES_HOST" != "127.0.0.1" ]; then
    echo "Waiting for PostgreSQL at $POSTGRES_HOST:${POSTGRES_PORT:-5432}..."
    while ! python -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(('$POSTGRES_HOST', int('${POSTGRES_PORT:-5432}')))
    s.close()
    sys.exit(0)
except Exception:
    sys.exit(1)
" 2>/dev/null; do
        sleep 1
    done
    echo "PostgreSQL is ready!"
fi

# Apply committed migrations on every boot. This is on by default because a
# deploy that ships new code but skips its migration leaves the schema behind
# the models: Django then plans a cascade DELETE against a table that does not
# exist and workspace deletion returns 500. Render has no build step that runs
# migrations (build_files.sh is a Vercel artefact), so gating this behind an
# env var nobody was told to set is how 0019_workspaceinvite never reached the
# deployed database. Opt out only for a read-only replica, with RUN_MIGRATIONS=false.
if [ "${RUN_MIGRATIONS:-true}" != "false" ] && [ "${RUN_MIGRATIONS:-true}" != "0" ]; then
    echo "Applying database migrations..."
    python manage.py migrate --noinput
else
    echo "RUN_MIGRATIONS is disabled; the schema is not being checked on this boot." >&2
fi

# Collect static files on every boot unless explicitly disabled. Render's
# Docker service has no build step that runs collectstatic, so making this
# opt-in left the admin without CSS until someone remembered to set the env
# var. Mirrors the migrations gate above: on by default, opt out for a
# read-only replica with COLLECT_STATIC=false.
if [ "${COLLECT_STATIC:-true}" != "false" ] && [ "${COLLECT_STATIC:-true}" != "0" ]; then
    echo "Collecting static files..."
    python manage.py collectstatic --noinput
else
    echo "COLLECT_STATIC is disabled; static files were not collected." >&2
fi

# Start the OPAQUE sidecar when it is configured. OPAQUE_SIDECAR_TOKEN and
# OPAQUE_SERVER_KEY_MATERIAL are required: the sidecar refuses to start without
# them rather than inventing keys that would strand every enrolled account.
if [ -n "$OPAQUE_SIDECAR_TOKEN" ] && [ -n "$OPAQUE_SERVER_KEY_MATERIAL" ]; then
    export OPAQUE_SIDECAR_URL="${OPAQUE_SIDECAR_URL:-http://127.0.0.1:8790}"
    echo "Starting OPAQUE sidecar on ${OPAQUE_SIDECAR_URL}..."
    /usr/local/bin/opaque-sidecar --addr "${OPAQUE_SIDECAR_BIND:-127.0.0.1:8790}" &
    SIDECAR_PID=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if curl -fsS "${OPAQUE_SIDECAR_URL}/healthz" >/dev/null 2>&1; then
            echo "OPAQUE sidecar is ready."
            break
        fi
        sleep 1
    done
    if ! kill -0 "$SIDECAR_PID" 2>/dev/null; then
        echo "OPAQUE sidecar failed to start; refusing to serve with OPAQUE configured." >&2
        exit 1
    fi
elif [ -n "$OPAQUE_SIDECAR_URL" ]; then
    echo "OPAQUE_SIDECAR_URL is set without token or key material; OPAQUE endpoints will fail closed." >&2
else
    # A Docker deploy with no OPAQUE env vars still boots and still passes its
    # healthcheck, but every signup and password login returns 503. Say so at
    # startup so the operator sees it in the deploy log instead of hearing it
    # from users. Do not fail the boot: read-only API traffic must keep working.
    echo "================================================================" >&2
    echo " WARNING: OPAQUE IS NOT CONFIGURED" >&2
    echo " Account signup and password login will return HTTP 503." >&2
    echo " Set OPAQUE_SIDECAR_TOKEN and OPAQUE_SERVER_KEY_MATERIAL in the" >&2
    echo " deployment environment, then redeploy. Reuse the exact key" >&2
    echo " material from the previous host: enrolled accounts cannot log" >&2
    echo " in under freshly generated keys." >&2
    echo "================================================================" >&2
fi

exec "$@"
