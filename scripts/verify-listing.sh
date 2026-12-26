#!/usr/bin/env bash
set -euo pipefail
export SECRET_KEY="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export ENCRYPTION_KEY="$(.venv/bin/python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
export ALLOWED_HOSTS="localhost testserver"
export DJANGO_SETTINGS_MODULE=core.settings.base
uptime
nproc
.venv/bin/python manage.py test "${@:-apps.workspaces.test_listing_queries}" --noinput -v 1
