from pathlib import Path
from decouple import config
from datetime import timedelta
import os


def _env_bool(name, default=False):
    """Read an environment boolean, failing closed on any unrecognized value.

    decouple's cast=bool raises ValueError on a non-boolean string, which would
    crash the entire build if an env var is mis-set (e.g. a copy of the key name
    used as its own value). For a feature flag the safe behaviour is to disable
    the feature rather than abort the deploy.
    """
    raw = config(name, default=None, cast=str)
    if raw is None:
        return default
    raw = raw.strip().lower()
    if raw in ("1", "true", "yes", "on", "t", "y"):
        return True
    return False

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent.parent
SECRET_KEY = config("SECRET_KEY")
ALLOWED_HOSTS = config("ALLOWED_HOSTS").split(" ")


DJANGO_APPS = [
    'unfold',
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
]

THIRD_PARTY_APPS = [
    "adrf",
    "rest_framework",
    "rest_framework_simplejwt",
    "ninja_extra",
    "corsheaders",
    "rest_framework_simplejwt.token_blacklist",
]

LOCAL_APPS = [
    "apps.accounts",
    "apps.common",
    "apps.secrets_app",
    "apps.workspaces",
    "apps.telemetry",
    "apps.migration",
]

INSTALLED_APPS = DJANGO_APPS + THIRD_PARTY_APPS + LOCAL_APPS

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'apps.common.middleware.SecurityHeadersMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'apps.common.middleware.AuditLogMiddleware',
    'apps.common.middleware.ActivityTrackingMiddleware',
]

ROOT_URLCONF = 'core.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'core.wsgi.application'


# Database
# https://docs.djangoproject.com/en/5.2/ref/settings/#databases


import sys
TESTING = 'test' in sys.argv
if TESTING:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': ':memory:',
        }
    }

    class DisableMigrations(object):
        def __contains__(self, item):
            return True
        def __getitem__(self, item):
            return None

    MIGRATION_MODULES = DisableMigrations()
else:
    db_host = config('POSTGRES_HOST', default='localhost')
    default_ssl = 'require' if 'neon.tech' in db_host else 'prefer'
    db_sslmode = config('POSTGRES_SSLMODE', default=default_ssl)
    db_options = {}
    if db_sslmode and db_sslmode.lower() != 'disable':
        db_options['sslmode'] = db_sslmode

    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': config('POSTGRES_DB', default='agentsecrets'),
            'USER': config('POSTGRES_USER', default='postgres'),
            'PASSWORD': config('POSTGRES_PASSWORD', default=''),
            'HOST': config('POSTGRES_HOST', default='localhost'),
            'PORT': config('POSTGRES_PORT', default='5432'),
            'OPTIONS': db_options,
            # Reuse connections between requests. Postgres is reached over TLS
            # through a pooler, and Django's default of 0 opens a fresh
            # connection per request: a TCP connect plus a TLS handshake on
            # every single call. That is the largest avoidable per-request cost
            # on a slow instance, and it scales with the number of sequential
            # requests a page makes.
            #
            # Health checks make reuse safe: Django runs a cheap probe before
            # handing a connection out and reopens it if the server or the
            # pooler dropped it, so an idle or restarted database cannot serve a
            # stale connection to a request.
            'CONN_MAX_AGE': config('POSTGRES_CONN_MAX_AGE', default=60, cast=int),
            'CONN_HEALTH_CHECKS': True,
        }
    }



# Password validation
# https://docs.djangoproject.com/en/5.2/ref/settings/#auth-password-validators

AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]

AUTH_USER_MODEL = 'accounts.user'

# Password hashing: Argon2id (memory-hard) as primary, PBKDF2 as legacy fallback.
# Existing users with PBKDF2 hashes are passively re-hashed to Argon2id on next login
# via Django's built-in needs_rehash mechanism. Zero forced password resets.
PASSWORD_HASHERS = [
    'django.contrib.auth.hashers.Argon2PasswordHasher',
    'django.contrib.auth.hashers.PBKDF2PasswordHasher',
    'django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher',
    'django.contrib.auth.hashers.BCryptSHA256PasswordHasher',
]


# Internationalization
# https://docs.djangoproject.com/en/5.2/topics/i18n/

LANGUAGE_CODE = 'en-us'

TIME_ZONE = 'UTC'

USE_I18N = True

USE_TZ = True


# Static files (CSS, JavaScript, Images)
# https://docs.djangoproject.com/en/5.2/howto/static-files/

STATIC_URL = "/static/"
STATIC_ROOT = os.path.join(BASE_DIR, "staticfiles")
STATICFILES_DIRS = [
    os.path.join(BASE_DIR, "static"),
] if os.path.isdir(os.path.join(BASE_DIR, "static")) else []

MEDIA_URL = "/media/"
MEDIA_ROOT = os.path.join(BASE_DIR, "static/media")

STORAGES = {
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedStaticFilesStorage",
    }
}

# Default primary key field type
# https://docs.djangoproject.com/en/5.2/ref/settings/#default-auto-field

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

ENCRYPTION_KEY = config("ENCRYPTION_KEY")
# Second key for platform rotation: as soon as it is set, writes move to
# versioned ciphertext (v2: prefix) and the sweep re-encrypts old rows.
ENCRYPTION_KEY_NEXT = config("ENCRYPTION_KEY_NEXT", default="")
# Operator bearer for the platform key rotation sweep endpoint. Unset means
# the endpoint refuses every call.
ROTATION_TOKEN = config("ROTATION_TOKEN", default="")
# Comma-separated key_id:hex_pubkey pairs the control plane trusts for
# resolver-originated internal RPCs. Several keys are held during a rotation
# overlap; selection is by X-Resolver-Key-ID. The resolver holds the private
# half, so no shared secret exists (ADR 008).
RESOLVER_TRUSTED_KEYS = config("RESOLVER_TRUSTED_KEYS", default="")
# One resolver host. No environment variable or config file can move
# credential resolution, trusted-key discovery or billing off this host.
# Tests may override the Django setting in-process with override_settings.
RESOLVER_URL = "https://resolver.agentsecrets.tech"

# Brevo transactional email. This is the HTTP API (api.brevo.com/v3/smtp/email),
# not an SMTP relay: no SMTP host, port or credentials are needed. With
# BREVO_API_KEY unset the client is a no-op and flows that require delivery fail
# closed with a clear message. Set both on a host to enable real verification.
BREVO_API_KEY = config("BREVO_API_KEY", default="")
BREVO_SENDER = config("BREVO_SENDER", default="no-reply@agentsecrets.tech")

# Cloudinary single-URL credential (cloudinary://<key>:<secret>@<cloud>). The
# SDK reads CLOUDINARY_URL natively. Empty by default: avatar upload fails
# closed with a clear error rather than storing an image it cannot serve.
CLOUDINARY_URL = config("CLOUDINARY_URL", default="")
CLOUDINARY_FOLDER = config("CLOUDINARY_FOLDER", default="avatars")

# Email verification rollout. Off by default so a host without a Brevo key
# behaves exactly as before. Turn it on only after BREVO_API_KEY is set, or
# nobody can verify and the gates would lock out real accounts.
REQUIRE_EMAIL_VERIFICATION = _env_bool("REQUIRE_EMAIL_VERIFICATION", default=False)
EMAIL_CODE_TTL_MINUTES = config("EMAIL_CODE_TTL_MINUTES", default=15, cast=int)
EMAIL_CODE_MAX_ATTEMPTS = config("EMAIL_CODE_MAX_ATTEMPTS", default=5, cast=int)
# Minimum seconds between two code sends to one address. The frontend reads the
# same value back as retry_after so its Resend countdown matches the server.
EMAIL_RESEND_COOLDOWN_SECONDS = config("EMAIL_RESEND_COOLDOWN_SECONDS", default=60, cast=int)

# Soft caps for unverified accounts. They refuse the creation that would cross
# the line; nothing already stored is hidden, locked, or removed.
UNVERIFIED_PROJECT_LIMIT = config("UNVERIFIED_PROJECT_LIMIT", default=1, cast=int)
UNVERIFIED_SECRET_LIMIT = config("UNVERIFIED_SECRET_LIMIT", default=5, cast=int)

# Workspace invitations. The link and the six-digit code both expire, and only
# the address the invite was sent to can accept either. WEBSITE_BASE_URL is
# where the acceptance page lives; it is also the signup target for an invited
# person who has no account yet.
INVITE_TTL_DAYS = config("INVITE_TTL_DAYS", default=7, cast=int)
WEBSITE_BASE_URL = config("WEBSITE_BASE_URL", default="https://agentsecrets.tech")
# Public base URL advertised in OAuth discovery metadata
# (/.well-known/oauth-authorization-server). MUST be the real public domain —
# never localhost — or agent clients cannot complete login. Honors the
# PUBLIC_BASE_URL operators were told to set, with OAUTH_ISSUER_BASE_URL
# as an explicit override. Empty falls back to the request's own host.
OAUTH_ISSUER_BASE_URL = config(
    "OAUTH_ISSUER_BASE_URL", default=config("PUBLIC_BASE_URL", default="")
)

# Website-hosted OAuth sign-in and consent experience. This origin is also the
# only origin accepted for browser login handoffs.
OAUTH_WEB_LOGIN_URL = config(
    "OAUTH_WEB_LOGIN_URL", default="https://cloud.agentsecrets.tech/oauth/authorize"
)

# Social login (Google / GitHub) — v4 identity providers. Fail closed: when the
# provider's client id/secret are unset OR the feature flag is False, the
# /auth/oauth endpoints return 503 and never fall back to password login.
OAUTH_GOOGLE_ENABLED = _env_bool("OAUTH_GOOGLE_ENABLED", default=False)
OAUTH_GITHUB_ENABLED = _env_bool("OAUTH_GITHUB_ENABLED", default=False)
GOOGLE_CLIENT_ID = config("GOOGLE_CLIENT_ID", default="")
GOOGLE_CLIENT_SECRET = config("GOOGLE_CLIENT_SECRET", default="")
GITHUB_CLIENT_ID = config("GITHUB_CLIENT_ID", default="")
GITHUB_CLIENT_SECRET = config("GITHUB_CLIENT_SECRET", default="")
CRON_SECRET = config("CRON_SECRET", default="dev-secret")

# OPAQUE (RFC 9807) server crypto runs in the Go sidecar (cmd/opaque-sidecar in
# the CLI repo): the only implementation wire-compatible with the CLI client is
# the Go one. Empty URL or token disables the feature, and OPAQUE endpoints then
# fail closed with 503 rather than falling back to password login.
OPAQUE_SIDECAR_URL = config("OPAQUE_SIDECAR_URL", default="")
OPAQUE_SIDECAR_TOKEN = config("OPAQUE_SIDECAR_TOKEN", default="")
OPAQUE_TIMEOUT_SECONDS = config("OPAQUE_TIMEOUT_SECONDS", default=5, cast=int)

# Browser dashboard origins allowed to call this API directly (custom
# endpoints bypass the hosted dashboard's same-origin proxy, so a
# self-hosted server must explicitly allow the dashboard origin here).
CORS_ALLOWED_ORIGINS = [
    o.strip()
    for o in config("CORS_ALLOWED_ORIGINS", default="https://cloud.agentsecrets.tech").split(",")
    if o.strip()
]
CORS_ALLOW_CREDENTIALS = False

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(hours=6),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=90),
    'ROTATE_REFRESH_TOKENS': True,
    'BLACKLIST_AFTER_ROTATION': True,
}

# ==========================================
# UNFOLD ADMIN CONFIGURATION
# ==========================================

UNFOLD = {
    "SITE_TITLE": "AgentSecrets Admin",
    "SITE_HEADER": "AgentSecrets",
    "SITE_BRAND": "AgentSecrets",
    "SITE_SYMBOL": "shield-check",
    "SHOW_HISTORY": True,
    "SHOW_VIEW_ON_SITE": True,
    "COLORS": {
        "primary": {
            "50": "250 250 250",
            "100": "244 244 245",
            "200": "228 228 231",
            "300": "212 212 216",
            "400": "161 161 170",
            "500": "113 113 122",
            "600": "82 82 91",
            "700": "63 63 70",
            "800": "39 39 42",
            "900": "24 24 27",
            "950": "9 9 11",
        },
    },
}

# ==========================================
# LOGGING CONFIGURATION
# ==========================================

# Vercel and other serverless environments have read-only filesystems.
# We only enable file logging if we can actually create the directory.
IS_VERCEL = config("VERCEL", default=False, cast=bool)
LOG_DIR = os.path.join(BASE_DIR, 'logs')
ENABLE_FILE_LOGGING = False

if not IS_VERCEL:
    try:
        if not os.path.exists(LOG_DIR):
            os.makedirs(LOG_DIR)
        ENABLE_FILE_LOGGING = True
    except OSError:
        pass

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'simple': {
            'format': '[{levelname}] {asctime} {message}',
            'style': '{',
        },
        'verbose': {
            'format': '{levelname} {asctime} {module} {process:d} {thread:d} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'console': {
            'level': 'DEBUG',
            'class': 'logging.StreamHandler',
            'formatter': 'simple',
            'stream': 'ext://sys.stdout',
        },
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': True,
        },
        'apps.accounts': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'apps.workspaces': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'apps.secrets_app': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'apps.telemetry': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        'apps.common': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
    },
}

if ENABLE_FILE_LOGGING:
    LOGGING['handlers']['file'] = {
        'level': 'INFO',
        'class': 'logging.handlers.RotatingFileHandler',
        'filename': os.path.join(LOG_DIR, 'django.log'),
        'maxBytes': 1024 * 1024 * 5,  # 5 MB
        'backupCount': 5,
        'formatter': 'verbose',
    }
    for logger_name in LOGGING['loggers']:
        LOGGING['loggers'][logger_name]['handlers'].append('file')
