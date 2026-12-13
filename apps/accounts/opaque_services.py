"""OPAQUE account service.

All OPAQUE cryptography happens in the Go sidecar. This module forwards blobs,
owns the per-account method state, and fails closed: a sidecar outage is an
outage, never a password fallback.
"""

import logging
import secrets
from datetime import timedelta

from asgiref.sync import sync_to_async
from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from apps.common.exceptions import OpaqueUnavailableError

from .opaque import SidecarAuthError, SidecarError, make_sidecar

logger = logging.getLogger("apps.accounts")

CHALLENGE_TTL = timedelta(seconds=120)
CHALLENGE_WINDOW = timedelta(minutes=15)
MAX_CHALLENGES_PER_WINDOW = 10

# Cache key and lifetime for the sidecar health probe. Short enough that a real
# outage is reported within seconds, long enough to stop paying for the probe on
# every capabilities call.
HEALTH_CACHE_KEY = "opaque:sidecar-health"
HEALTH_CACHE_TTL = 10


class OpaqueService:
    def __init__(self) -> None:
        self._sidecar = None

    @property
    def enabled(self) -> bool:
        return bool(
            getattr(settings, "OPAQUE_SIDECAR_URL", "")
            and getattr(settings, "OPAQUE_SIDECAR_TOKEN", "")
        )

    @property
    def sidecar(self):
        if not self.enabled:
            raise OpaqueUnavailableError("OPAQUE is not configured on this server")
        if self._sidecar is None:
            try:
                self._sidecar = make_sidecar()
            except SidecarError as exc:
                raise OpaqueUnavailableError(str(exc)) from exc
        return self._sidecar

    def encode_base64(self, raw: bytes) -> str:
        return self.sidecar.encode_base64(raw)

    def decode_base64(self, value: str) -> bytes:
        return self.sidecar.decode_base64(value)

    async def healthy(self) -> bool:
        """Whether the sidecar answers its health probe.

        The only consumer is the public `capabilities` flag, which tells a client
        whether to attempt the OPAQUE exchange. It gates no authorization
        decision: an enrolled account is refused password login by its own
        record, and a login against a downed sidecar fails closed with 503. So
        this answer can be briefly stale without admitting anything, and caching
        it removes a blocking localhost round trip (up to the 2s probe timeout)
        from every capabilities call.

        Both outcomes are cached. Caching only successes would pay the full
        timeout on every request during an outage, which is when the server can
        least afford it.
        """
        if not self.enabled:
            return False
        cached = cache.get(HEALTH_CACHE_KEY)
        if cached is not None:
            return cached
        try:
            result = await sync_to_async(self.sidecar.check_health)()
        except Exception:
            result = False
        cache.set(HEALTH_CACHE_KEY, result, HEALTH_CACHE_TTL)
        return result

    # -- registration ---------------------------------------------------

    async def register_user_start_async(self, *, cred_id: str, reg_request: str) -> str:
        # The sidecar speaks base64 on the wire, exactly like the client. Decoding
        # here would double-decode, so strings pass through untouched.
        try:
            result = await sync_to_async(self.sidecar.register_start)(reg_request, cred_id)
        except SidecarError as exc:
            logger.error("OPAQUE register start failed: %s", exc)
            raise OpaqueUnavailableError(str(exc)) from exc
        return result["reg_response"]

    async def register_user_finish_async(self, *, user, cred_id: str, reg_record: str) -> str:
        return await sync_to_async(self._store_record)(user.id, cred_id, reg_record)

    async def reenroll_after_recovery(self, *, user, cred_id: str, reg_record: bytes) -> str:
        return await sync_to_async(self._store_record)(user.id, cred_id, reg_record)

    def _store_record(self, user_id, cred_id: str, reg_record: str) -> str:
        try:
            result = self.sidecar.register_finish(reg_record, cred_id)
        except SidecarError as exc:
            logger.error("OPAQUE register finish failed: %s", exc)
            raise OpaqueUnavailableError(str(exc)) from exc

        stored = result["record"]
        self._apply_enrollment(user_id, stored)
        return stored

    def _apply_enrollment(self, user_id, stored: str) -> None:
        """Write the OPAQUE record and remove the password + legacy blob atomically."""
        from .models import User

        with transaction.atomic():
            db_user = User.objects.select_for_update().get(id=user_id)
            # The record and the removal of the password hash land together:
            # an account is never left with neither, or with both. Removing the
            # password is the point of enrollment, and it is only ever done by
            # the new CLI, so an OPAQUE record means the user upgraded.
            db_user.opaque_record = stored
            db_user.opaque_registered_at = timezone.now()
            db_user.set_unusable_password()
            # The legacy encrypted_private_key/key_salt blob is an independent
            # offline-attack surface: a database copy plus the password (or a
            # weak password) would decrypt the account key from it without the
            # OPAQUE export key, which would defeat the v2 split-share vault.
            # Enrollment is the moment the vault supersedes that blob, so clear
            # it in the same transaction that removes the password.
            db_user.encrypted_private_key = ""
            db_user.key_salt = ""
            db_user.save(
                update_fields=[
                    "opaque_record",
                    "opaque_registered_at",
                    "password",
                    "encrypted_private_key",
                    "key_salt",
                ]
            )

    # -- login ----------------------------------------------------------

    async def login_start_async(
        self, *, cred_id: str, ke1: str, email: str
    ) -> tuple[str, str]:
        user = await sync_to_async(self._enrolled_user)(email)
        await self._guard_challenge(user.id)
        try:
            # The record is server state. Reading it here is what lets a second
            # device log in with nothing but the password.
            result = await sync_to_async(self.sidecar.login_start)(
                ke1, user.opaque_record, cred_id
            )
        except SidecarError as exc:
            logger.error("OPAQUE login start failed: %s", exc)
            raise OpaqueUnavailableError(str(exc)) from exc
        return result["ke2"], result["server_state"]

    async def login_finish_async(
        self, *, request, cred_id: str, ke3: str, server_state: str, email: str
    ):
        try:
            result = await sync_to_async(self.sidecar.login_finish)(ke3, server_state, cred_id)
        except SidecarAuthError as exc:
            # A rejected credential is the user's problem to fix, not an outage.
            # Reporting it as 503 hides a wrong password behind "temporarily
            # unavailable" and sends operators chasing a healthy sidecar.
            logger.info("OPAQUE login finish rejected the credential: %s", exc)
            from apps.common.exceptions import AuthenticationError

            raise AuthenticationError("Invalid Credentials") from exc
        except SidecarError as exc:
            logger.error("OPAQUE login finish failed: %s", exc)
            raise OpaqueUnavailableError(str(exc)) from exc
        session_key = result.get("session_key") if isinstance(result, dict) else None
        if isinstance(session_key, dict):
            session_key = session_key.get("session_key")
        if not session_key:
            logger.error("OPAQUE sidecar returned no session key: %r", result)
            raise OpaqueUnavailableError("OPAQUE sidecar returned no session key")

        from apps.common.exceptions import AuthenticationError

        user = await sync_to_async(self._enrolled_user)(email, consume=True)
        if not user:
            raise AuthenticationError("Invalid Credentials")

        from .selectors import AccountSelector
        from .services import AccountService

        tokens = await sync_to_async(user.tokens)()
        expires_at = timezone.now() + settings.SIMPLE_JWT.get(
            "ACCESS_TOKEN_LIFETIME", timedelta(hours=6)
        )
        workspaces = await AccountSelector.get_user_workspaces_data(user=user)
        await AccountService.stamp_user_activity(user=user)

        return {
            **tokens,
            "expires_at": expires_at.isoformat(),
            "key_salt": user.key_salt,
            "encrypted_private_key": user.encrypted_private_key,
            "vault": user.vault,
            "vault_version": user.vault_version,
            "session_key": session_key,
            "user": {
                "id": str(user.id),
                "email": user.email,
                "first_name": user.first_name,
                "last_name": user.last_name,
                "public_key": user.public_key,
                "billing_id": user.billing_id,
            },
            "workspaces": workspaces,
        }

    def _enrolled_user(self, email: str, consume: bool = False):
        from apps.common.exceptions import AuthenticationError

        from .models import OpaqueLoginChallenge, User

        user = User.objects.filter(email__iexact=email, is_active=True).first()
        if user is None or not user.opaque_record or not user.opaque_registered_at:
            # Uniform failure: never reveal whether the account or enrollment exists.
            raise AuthenticationError("Invalid Credentials")

        if consume:
            challenge = (
                OpaqueLoginChallenge.objects.filter(user=user, used_at__isnull=True)
                .order_by("-created_at")
                .first()
            )
            if challenge is None or challenge.is_expired():
                raise AuthenticationError("OPAQUE login challenge expired")
            challenge.consume()
        return user

    # -- challenge ------------------------------------------------------

    async def _guard_challenge(self, user_id) -> str:
        return await sync_to_async(self._issue_challenge)(user_id)

    def _issue_challenge(self, user_id) -> str:
        from apps.common.exceptions import RateLimitError

        from .models import OpaqueLoginChallenge, User

        now = timezone.now()
        with transaction.atomic():
            user = User.objects.select_for_update().get(id=user_id)
            OpaqueLoginChallenge.objects.filter(user=user, expires_at__lt=now).delete()
            recent = OpaqueLoginChallenge.objects.filter(
                user=user, created_at__gte=now - CHALLENGE_WINDOW
            ).count()
            if recent >= MAX_CHALLENGES_PER_WINDOW:
                raise RateLimitError("Too many OPAQUE login attempts. Try again in 15 minutes.")
            challenge = OpaqueLoginChallenge.objects.create(
                user=user,
                challenge_id=secrets.token_urlsafe(32),
                server_state=b"",
                expires_at=now + CHALLENGE_TTL,
            )
        return challenge.challenge_id
