from __future__ import annotations

import base64
import hashlib
import logging
import datetime as dt
from datetime import timedelta
from typing import Any
from django.conf import settings
from django.contrib.auth import aauthenticate
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.db import transaction
from django.utils import timezone
from django.utils.encoding import smart_str
from django.utils.http import urlsafe_base64_decode
from asgiref.sync import sync_to_async
from cryptography.fernet import Fernet
from nacl.public import PublicKey, SealedBox
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.exceptions import TokenError

from apps.common.exceptions import (
    AuthenticationError,
    NotFoundError,
    BodyValidationError,
    ConflictError,
    RateLimitError,
)
from apps.common.services.encryption import EncryptionService as encryption_service
from .vault import (
    build_recovery_challenge,
    recovery_view,
    validate_vault,
    validate_vault_update,
    verify_recovery_signature,
)
from apps.workspaces.models import (
    Workspace,
    Membership,
    WorkspaceType,
    MembershipRole,
    MembershipStatus,
)
from .models import User, VaultRecoveryChallenge, EmailChallengePurpose, OneTimePassword
from .schemas import RegisterSchema
from .email_challenges import consume, issue

logger = logging.getLogger("apps.accounts")


def _seal_workspace_key(public_key: str) -> str:
    """Seal a fresh workspace key to the user's X25519 public key.

    There is no fallback path. Base64 of the Fernet key is the key itself, so
    storing it in Membership.encrypted_workspace_key would hand the workspace
    key to anyone who can read that column. Every failure raises inside the
    caller's atomic block, which rolls back the user, workspace and membership
    together. Both key-setup entry points must use this one helper.
    """
    try:
        padded = public_key + "=" * (-len(public_key) % 4)
        pk_bytes = base64.b64decode(padded, validate=True)
    except Exception:
        raise BodyValidationError("public_key", "must be valid base64") from None
    if len(pk_bytes) != 32:
        raise BodyValidationError("public_key", "must decode to a 32-byte X25519 public key")
    try:
        sealed = SealedBox(PublicKey(pk_bytes))
        return base64.b64encode(sealed.encrypt(Fernet.generate_key())).decode("utf-8")
    except Exception:
        raise BodyValidationError("public_key", "cannot seal a workspace key to this key") from None


class AccountService:
    """
    Domain service layer for User management and Authentication state transitions.
    """

    @staticmethod
    async def stamp_user_activity_by_id(*, user_id: Any) -> None:
        """
        Updates the user's last_active_at timestamp atomically by ID.
        Throttled to once every 15 minutes. Executes a single conditional UPDATE
        without fetching heavy model fields into memory.
        """
        from django.db.models import Q
        now = timezone.now()
        threshold = now - timedelta(minutes=15)
        await User.objects.filter(
            Q(id=user_id) & (Q(last_active_at__isnull=True) | Q(last_active_at__lt=threshold))
        ).aupdate(last_active_at=now)

    @staticmethod
    async def stamp_user_activity(*, user: User) -> None:
        """
        Updates the user's last_active_at timestamp.
        Throttled to once every 15 minutes to prevent write amplification.
        Uses a queryset update so a user deleted earlier in the same request
        (DELETE /account/) is a harmless no-op instead of a DatabaseError.
        """
        now = timezone.now()
        try:
            last_active = user.last_active_at
        except User.DoesNotExist:
            return
        if last_active and (now - last_active) < timedelta(minutes=15):
            return
        await User.objects.filter(pk=user.pk).aupdate(last_active_at=now)

    @staticmethod
    def stamp_user_activity_sync(*, user: User) -> None:
        """
        Synchronous variant of stamp_user_activity for WSGI middleware.
        Queryset update so deleting the account mid-request is a no-op.
        """
        now = timezone.now()
        try:
            last_active = user.last_active_at
        except User.DoesNotExist:
            return
        if last_active and (now - last_active) < timedelta(minutes=15):
            return
        User.objects.filter(pk=user.pk).update(last_active_at=now)

    @staticmethod
    async def register_user(*, data: RegisterSchema) -> dict[str, Any]:
        """
        Registers a new user and provisions their initial personal workspace atomically.
        """
        existing = await User.objects.aget_or_none(email=data.email)
        if existing:
            raise ConflictError("Email already registered")

        payload = data.dict()
        salt = payload.pop("key_salt")
        public_key = payload.pop("public_key", None)
        encrypted_private_key = payload.pop("encrypted_private_key", None)
        payload.pop("terms_agreement", None)

        key_salt = encryption_service.encrypt(salt) if salt else None

        @sync_to_async
        def _create_user_and_workspace():
            with transaction.atomic():
                user = User.objects.create_user(
                    # Ensure vault_version is never None: the model has default=0,
                    # but a mismatched Env creates a raw DB NOT NULL violation.
                    vault_version=0,
                    key_salt=key_salt,
                    public_key=public_key,
                    encrypted_private_key=encrypted_private_key,
                    **payload,
                )

                workspace_data = None
                if public_key:
                    workspace = Workspace.objects.create(
                        name=f"{user.first_name}'s Workspace",
                        owner=user,
                        type=WorkspaceType.PERSONAL,
                    )
                    ewk = _seal_workspace_key(public_key)

                    Membership.objects.create(
                        user=user,
                        workspace=workspace,
                        role=MembershipRole.OWNER,
                        status=MembershipStatus.ACTIVE,
                        encrypted_workspace_key=ewk,
                    )
                    workspace_data = {
                        "id": str(workspace.id),
                        "name": workspace.name,
                        "type": workspace.type,
                    }

                return user, workspace_data

        user, workspace_data = await _create_user_and_workspace()

        if settings.REQUIRE_EMAIL_VERIFICATION:
            # Re-fetch on the async connection: the object above came from a
            # sync_to_async thread and may carry deferred fields.
            user = await User.objects.aget(pk=user.pk)
            await issue(
                user=user,
                email=user.email,
                purpose=EmailChallengePurpose.VERIFY_EMAIL,
                subject="Verify your AgentSecrets email",
                body=(
                    "Your AgentSecrets verification code is {code}. "
                    "It expires in 15 minutes. If you did not sign up, ignore this email."
                ),
            )

        resp: dict[str, Any] = {
            "email": data.email,
            "first_name": data.first_name,
            "last_name": data.last_name,
            "email_verification_required": settings.REQUIRE_EMAIL_VERIFICATION,
        }
        if workspace_data:
            resp["workspace"] = workspace_data

        return resp

    @staticmethod
    async def initialize_keys(
        *,
        user: User,
        public_key: str,
        encrypted_private_key: str,
        key_salt: str,
        password: str | None = None,
    ) -> dict[str, Any]:
        """Set encryption keys on an account that has none, and create its
        personal workspace.

        Exists for social sign-up: a Google/GitHub account is created without
        keys, a workspace, or a password factor. The client calls this once,
        when the user chooses a master vault password during onboarding. The
        password, when provided, becomes the account's password factor; the
        keys are stored exactly as registration would have stored them.
        """
        from .models import User as UserModel

        def _apply() -> dict[str, Any]:
            with transaction.atomic():
                db_user = UserModel.objects.select_for_update().get(id=user.id)
                if db_user.public_key:
                    raise ConflictError(
                        "Encryption keys are already set up for this account"
                    )
                if password:
                    if db_user.opaque_record and db_user.opaque_registered_at:
                        raise ConflictError(
                            "This account signs in with OPAQUE and cannot add a password"
                        )
                    db_user.set_password(password)
                db_user.public_key = public_key
                db_user.encrypted_private_key = encrypted_private_key
                db_user.key_salt = encryption_service.encrypt(key_salt) if key_salt else None
                db_user.save()

                workspace = Workspace.objects.create(
                    name=f"{db_user.first_name}'s Workspace",
                    owner=db_user,
                    type=WorkspaceType.PERSONAL,
                )
                ewk = _seal_workspace_key(public_key)
                Membership.objects.create(
                    user=db_user,
                    workspace=workspace,
                    role=MembershipRole.OWNER,
                    status=MembershipStatus.ACTIVE,
                    encrypted_workspace_key=ewk,
                )
                return {
                    "workspace": {
                        "id": str(workspace.id),
                        "name": workspace.name,
                        "type": workspace.type,
                    },
                    "public_key": public_key,
                }

        return await sync_to_async(_apply, thread_sensitive=True)()

    @staticmethod
    async def authenticate_user(*, request: Any, email: str, password: str) -> tuple[User, dict[str, Any], str, str | None]:
        """
        Authenticates a user, issues JWT tokens, stamps activity, and returns credentials.
        """
        # Look the account up first: enrollment removes the password hash, so
        # authenticating first would surface a generic "Invalid Credentials"
        # and send the user hunting for a password that cannot work. New
        # clients switch to the OPAQUE exchange on this error; old clients
        # surface it as a login failure, which is the release-note behaviour.
        existing = await User.objects.filter(email__iexact=email).afirst()
        if existing is not None and getattr(existing, "opaque_registered_at", None):
            from apps.common.exceptions import PasswordLoginDisabledError
            from .opaque_gate import opaque_sidecar_password_gate

            if not opaque_sidecar_password_gate():
                raise PasswordLoginDisabledError()
            # Break-glass: OPAQUE_ALLOW_PASSWORD=true re-opens the password
            # path for enrolled accounts when the sidecar is down or a record
            # is corrupt. Loud on purpose (every use logs a warning) and it
            # only succeeds when the account still HAS a usable hash, which an
            # enrolled account does not unless an operator restored one with
            # set_password. Mutating the in-memory copy lets aauthenticate run
            # without persisting anything: the account stays enrolled.
            logger.warning(
                "OPAQUE_ALLOW_PASSWORD break-glass used for account %s", existing.id
            )
            existing.opaque_registered_at = None

        user = await aauthenticate(request, email=email, password=password)
        if not user:
            raise AuthenticationError("Invalid Credentials")

        if not user.billing_id:
            from .models import generate_billing_id
            user.billing_id = generate_billing_id()
            await user.asave(update_fields=["billing_id"])

        tokens = await sync_to_async(user.tokens)()
        key_salt = encryption_service.decrypt(user.key_salt) if user.key_salt else None
        expires_at = timezone.now() + settings.SIMPLE_JWT.get("ACCESS_TOKEN_LIFETIME", timedelta(hours=6))

        await AccountService.stamp_user_activity(user=user)

        return user, tokens, expires_at.isoformat(), key_salt

    @staticmethod
    async def create_recovery_challenge(*, email: str) -> dict[str, Any]:
        """Issue a single-use challenge the client signs with the vault key.

        Unknown, inactive, or vaultless accounts get a decoy challenge so the
        endpoint does not confirm whether an email is registered. The decoy is
        never stored, so it can never verify.
        """
        user = await User.objects.aget_or_none(email__iexact=email)
        now = timezone.now()

        recovery_envelopes = []
        if user and user.vault:
            envelopes = user.vault.get("envelopes")
            if isinstance(envelopes, list):
                recovery_envelopes = [
                    envelope
                    for envelope in envelopes
                    if isinstance(envelope, dict) and envelope.get("type") == "recovery"
                ]

        if not user or not user.is_active or not recovery_envelopes:
            nonce, challenge, expires = build_recovery_challenge(
                "00000000-0000-0000-0000-000000000000"
            )
            return {
                "challenge": challenge,
                "nonce": nonce,
                "expires_at": dt.datetime.fromtimestamp(expires, tz=dt.timezone.utc).isoformat(),
                "user_id": "",
                "vault": None,
                "vault_version": 0,
            }

        recent = await VaultRecoveryChallenge.objects.filter(
            user=user, created_at__gte=now - timedelta(minutes=15)
        ).acount()
        if recent >= 5:
            raise RateLimitError("Too many recovery attempts. Try again in 15 minutes.")

        # Keep the table bounded without a cron job.
        await VaultRecoveryChallenge.objects.filter(
            user=user, expires_at__lt=now
        ).adelete()

        nonce, challenge, expires = build_recovery_challenge(str(user.id))
        await VaultRecoveryChallenge.objects.acreate(
            user=user,
            nonce_hash=hashlib.sha256(nonce.encode("utf-8")).hexdigest(),
            challenge=challenge,
            expires_at=dt.datetime.fromtimestamp(expires, tz=dt.timezone.utc),
        )

        return {
            "challenge": challenge,
            "nonce": nonce,
            "expires_at": dt.datetime.fromtimestamp(expires, tz=dt.timezone.utc).isoformat(),
            "user_id": str(user.id),
            "vault": recovery_view(user.vault),
            "vault_version": user.vault_version,
        }

    @staticmethod
    async def verify_recovery(
        *, email: str, nonce: str, signature: str
    ) -> tuple[User, dict[str, Any], str, str | None]:
        """Consume a challenge and verify the client's vault-key signature."""
        user = await User.objects.aget_or_none(email__iexact=email)
        if not user or not user.is_active or not user.vault:
            raise AuthenticationError("Recovery failed")

        nonce_hash = hashlib.sha256(nonce.encode("utf-8")).hexdigest()

        def _consume():
            with transaction.atomic():
                try:
                    record = VaultRecoveryChallenge.objects.select_for_update().get(
                        user=user, nonce_hash=nonce_hash
                    )
                except VaultRecoveryChallenge.DoesNotExist:
                    return None
                if record.used_at is not None or record.expires_at <= timezone.now():
                    return None
                record.used_at = timezone.now()
                record.save(update_fields=["used_at"])
                return record

        record = await sync_to_async(_consume, thread_sensitive=True)()
        if record is None:
            raise AuthenticationError("Recovery failed")

        verify_recovery_signature(
            user.vault.get("vault_pubkey"), record.challenge, signature
        )

        if not user.billing_id:
            from .models import generate_billing_id

            user.billing_id = generate_billing_id()
            await user.asave(update_fields=["billing_id"])

        tokens = await sync_to_async(user.tokens)(recovery=True)
        key_salt = encryption_service.decrypt(user.key_salt) if user.key_salt else None
        expires_at = timezone.now() + settings.SIMPLE_JWT.get(
            "ACCESS_TOKEN_LIFETIME", timedelta(hours=6)
        )
        await AccountService.stamp_user_activity(user=user)

        return user, tokens, expires_at.isoformat(), key_salt

    @staticmethod
    async def recover_password(
        *,
        user: User,
        new_password: str,
        key_salt: str,
        encrypted_private_key: str,
        vault: dict,
        expected_version: int,
    ) -> None:
        """Set a new password from a recovery session, without the old one.

        Callers must have proven vault-key possession first; the view enforces
        the recovery-scoped token before it reaches here.
        """
        validate_vault(vault, user_id=str(user.id))

        def _apply() -> None:
            with transaction.atomic():
                db_user = User.objects.select_for_update().get(id=user.id)
                if db_user.vault is None:
                    raise BodyValidationError("vault", "This account has no vault")
                if db_user.vault_version != expected_version:
                    raise ConflictError("Vault version conflict")
                validate_vault_update(
                    db_user.vault,
                    vault,
                    expected_version=expected_version,
                    user_id=str(db_user.id),
                )
                db_user.vault = vault
                db_user.vault_version = expected_version + 1
                db_user.set_password(new_password)
                # Recovery replaces the credential, so an OPAQUE enrollment for
                # the forgotten password must not survive it. Leaving the flag
                # set refuses password login while the stored record still only
                # matches the old password, which locks the account out of both
                # paths. Clearing both restores password login; the client
                # re-enrolls on its next login.
                db_user.opaque_record = None
                db_user.opaque_registered_at = None
                db_user.key_salt = encryption_service.encrypt(key_salt)
                db_user.encrypted_private_key = encrypted_private_key
                db_user.save()

        await sync_to_async(_apply, thread_sensitive=True)()

    @staticmethod
    async def update_profile(*, user, first_name=None, last_name=None) -> None:
        """Update the editable name fields. Never trusts request.auth's deferred copy."""
        db_user = await User.objects.aget(pk=user.pk)
        fields = []
        if first_name is not None:
            name = str(first_name).strip()
            if not name or len(name) > 50:
                raise BodyValidationError("first_name", "First name must be 1-50 characters")
            db_user.first_name = name
            fields.append("first_name")
        if last_name is not None:
            name = str(last_name).strip()
            if not name or len(name) > 50:
                raise BodyValidationError("last_name", "Last name must be 1-50 characters")
            db_user.last_name = name
            fields.append("last_name")
        if fields:
            await db_user.asave(update_fields=fields)

    @staticmethod
    async def set_avatar(*, user, content: bytes, filename: str) -> str:
        """Upload a square avatar to Cloudinary and return its secure URL.

        Production has an ephemeral filesystem and no /media/ route, so the
        image lives in Cloudinary and only its HTTPS URL is stored. The bytes
        are re-encoded to a 256x256 WebP before upload so each asset is small;
        a stable public_id means re-uploads replace the old one. Fails closed
        when Cloudinary is unconfigured or the upload errors.
        """
        from io import BytesIO

        from PIL import Image, ImageOps

        from apps.common.exceptions import RequestError

        if len(content) > 2 * 1024 * 1024:
            raise BodyValidationError("avatar", "Image must be under 2 MB")

        def resize() -> bytes:
            try:
                with Image.open(BytesIO(content)) as img:
                    img = ImageOps.exif_transpose(img).convert("RGB")
                    img = ImageOps.fit(img, (256, 256))
                    out = BytesIO()
                    img.save(out, format="WEBP", quality=82, method=4)
                    return out.getvalue()
            except Exception:
                raise BodyValidationError("avatar", "Use a valid PNG, JPEG, or WebP image")

        webp = await sync_to_async(resize)()

        if not settings.CLOUDINARY_URL:
            raise RequestError(
                "avatar_upload_unavailable",
                "Profile photos are not configured on this server.",
                503,
            )

        import base64

        data_uri = "data:image/webp;base64," + base64.b64encode(webp).decode("ascii")

        def upload() -> str:
            import cloudinary.uploader

            result = cloudinary.uploader.upload(
                data_uri,
                public_id=f"{settings.CLOUDINARY_FOLDER}/{user.pk}",
                overwrite=True,
                invalidate=True,
                resource_type="image",
            )
            url = result.get("secure_url")
            if not url or not url.startswith("https://"):
                raise RequestError(
                    "avatar_upload_unavailable",
                    "Profile photo upload did not return a secure URL.",
                    503,
                )
            return url

        try:
            url = await sync_to_async(upload)()
        except RequestError:
            raise
        except Exception:
            raise RequestError(
                "avatar_upload_unavailable",
                "Profile photo upload failed. Try again.",
                503,
            )

        db_user = await User.objects.aget(pk=user.pk)
        db_user.avatar_url = url
        await db_user.asave(update_fields=["avatar_url"])
        return url

    @staticmethod
    async def deactivate_account(*, user) -> None:
        """Deactivate the account and revoke every refresh token.

        Stateless access tokens stay valid until their short expiry, but no new
        access token can be minted because all outstanding refresh tokens are
        blacklisted. Login is refused because is_active is false.
        """
        from rest_framework_simplejwt.token_blacklist.models import (
            BlacklistedToken,
            OutstandingToken,
        )

        db_user = await User.objects.aget(pk=user.pk)
        db_user.is_active = False
        await db_user.asave(update_fields=["is_active"])

        def blacklist_all():
            for token in OutstandingToken.objects.filter(user=db_user):
                BlacklistedToken.objects.get_or_create(token=token)

        await sync_to_async(blacklist_all)()

    @staticmethod
    async def request_reactivation(*, email: str) -> None:
        """Email a reactivation code, but only to an actually deactivated account.

        The view always returns success so this never enumerates accounts. No
        challenge is created for unknown or active addresses. Delivery is
        fail-closed inside issue().
        """
        from .email_challenges import issue

        user = await User.objects.filter(email__iexact=email).afirst()
        if user is None or user.is_active:
            return
        await issue(
            user=user,
            email=user.email,
            purpose=EmailChallengePurpose.REACTIVATE,
            subject="Reactivate your AgentSecrets account",
            body="Your reactivation code is {code}. It expires in 15 minutes. "
                 "If you did not request this, ignore this email.",
        )

    @staticmethod
    async def reactivate_account(*, email: str, otp: int) -> None:
        """Consume a REACTIVATE code and re-enable login for the account."""
        from .email_challenges import consume

        user = await User.objects.filter(email__iexact=email).afirst()
        if user is None or user.is_active:
            # Generic failure: never reveal whether the address exists or its
            # state, and do not let a code flip an already-active account.
            raise AuthenticationError("Invalid or expired code")
        await consume(
            user=user,
            purpose=EmailChallengePurpose.REACTIVATE,
            otp=otp,
            email=user.email,
        )
        user.is_active = True
        await user.asave(update_fields=["is_active"])

    @staticmethod
    async def delete_account(*, user, confirm_email: str) -> None:
        """Permanently delete the account and everything that cascades from it."""
        db_user = await User.objects.aget(pk=user.pk)
        if confirm_email.strip().lower() != db_user.email.lower():
            raise BodyValidationError("confirm_email", "Enter your account email to confirm")
        # Refresh tokens reference the user; remove them before the cascade so
        # token_blacklist's FK does not block the delete.
        from rest_framework_simplejwt.token_blacklist.models import OutstandingToken

        await sync_to_async(OutstandingToken.objects.filter(user=db_user).delete)()
        await db_user.adelete()

    @staticmethod
    async def verify_email(*, email: str, otp: int) -> None:
        user = await User.objects.aget_or_none(email=email)
        if not user:
            raise AuthenticationError("Verification Failed")
        if user.is_email_verified:
            raise BodyValidationError("email", "Email already verified")
        await consume(
            user=user,
            purpose=EmailChallengePurpose.VERIFY_EMAIL,
            otp=otp,
            email=email,
        )
        user.is_email_verified = True
        await user.asave(update_fields=["is_email_verified"])

    @staticmethod
    async def resend_otp(*, email: str) -> int:
        """Send a fresh verification code and return the cooldown in seconds.

        A code already in the inbox stays valid until it expires, so a second
        request inside the cooldown is refused with the remaining seconds. The
        frontend uses that number for its Resend countdown, which keeps the two
        sides in agreement instead of inventing a separate timer.
        """
        user = await User.objects.aget_or_none(email=email)
        if not user:
            raise NotFoundError("User does not exist")
        if user.is_email_verified:
            raise BodyValidationError("email", "Email already verified")

        cooldown = settings.EMAIL_RESEND_COOLDOWN_SECONDS
        now = timezone.now()
        recent = await OneTimePassword.objects.filter(
            user=user, purpose=EmailChallengePurpose.VERIFY_EMAIL
        ).afirst()
        if recent and recent.created_at:
            elapsed = max(0, (now - recent.created_at).total_seconds())
            if elapsed < cooldown:
                from apps.common.exceptions import RequestError

                raise RequestError(
                    "rate_limited",
                    "A code was already sent. Wait before requesting another.",
                    429,
                    data={"retry_after": max(1, int(cooldown - elapsed + 0.999))},
                )

        await issue(
            user=user,
            email=email,
            purpose=EmailChallengePurpose.VERIFY_EMAIL,
            subject="Verify your AgentSecrets email",
            body=(
                "Your AgentSecrets verification code is {code}. "
                "It expires in 15 minutes. If you did not sign up, ignore this email."
            ),
        )
        return cooldown

    @staticmethod
    async def request_email_change(*, user, new_email: str) -> bool:
        """Store a pending email and send a verification code to it.

        Delivery goes through Brevo. Until BREVO_API_KEY is configured on the
        host the flow fails closed, so no pending address is stored that the
        user cannot confirm.

        A repeat request for the address already pending is not an error. If
        its code is still valid the request is a no-op (returns False), so the
        user is never promised a second email that is not sent. Once that code
        has expired the request re-issues it (returns True). The previous
        implementation raised on every repeat, which permanently stranded any
        account whose change was never confirmed.
        """
        # request.auth can carry deferred fields; touching them in an async
        # context would trigger a synchronous refresh. Re-fetch with the async
        # ORM so every field used below is loaded on the async connection.
        user = await User.objects.aget(pk=user.pk)

        # OPAQUE keeps its record keyed by the credential id, which the client
        # sets to the account email. An email change does not invalidate that
        # record: the client re-enrolls OPAQUE under the new email after the
        # change is confirmed (see the CLI email update command), so the change
        # is allowed for OPAQUE accounts.

        if new_email == user.email:
            raise BodyValidationError("email", "That is already your email")

        if await User.objects.aget_or_none(email=new_email):
            raise ConflictError("Email already registered")
        pending_taken = await User.objects.filter(
            pending_email=new_email
        ).exclude(pk=user.pk).aexists()
        if pending_taken:
            raise ConflictError("Email already registered")

        if user.pending_email == new_email and user.pending_email:
            challenge = await OneTimePassword.objects.filter(
                user=user, purpose=EmailChallengePurpose.EMAIL_CHANGE
            ).afirst()
            if (
                challenge is not None
                and challenge.email == new_email
                and challenge.expires_at is not None
                and challenge.expires_at > timezone.now()
            ):
                return False

        await issue(
            user=user,
            email=new_email,
            purpose=EmailChallengePurpose.EMAIL_CHANGE,
            subject="Your AgentSecrets email change code",
            body=(
                "Your verification code is {code}. "
                "It expires in 15 minutes. If you did not request this, ignore this email."
            ),
        )
        user.pending_email = new_email
        await user.asave(update_fields=["pending_email"])
        return True

    @staticmethod
    async def resend_email_change(*, user) -> None:
        """Issue a fresh code for the address already pending.

        Distinct from ``request_email_change``: that method deliberately no-ops
        while a code is valid, which is correct for a repeated form submit but
        wrong for an explicit "send a new code" click. ``issue`` replaces the
        one active challenge for the user, so the old code stops working.

        A pending address is required. Cancelling is the way to target a
        different address; this endpoint never widens what the user can change.
        """
        user = await User.objects.aget(pk=user.pk)
        if not user.pending_email:
            raise BodyValidationError("email", "No pending change to resend")
        await issue(
            user=user,
            email=user.pending_email,
            purpose=EmailChallengePurpose.EMAIL_CHANGE,
            subject="Your AgentSecrets email change code",
            body=(
                "Your verification code is {code}. "
                "It expires in 15 minutes. If you did not request this, ignore this email."
            ),
        )

    @staticmethod
    async def cancel_email_change(*, user) -> None:
        """Drop a pending address change and its code.

        Idempotent: cancelling when nothing is pending succeeds, so a stale UI
        can always recover to a known state.
        """
        user = await User.objects.aget(pk=user.pk)
        if not user.pending_email:
            return
        user.pending_email = None
        await user.asave(update_fields=["pending_email"])
        await OneTimePassword.objects.filter(
            user=user, purpose=EmailChallengePurpose.EMAIL_CHANGE
        ).adelete()

    @staticmethod
    async def confirm_email_change(*, user, new_email: str, otp: int) -> None:
        """Swap the account email once the code sent to the new address matches."""
        # Re-fetch for the same deferred-field reason as request_email_change.
        user = await User.objects.aget(pk=user.pk)

        # An OPAQUE account may change its email; the client re-enrolls OPAQUE
        # under the new email afterward, so no refusal is needed here.

        if user.pending_email != new_email:
            raise BodyValidationError("email", "No pending change to that address")

        if await User.objects.aget_or_none(email=new_email):
            raise ConflictError("Email already registered")

        await consume(
            user=user,
            purpose=EmailChallengePurpose.EMAIL_CHANGE,
            otp=otp,
            email=new_email,
        )

        user.email = new_email
        user.is_email_verified = True
        user.pending_email = None
        await user.asave(update_fields=["email", "is_email_verified", "pending_email"])

    @staticmethod
    async def confirm_password_reset(*, uidb64: str, token: str) -> User:
        user_id = smart_str(urlsafe_base64_decode(uidb64))
        user = await User.objects.aget_or_none(id=user_id)
        if not user:
            raise NotFoundError("User not found")
        if not PasswordResetTokenGenerator().check_token(user, token):
            raise AuthenticationError("Token is invalid or expired")
        return user

    @staticmethod
    async def set_new_password(
        *,
        uidb64: str,
        token: str,
        password: str,
        key_salt: str | None = None,
        encrypted_private_key: str | None = None,
    ) -> None:
        user = await AccountService.confirm_password_reset(uidb64=uidb64, token=token)
        user.set_password(password)
        if key_salt:
            user.key_salt = encryption_service.encrypt(key_salt)
        if encrypted_private_key:
            user.encrypted_private_key = encrypted_private_key
        await user.asave()

    @staticmethod
    async def change_password(
        *,
        user: User,
        current_password: str,
        new_password: str,
        key_salt: str,
        encrypted_private_key: str,
        vault: dict | None = None,
        expected_version: int | None = None,
    ) -> None:
        if vault is not None and expected_version is None:
            raise BodyValidationError("expected_version", "expected_version is required with vault")
        if vault is not None:
            validate_vault(vault, user_id=str(user.id))

        def _apply() -> None:
            with transaction.atomic():
                db_user = User.objects.select_for_update().get(id=user.id)
                if not db_user.check_password(current_password):
                    raise BodyValidationError("current_password", "Current password is incorrect")

                # OPAQUE enrollment check: password change disabled for opaque-enrolled accounts.
                if getattr(db_user, "opaque_registered_at", None):
                    from apps.common.exceptions import PasswordLoginDisabledError
                    raise PasswordLoginDisabledError(
                        "Password change is disabled for this account. Re-enroll via OPAQUE recovery."
                    )

                if vault is not None:
                    if db_user.vault_version != expected_version:
                        raise ConflictError("Vault version conflict")
                    validate_vault_update(
                        db_user.vault,
                        vault,
                        expected_version=expected_version,
                        user_id=str(db_user.id),
                    )
                    db_user.vault = vault
                    db_user.vault_version = expected_version + 1
                db_user.set_password(new_password)
                db_user.key_salt = encryption_service.encrypt(key_salt)
                db_user.encrypted_private_key = encrypted_private_key
                db_user.save()

        await sync_to_async(_apply, thread_sensitive=True)()

    @staticmethod
    async def update_vault(*, user: User, expected_version: int, vault: dict) -> dict[str, Any]:
        validate_vault(vault, user_id=str(user.id))

        def _apply() -> None:
            with transaction.atomic():
                db_user = User.objects.select_for_update().get(id=user.id)
                if db_user.vault_version != expected_version:
                    raise ConflictError("Vault version conflict")
                validate_vault_update(
                    db_user.vault,
                    vault,
                    expected_version=expected_version,
                    user_id=str(db_user.id),
                )
                db_user.vault = vault
                db_user.vault_version = expected_version + 1
                db_user.save(update_fields=["vault", "vault_version"])

        await sync_to_async(_apply, thread_sensitive=True)()
        return {"vault": vault, "vault_version": expected_version + 1}

    @staticmethod
    async def logout_user(*, refresh_token: str | None) -> None:
        if refresh_token:
            try:
                await sync_to_async(RefreshToken(refresh_token).blacklist)()
            except TokenError:
                pass

    @staticmethod
    async def refresh_token(*, refresh_token_str: str) -> dict[str, Any]:
        """
        Refreshes an access token from a refresh token with rotation support.
        Optimized to process JWT cryptographic operations in a single thread pool hop
        and stamp user activity without querying the full User model.
        """
        try:
            @sync_to_async
            def _process_refresh():
                refresh = RefreshToken(refresh_token_str)
                new_access = str(refresh.access_token)
                rotate = settings.SIMPLE_JWT.get("ROTATE_REFRESH_TOKENS", False)
                rotated_refresh = None
                if rotate:
                    blacklist = settings.SIMPLE_JWT.get("BLACKLIST_AFTER_ROTATION", False)
                    if blacklist:
                        try:
                            refresh.blacklist()
                        except AttributeError:
                            pass
                    refresh.set_jti()
                    refresh.set_exp()
                    refresh.set_iat()
                    rotated_refresh = str(refresh)
                user_id = refresh.payload.get("user_id")
                return new_access, rotated_refresh, user_id

            new_access, rotated_refresh, user_id = await _process_refresh()
            expires_at = timezone.now() + settings.SIMPLE_JWT.get("ACCESS_TOKEN_LIFETIME", timedelta(hours=6))

            if user_id:
                try:
                    await AccountService.stamp_user_activity_by_id(user_id=user_id)
                except Exception as e:
                    logger.warning("Refresh: Failed to stamp user activity: %s", type(e).__name__)

            response_data: dict[str, Any] = {
                "access": new_access,
                "expires_at": expires_at.isoformat(),
            }
            if rotated_refresh:
                response_data["refresh"] = rotated_refresh

            return response_data
        except TokenError:
            raise AuthenticationError("Invalid or expired refresh token")
