"""Workspace keys must be sealed, never stored as reversible Base64.

Both key-setup entry points used to catch every encryption exception and fall
back to base64.b64encode(workspace_key). That value is the raw Fernet key, so
anyone able to read Membership.encrypted_workspace_key could unlock the
workspace. These tests pin the fail-closed behaviour and the rollback.
"""

from __future__ import annotations

import base64

from cryptography.fernet import Fernet
from django.test import TestCase
from nacl.public import PrivateKey, SealedBox

from apps.accounts.models import User
from apps.workspaces.models import Membership, Workspace


def _registration(**overrides):
    keypair = PrivateKey.generate()
    payload = {
        "first_name": "Key",
        "last_name": "Owner",
        "email": "seal@example.com",
        "password": "SecurePassword123!",
        "key_salt": "random_salt_12345",
        "terms_agreement": True,
        "public_key": base64.b64encode(bytes(keypair.public_key)).decode("utf-8"),
        "encrypted_private_key": "enc_priv_key_payload",
    }
    payload.update(overrides)
    return payload, keypair


class WorkspaceKeySealingTests(TestCase):
    def test_registration_rejects_undecodable_public_key_and_rolls_back(self):
        payload, _ = _registration(public_key="not-base64!!")
        res = self.client.post("/api/auth/register/", data=payload, content_type="application/json")
        self.assertEqual(res.status_code, 422, res.content)
        self.assertFalse(User.objects.filter(email="seal@example.com").exists())
        self.assertFalse(Workspace.objects.exists())
        self.assertFalse(Membership.objects.exists())

    def test_registration_rejects_short_public_key_and_rolls_back(self):
        payload, _ = _registration(public_key=base64.b64encode(b"short").decode())
        res = self.client.post("/api/auth/register/", data=payload, content_type="application/json")
        self.assertEqual(res.status_code, 422, res.content)
        self.assertFalse(User.objects.filter(email="seal@example.com").exists())
        self.assertFalse(Workspace.objects.exists())
        self.assertFalse(Membership.objects.exists())

    def test_registration_seals_key_to_the_users_public_key(self):
        payload, keypair = _registration()
        res = self.client.post("/api/auth/register/", data=payload, content_type="application/json")
        self.assertEqual(res.status_code, 201, res.content)

        membership = Membership.objects.get(user__email="seal@example.com")
        raw = base64.b64decode(membership.encrypted_workspace_key, validate=True)
        workspace_key = SealedBox(keypair).decrypt(raw)
        # A valid Fernet key, and not merely the base64 of itself.
        Fernet(workspace_key)
        self.assertNotEqual(membership.encrypted_workspace_key, base64.b64encode(workspace_key).decode())

    def test_initialize_keys_rejects_undecodable_public_key_and_rolls_back(self):
        user = User.objects.create(email="social@example.com", first_name="Social", last_name="User")
        user.set_unusable_password()
        user.save()
        tokens = user.tokens()
        headers = {"HTTP_AUTHORIZATION": f"Bearer {tokens['access']}"}
        payload = {
            "public_key": "not-base64!!",
            "encrypted_private_key": "enc-blob",
            "key_salt": "aabbccdd",
            "password": "master-password-1",
        }
        res = self.client.post(
            "/api/auth/keys/initialize/", payload, content_type="application/json", **headers
        )
        self.assertEqual(res.status_code, 422, res.content)

        user.refresh_from_db()
        self.assertFalse(user.public_key)
        self.assertFalse(user.has_usable_password())
        self.assertFalse(Workspace.objects.exists())
        self.assertFalse(Membership.objects.exists())

    def test_initialize_keys_seals_key_to_the_users_public_key(self):
        keypair = PrivateKey.generate()
        user = User.objects.create(email="social@example.com", first_name="Social", last_name="User")
        user.set_unusable_password()
        user.save()
        tokens = user.tokens()
        headers = {"HTTP_AUTHORIZATION": f"Bearer {tokens['access']}"}
        payload = {
            "public_key": base64.b64encode(bytes(keypair.public_key)).decode(),
            "encrypted_private_key": "enc-blob",
            "key_salt": "aabbccdd",
            "password": "master-password-1",
        }
        res = self.client.post(
            "/api/auth/keys/initialize/", payload, content_type="application/json", **headers
        )
        self.assertEqual(res.status_code, 200, res.content)

        membership = Membership.objects.get(user=user)
        raw = base64.b64decode(membership.encrypted_workspace_key, validate=True)
        workspace_key = SealedBox(keypair).decrypt(raw)
        Fernet(workspace_key)
        self.assertNotEqual(membership.encrypted_workspace_key, base64.b64encode(workspace_key).decode())
