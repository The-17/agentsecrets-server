"""Read-only audit of stored workspace-key envelopes.

Reports only counts and identifiers. Never prints, logs, or returns key
material. A membership is flagged when its encrypted_workspace_key decodes to
a 44-character Fernet key, which is what the removed Base64 fallback stored.
A correctly sealed key decodes to a SealedBox ciphertext (92 bytes here) and
cannot match.
"""

from __future__ import annotations

import base64
import re

from django.core.management.base import BaseCommand

FERNET_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}=$")


class Command(BaseCommand):
    help = "Read-only: count workspace keys stored as reversible Base64 and list their IDs."

    def handle(self, *args, **options):
        from apps.workspaces.models import Membership

        total = 0
        undecodable = 0
        candidates: list[tuple[str, str, str]] = []

        rows = Membership.objects.values_list(
            "id", "workspace_id", "user_id", "encrypted_workspace_key"
        ).iterator(chunk_size=1000)

        for membership_id, workspace_id, user_id, value in rows:
            total += 1
            if not value:
                continue
            try:
                raw = base64.b64decode(value, validate=True)
            except Exception:
                undecodable += 1
                continue
            if len(raw) != 44:
                continue
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError:
                continue
            if FERNET_KEY_RE.match(text):
                candidates.append((str(membership_id), str(workspace_id), str(user_id)))

        self.stdout.write(f"memberships_scanned={total}")
        self.stdout.write(f"raw_fernet_key_candidates={len(candidates)}")
        self.stdout.write(f"undecodable_values={undecodable}")
        for membership_id, workspace_id, user_id in candidates:
            self.stdout.write(f"candidate membership={membership_id} workspace={workspace_id} user={user_id}")
