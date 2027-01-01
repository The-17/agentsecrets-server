"""The quota card is visible to every workspace member.

The resolver only authorizes owner/admin billing reads, so the control plane
brokers a read-only aggregate using the owner's short-lived bearer. These tests
pin member access, free vs paid account selection, and the unavailable path.
"""

from unittest.mock import patch

from django.test import TestCase
from rest_framework_simplejwt.tokens import RefreshToken

from apps.accounts.models import User
from apps.workspaces.models import (
    Membership,
    MembershipRole,
    MembershipStatus,
    Workspace,
    WorkspaceTier,
)


def _subscription(*, plan="free", status="active", quota=10000, used=0):
    return {
        "plan": plan,
        "status": status,
        "monthly_quota": quota,
        "monthly_used": used,
        "percentage_used": (used / quota * 100.0) if quota else 0.0,
    }


class BillingQuotaTestBase(TestCase):
    def setUp(self):
        super().setUp()
        self.owner = User.objects.create_user(
            email="quota_owner@example.com",
            password="SecurePassword123!",
            first_name="Quota",
            last_name="Owner",
        )
        self.workspace = Workspace.objects.create(
            name="Quota Workspace", owner=self.owner, type="shared"
        )
        Membership.objects.create(
            workspace=self.workspace,
            user=self.owner,
            role=MembershipRole.OWNER,
            status=MembershipStatus.ACTIVE,
            encrypted_workspace_key="owner_key",
        )
        self.member = User.objects.create_user(
            email="quota_member@example.com",
            password="SecurePassword123!",
            first_name="Quota",
            last_name="Member",
        )
        Membership.objects.create(
            workspace=self.workspace,
            user=self.member,
            role=MembershipRole.MEMBER,
            status=MembershipStatus.ACTIVE,
            encrypted_workspace_key="member_key",
        )
        self.member_headers = {
            "HTTP_AUTHORIZATION": f"Bearer {RefreshToken.for_user(self.member).access_token}"
        }
        self.owner_headers = {
            "HTTP_AUTHORIZATION": f"Bearer {RefreshToken.for_user(self.owner).access_token}"
        }

    def _quota(self, headers):
        return self.client.get(
            f"/api/workspaces/{self.workspace.id}/billing/quota/", **headers
        )


class BillingQuotaAccessTests(BillingQuotaTestBase):
    def test_plain_member_reads_actual_quota_and_usage(self):
        calls = []

        async def fake_plan(**kwargs):
            calls.append(kwargs)
            return _subscription(used=137)

        with patch("apps.workspaces.selectors.resolver_plan", fake_plan):
            res = self._quota(self.member_headers)

        self.assertEqual(res.status_code, 200)
        data = res.json()["data"]
        self.assertEqual(data["tier"], "free")
        self.assertEqual(data["subscription"]["monthly_quota"], 10000)
        self.assertEqual(data["subscription"]["monthly_used"], 137)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["billing_id"], self.owner.billing_id)
        self.assertEqual(calls[0]["user"], self.owner)

    def test_owner_reads_actual_quota_and_usage(self):
        async def fake_plan(**_kwargs):
            return _subscription(used=42)

        with patch("apps.workspaces.selectors.resolver_plan", fake_plan):
            res = self._quota(self.owner_headers)

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["data"]["subscription"]["monthly_used"], 42)

    def test_non_member_gets_404(self):
        outsider = User.objects.create_user(
            email="quota_outsider@example.com",
            password="SecurePassword123!",
            first_name="Quota",
            last_name="Outsider",
        )
        headers = {
            "HTTP_AUTHORIZATION": f"Bearer {RefreshToken.for_user(outsider).access_token}"
        }
        with patch(
            "apps.workspaces.selectors.resolver_plan",
            side_effect=AssertionError("resolver must not be called"),
        ):
            res = self._quota(headers)
        self.assertEqual(res.status_code, 404)

    def test_anonymous_gets_401(self):
        res = self._quota({})
        self.assertEqual(res.status_code, 401)


class BillingQuotaAccountSelectionTests(BillingQuotaTestBase):
    def test_active_pro_dedicated_account_wins_over_stale_free_mirror(self):
        Workspace.objects.filter(id=self.workspace.id).update(
            tier=WorkspaceTier.FREE, billing_id="ws_bill_paid_quota"
        )
        seen = []

        async def fake_plan(**kwargs):
            billing_id = kwargs["billing_id"]
            seen.append(billing_id)
            if billing_id == "ws_bill_paid_quota":
                return _subscription(
                    plan="pro", status="active", quota=100000, used=4321
                )
            return _subscription(used=9)

        with patch("apps.workspaces.selectors.resolver_plan", fake_plan):
            res = self._quota(self.member_headers)

        self.assertEqual(res.status_code, 200)
        data = res.json()["data"]
        self.assertEqual(data["tier"], "pro")
        self.assertEqual(data["subscription"]["monthly_quota"], 100000)
        self.assertEqual(data["subscription"]["monthly_used"], 4321)
        self.assertIn("ws_bill_paid_quota", seen)

    def test_unpaid_reserved_ws_bill_falls_back_to_effective_pool(self):
        Workspace.objects.filter(id=self.workspace.id).update(
            tier=WorkspaceTier.FREE, billing_id="ws_bill_unpaid_quota"
        )

        async def fake_plan(**kwargs):
            if kwargs["billing_id"] == "ws_bill_unpaid_quota":
                return _subscription(quota=0, used=0)
            return _subscription(used=55)

        with patch("apps.workspaces.selectors.resolver_plan", fake_plan):
            res = self._quota(self.member_headers)

        self.assertEqual(res.status_code, 200)
        data = res.json()["data"]
        self.assertEqual(data["tier"], "free")
        self.assertEqual(data["subscription"]["monthly_quota"], 10000)
        self.assertEqual(data["subscription"]["monthly_used"], 55)

    def test_unreachable_resolver_reports_unavailable(self):
        async def fake_plan(**_kwargs):
            return None

        with patch("apps.workspaces.selectors.resolver_plan", fake_plan):
            res = self._quota(self.member_headers)

        self.assertEqual(res.status_code, 200)
        data = res.json()["data"]
        self.assertIsNone(data["subscription"])
        self.assertEqual(data["tier"], "free")
