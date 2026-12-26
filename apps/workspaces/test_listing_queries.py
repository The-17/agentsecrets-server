from __future__ import annotations

import ast
import hashlib
import json
import os
import statistics
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

from django.core.cache import cache
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from rest_framework_simplejwt.tokens import RefreshToken

from apps.accounts.models import User
from apps.secrets_app.models import Project
from apps.workspaces.models import Membership, MembershipStatus, Workspace


class WorkspaceListingQueriesTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(email="listing@example.test", first_name="Listing", last_name="Test", password=None)
        self.headers = {"HTTP_AUTHORIZATION": f"Bearer {RefreshToken.for_user(self.user).access_token}"}
        self.workspaces = []
        for index in range(25):
            workspace = Workspace.objects.create(name=f"Synthetic {index}", owner=self.user)
            Membership.objects.create(workspace=workspace, user=self.user, status=MembershipStatus.ACTIVE)
            self.workspaces.append(workspace)

    def test_cold_listing_query_budget_and_response(self):
        cache.clear()
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get("/api/workspaces/", **self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual({row["id"] for row in response.json()["data"]}, {str(ws.id) for ws in self.workspaces})
        print(json.dumps({"workspaces": 25, "queries": len(queries)}))
        self.assertLessEqual(len(queries), 4)

    def test_listing_preserves_resolver_and_membership_behavior(self):
        workspace = self.workspaces[0]
        workspace.billing_id = "ws_bill_synthetic"
        workspace.save(update_fields=["billing_id"])
        Membership.objects.filter(workspace=self.workspaces[1]).update(status=MembershipStatus.INVITED)
        cache.clear()
        resolver = AsyncMock(return_value={"plan": "pro", "status": "active"})
        with patch("apps.workspaces.selectors.resolver_plan", resolver):
            response = self.client.get("/api/workspaces/", **self.headers)
        self.assertEqual(response.status_code, 200)
        rows = {row["id"]: row for row in response.json()["data"]}
        self.assertNotIn(str(self.workspaces[1].id), rows)
        self.assertEqual(rows[str(workspace.id)]["tier"], "pro")
        self.assertEqual(rows[str(workspace.id)]["billing_id"], "ws_bill_synthetic")
        self.assertTrue(any(call.kwargs["billing_id"] == "ws_bill_synthetic" for call in resolver.await_args_list))

    def test_project_listing_query_budget_and_membership(self):
        projects = [Project.objects.create(workspace=ws, name=f"project-{index}") for index, ws in enumerate(self.workspaces)]
        Membership.objects.filter(workspace=self.workspaces[0]).update(status=MembershipStatus.INVITED)
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get("/api/projects/", **self.headers)
        self.assertEqual(response.status_code, 200)
        rows = response.json()["data"]
        self.assertEqual({row["id"] for row in rows}, {str(p.id) for p in projects[1:]})
        self.assertTrue(all(row["total_secrets"] == 0 for row in rows))
        print(json.dumps({"projects": len(rows), "queries": len(queries)}))
        self.assertLessEqual(len(queries), 4)

    def test_synthetic_latency(self):
        if not os.environ.get("MEASURE_LISTING"):
            self.skipTest("opt-in synthetic request measurement")
        from apps.workspaces import selectors

        baseline_source = Path(__file__).with_name("baseline_selectors_328cc4d.py").read_bytes()
        baseline_sha256 = hashlib.sha256(baseline_source).hexdigest()
        self.assertEqual(baseline_sha256, "3fd8cb1d47b4b7d7e27dad81d9828dd3359b3fc9c627f6848abe7712733ccf62")
        print(json.dumps({"baseline_commit": "328cc4d", "baseline_sha256": baseline_sha256,
                          "candidate_sha256": hashlib.sha256(Path(selectors.__file__).read_bytes()).hexdigest()}))
        source = ast.parse(baseline_source)
        source.body = [node for node in source.body if isinstance(node, ast.ClassDef) and node.name == "WorkspaceSelector"]
        namespace = dict(vars(selectors))
        exec(compile(source, "baseline.py", "exec"), namespace)
        baseline = namespace["WorkspaceSelector"].list_user_workspaces
        optimized = selectors.WorkspaceSelector.list_user_workspaces
        for label, implementation in (("baseline", baseline), ("optimized", optimized)):
            cache.clear()
            User.objects.filter(pk=self.user.pk).update(last_active_at=None)
            with patch.object(selectors.WorkspaceSelector, "list_user_workspaces", implementation):
                with CaptureQueriesContext(connection) as queries:
                    response = self.client.get("/api/workspaces/", **self.headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(len(response.json()["data"]), 25)
            self.assertEqual(len(queries), 29 if label == "baseline" else 4)
            print(json.dumps({"side": label, "workspaces": 25, "queries": len(queries)}))
        expected = None
        for run in range(5):
            for label, implementation in (("baseline", baseline), ("optimized", optimized)):
                samples = []
                with patch.object(selectors.WorkspaceSelector, "list_user_workspaces", implementation):
                    for _ in range(20):
                        cache.clear()
                        start = time.perf_counter()
                        response = self.client.get("/api/workspaces/", **self.headers)
                        samples.append((time.perf_counter() - start) * 1000)
                        self.assertEqual(response.status_code, 200)
                        rows = response.json()["data"]
                        self.assertEqual(len(rows), 25)
                        if expected is None:
                            expected = rows
                        self.assertEqual(rows, expected)
                print(json.dumps({"side": label, "run": run, "requests": len(samples), "errors": 0, "median_ms": statistics.median(samples), "p95_ms": sorted(samples)[18]}))
