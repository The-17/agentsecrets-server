"""Minting and revoking a bridge token must leave a managerial audit trail.

The MCP bridge issues and revokes tokens through these service methods, so an
activity row here is what makes those management actions visible in the audit
tools. Without it the action happened but left no paper trail.
"""

from __future__ import annotations

import uuid

from asgiref.sync import async_to_sync
from django.test import TestCase

from apps.accounts.models import User
from apps.workspaces.models import (
    AgentRegistration,
    AgentToken,
    Membership,
    MembershipRole,
    MembershipStatus,
    Workspace,
    WorkspaceActivityLog,
    WorkspaceType,
)
from apps.workspaces.schemas import AgentTokenCreateSchema
from apps.workspaces.services import AgentService


class AgentTokenAuditTests(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user(
            email="owner@example.com",
            password="SecurePassword123!",
            first_name="Owner",
            last_name="User",
            is_email_verified=True,
        )
        self.ws = Workspace.objects.create(
            name="Audit Team", owner=self.owner, type=WorkspaceType.PERSONAL
        )
        Membership.objects.create(
            user=self.owner,
            workspace=self.ws,
            role=MembershipRole.OWNER,
            status=MembershipStatus.ACTIVE,
            encrypted_workspace_key="sealed",
        )
        self.reg = AgentRegistration.objects.create(workspace=self.ws, name="bot")

    def test_issue_writes_an_activity_row(self):
        data = AgentTokenCreateSchema(label="mcp-bridge", environment="development")
        raw, token_id, _ = async_to_sync(AgentService.create_agent_token)(
            user=self.owner,
            workspace_id=self.ws.id,
            registration_id=self.reg.id,
            data=data,
        )
        self.assertTrue(raw)
        row = WorkspaceActivityLog.objects.get(action="agent_token.issued")
        self.assertEqual(row.workspace_id, self.ws.id)
        self.assertEqual(str(row.target_id), token_id)
        self.assertEqual(row.target_name, "mcp-bridge")

    def test_revoke_writes_an_activity_row(self):
        token = AgentToken.objects.create(
            registration=self.reg,
            workspace=self.ws,
            token_hash=uuid.uuid4().hex,
            label="mcp-bridge",
            created_by=self.owner,
        )
        async_to_sync(AgentService.delete_agent_token)(
            user=self.owner,
            workspace_id=self.ws.id,
            registration_id=self.reg.id,
            token_id=token.id,
        )
        row = WorkspaceActivityLog.objects.get(action="agent_token.revoked")
        self.assertEqual(row.workspace_id, self.ws.id)
        self.assertEqual(str(row.target_id), token.id)
        self.assertEqual(row.target_name, "mcp-bridge")
