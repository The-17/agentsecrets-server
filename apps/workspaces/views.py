import json
import logging
import uuid
from typing import Any, List, Dict
from django.core.cache import cache
from django.http import StreamingHttpResponse
from asgiref.sync import sync_to_async
from ninja_extra import api_controller, route

from apps.accounts.models import User
from apps.accounts.auth import JWTAuth, InternalOrUserAuth, ResolverSignatureAuth
from apps.secrets_app.schemas import DueValueRotationItemSchema, ValueExecuteSchema, SecretPromoteResponseDataSchema
from ninja import Query
from apps.common.response import CustomResponse
from apps.common.schemas import SuccessResponse, ErrorResponse, DataResponse
from apps.common.exceptions import BodyValidationError
from . import invites
from .schemas import (
    WorkspaceCreateSchema,
    WorkspaceUpdateSchema,
    MemberUpdateSchema,
    MemberRoleActionSchema,
    InviteEntrySchema,
    BatchInviteSchema,
    AllowlistBulkCreateSchema,
    AgentCreateSchema,
    AgentTokenCreateSchema,
    AgentCapabilitiesSchema,
    InternalAgentVerifySchema,
    WorkspaceItemSchema,
    WorkspaceDetailSchema,
    WorkspaceSimpleSchema,
    MemberItemSchema,
    InviteResultItemSchema,
    MemberRoleUpdateResponseSchema,
    AllowlistItemSchema,
    AllowlistLogItemSchema,
    AgentItemSchema,
    AgentCreatedResponseDataSchema,
    AgentTokenItemSchema,
    AgentTokenCreatedResponseDataSchema,
    AgentVerifyResponseSchema,
    ResolverDelegationResponseDataSchema,
    TokenRotateSchema,
    RotationPolicySchema,
    MintSuccessorSchema,
    FamilyRevokeSchema,
    RotationMetadataSchema,
    TokenRotateResponseDataSchema,
    RotationPolicyResponseDataSchema,
    MintSuccessorResponseDataSchema,
    DueRotationItemSchema,
    FamilyRevokeResponseDataSchema,
    RevokedTokensResponseDataSchema,
    InternalBillingAuthorizeRequest,
    InternalBillingAuthorizeResponse,
    AuditLogItemSchema,
    AuditSummaryResponseSchema,
    WorkspaceActivityItemSchema,
    ForensicDecisionReplaySchema,
    PendingInviteSchema,
    AwaitingKeyInviteSchema,
    InvitePreviewSchema,
    InviteAcceptSchema,
    InviteAcceptResultSchema,
)
from .selectors import (
    WorkspaceSelector,
    AllowlistSelector,
    AgentSelector,
    AuditSelector,
    ActivityLogSelector,
    ForensicLogSelector,
    CloudDelegationSelector,
    CloudSyncSelector,
)
from .services import (
    WorkspaceService,
    MemberService,
    AllowlistService,
    AgentService,
    WorkloadService,
    ActivityLogService,
    ForensicLogService,
    CloudDelegationService,
)

logger = logging.getLogger("apps.workspaces")


async def _resolver_signature_valid(request) -> bool:
    """Ed25519 resolver-identity check for ingest endpoints (async-safe).

    The resolver's unattended forensic batches carry no user/agent
    credential. Accepting its signature here adds no privilege: the same key
    already authorizes value-execute writes and family revokes. Any failure
    (no key configured, bad signature, stale timestamp) returns False and the
    caller falls through to its 401. Scope stays unrestricted (None) exactly
    like the operator service-key path — per-entry workspace attribution is
    still recorded, and entries carry identifiers only (HR-H1).
    """
    try:
        from asgiref.sync import sync_to_async

        from apps.accounts.auth import ResolverSignatureAuth
        return bool(await sync_to_async(ResolverSignatureAuth()._verify)(request))
    except Exception:
        return False


async def _ingest_workspace_scope(*, user, agent_token_auth) -> set[str] | None:
    """Return the set of workspace ids the ingest caller may write to.

    - Agent-token caller: only its own workspace.
    - User (JWT/session) caller: only workspaces it is an active member of.
    - Operator-configured RESOLVER_SERVICE_KEY string: trusted internal channel,
      allowed to write any workspace (None == unrestricted). Default is unset.
    Returns None only for the trusted service-key path.
    """
    if agent_token_auth is not None:
        return {str(agent_token_auth.workspace_id)}
    if isinstance(user, User):
        from .models import Membership, MembershipStatus
        ids = {
            str(m.workspace_id)
            async for m in Membership.objects.filter(
                user=user, status=MembershipStatus.ACTIVE
            ).only("workspace_id")
        }
        return ids
    # Service-key string identity (RESOLVER_SERVICE_KEY configured by the operator).
    return None


@api_controller("/workspaces", tags=["Workspaces"], auth=JWTAuth())
class WorkspaceController:
    """
    Workspace lifecycle and membership management controllers.
    """

    @route.get("/", response={200: DataResponse[List[WorkspaceItemSchema]]})
    async def list_workspaces(self, request):
        data = await WorkspaceSelector.list_user_workspaces(user=request.auth)
        return CustomResponse.success(message="Workspaces retrieved successfully", data=data)

    @route.post("/", response={201: DataResponse[WorkspaceSimpleSchema]})
    async def create_workspace(self, request, data: WorkspaceCreateSchema):
        result = await WorkspaceService.create_workspace(user=request.auth, data=data)
        return CustomResponse.success(message="Workspace created successfully", data=result, status_code=201)

    @route.get("/{workspace_id}/", response={200: DataResponse[WorkspaceDetailSchema], 404: ErrorResponse})
    async def get_workspace(self, request, workspace_id: uuid.UUID):
        m = await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        ws = m.workspace
        return CustomResponse.success(
            message="Workspace retrieved successfully",
            data={
                "id": str(ws.id),
                "name": ws.name,
                "type": ws.type,
                "tier": await WorkspaceSelector.resolve_tier(workspace_id=str(ws.id)),
                "role": m.role,
                "billing_id": ws.effective_billing_id,
                "encrypted_workspace_key": m.encrypted_workspace_key,
                "created_at": ws.created_at.isoformat(),
                "updated_at": ws.updated_at.isoformat(),
            },
        )

    @route.post("/{workspace_id}/billing/initialize/", response={200: DataResponse[Dict[str, Any]], 403: ErrorResponse})
    async def initialize_workspace_billing(self, request, workspace_id: uuid.UUID):
        billing_id = await WorkspaceService.initialize_workspace_billing(user=request.auth, workspace_id=workspace_id)
        return CustomResponse.success(message="Workspace billing initialized successfully", data={"billing_id": billing_id})

    @route.post("/{workspace_id}/billing/reconcile/", response={200: DataResponse[Dict[str, Any]], 403: ErrorResponse})
    async def reconcile_workspace_billing(self, request, workspace_id: uuid.UUID):
        result = await WorkspaceService.reconcile_workspace_billing(user=request.auth, workspace_id=workspace_id)
        return CustomResponse.success(message="Workspace billing reconciled", data=result)

    @route.get("/{workspace_id}/billing/status/", response={200: DataResponse[Dict[str, Any]], 404: ErrorResponse})
    async def get_billing_status(self, request, workspace_id: uuid.UUID):
        """Report the workspace plan as the resolver sees it. Read-only.

        Any member may call it, because a member needs to know whether a custom
        environment is available to them. The control plane only *reports* the
        plan and never denies a feature, which keeps billing policy out of this
        open-source server. Clients ask here instead of reading the local
        mirror, so a fresh upgrade is not reported as Free.
        """
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        tier = await WorkspaceSelector.resolve_tier(workspace_id=str(workspace_id))
        return CustomResponse.success(
            message="Billing status retrieved successfully",
            data={"tier": tier},
        )

    @route.patch("/{workspace_id}/", response={200: DataResponse[WorkspaceSimpleSchema], 403: ErrorResponse})
    async def update_workspace(self, request, workspace_id: uuid.UUID, data: WorkspaceUpdateSchema):
        result = await WorkspaceService.update_workspace(
            user=request.auth, workspace_id=workspace_id, data=data
        )
        return CustomResponse.success(message="Workspace updated successfully", data=result)

    @route.delete("/{workspace_id}/", response={200: SuccessResponse, 403: ErrorResponse})
    async def delete_workspace(self, request, workspace_id: uuid.UUID):
        name = await WorkspaceService.delete_workspace(user=request.auth, workspace_id=workspace_id)
        return CustomResponse.success(message=f"Workspace '{name}' deleted successfully")

    @route.get("/{workspace_id}/activity/", response={200: DataResponse[List[WorkspaceActivityItemSchema]], 403: ErrorResponse, 404: ErrorResponse})
    async def list_activity(self, request, workspace_id: uuid.UUID, limit: int = 100, offset: int = 0):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        params = request.GET.dict()
        data = await ActivityLogSelector.list_activity(
            workspace_id=workspace_id,
            params=params,
            limit=limit,
            offset=offset,
        )
        return CustomResponse.success(message="Workspace activity logs retrieved successfully", data=data)

    # --- Members ---

    @route.get("/{workspace_id}/members/", response={200: DataResponse[List[MemberItemSchema]], 404: ErrorResponse})
    async def list_members(self, request, workspace_id: uuid.UUID):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        members = await WorkspaceSelector.list_workspace_members(workspace_id=workspace_id)
        return CustomResponse.success(message="Members retrieved successfully", data=members)

    @route.post("/{workspace_id}/members/", response={201: DataResponse[List[InviteResultItemSchema]], 200: DataResponse[List[InviteResultItemSchema]], 403: ErrorResponse, 404: ErrorResponse, 422: ErrorResponse})
    async def invite_member(self, request, workspace_id: uuid.UUID, data: dict = None):
        try:
            body = json.loads(request.body)
            if "invites" in body:
                parsed = BatchInviteSchema(**body)
                entries = parsed.invites
            else:
                entry = InviteEntrySchema(**body)
                entries = [entry]
        except Exception as e:
            return CustomResponse.error(
                message=f"Invalid invite request: {str(e)}",
                status_code=422,
            )

        results, any_created = await MemberService.process_member_invites(
            user=request.auth, workspace_id=workspace_id, entries=entries
        )
        status_code = 201 if any_created else 200
        return CustomResponse.success(
            message="Invites processed",
            data=results,
            status_code=status_code,
        )

    @route.patch("/{workspace_id}/members/{user_id}/", response={200: DataResponse[MemberRoleUpdateResponseSchema], 403: ErrorResponse, 404: ErrorResponse})
    async def update_member(self, request, workspace_id: uuid.UUID, user_id: uuid.UUID, data: MemberUpdateSchema):
        result = await MemberService.update_member_role(
            user=request.auth, workspace_id=workspace_id, target_user_id=user_id, role=data.role
        )
        return CustomResponse.success(message=f"Member role updated to {data.role}", data=result)

    @route.delete("/{workspace_id}/members/{user_id}/", response={200: SuccessResponse, 403: ErrorResponse})
    async def remove_member(self, request, workspace_id: uuid.UUID, user_id: uuid.UUID):
        email = await MemberService.remove_member(
            user=request.auth, workspace_id=workspace_id, target_user_id=user_id
        )
        return CustomResponse.success(message=f"Member {email} removed from workspace")

    @route.post("/{workspace_id}/members/{user_id}/role/", response={200: DataResponse[MemberRoleUpdateResponseSchema], 403: ErrorResponse})
    async def change_member_role(self, request, workspace_id: uuid.UUID, user_id: uuid.UUID, data: MemberRoleActionSchema):
        result = await MemberService.change_member_role_action(
            user=request.auth, workspace_id=workspace_id, target_user_id=user_id, action=data.action
        )
        return CustomResponse.success(message=f"User is now a {result['role']}", data=result)


@api_controller("/workspaces", tags=["Allowlist"], auth=JWTAuth())
class AllowlistController:
    """
    Workspace proxy outbound domain allowlist controllers.
    """

    @route.get("/{workspace_id}/allowlist/", response={200: DataResponse[List[AllowlistItemSchema]], 404: ErrorResponse})
    async def list_allowlist(self, request, workspace_id: uuid.UUID):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        data = await AllowlistSelector.list_allowlist(workspace_id=workspace_id)
        return CustomResponse.success(message="Allowlist retrieved", data=data)

    @route.post("/{workspace_id}/allowlist/", response={201: DataResponse[List[AllowlistItemSchema]], 400: ErrorResponse, 403: ErrorResponse})
    async def bulk_add(self, request, workspace_id: uuid.UUID, data: AllowlistBulkCreateSchema):
        result = await AllowlistService.bulk_add_domains(
            user=request.auth, workspace_id=workspace_id, domains=data.domains
        )
        return CustomResponse.success(
            message=f"Added {len(data.domains)} domain(s) to allowlist",
            data=result,
            status_code=201,
        )

    @route.get("/{workspace_id}/allowlist/log/", response={200: DataResponse[List[AllowlistLogItemSchema]], 404: ErrorResponse})
    async def logs(self, request, workspace_id: uuid.UUID):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        data = await AllowlistSelector.list_allowlist_logs(workspace_id=workspace_id)
        return CustomResponse.success(message="Logs retrieved", data=data)

    @route.delete("/{workspace_id}/allowlist/{domain}/", response={200: SuccessResponse, 403: ErrorResponse, 404: ErrorResponse})
    async def remove_domain(self, request, workspace_id: uuid.UUID, domain: str):
        await AllowlistService.remove_domain(
            user=request.auth, workspace_id=workspace_id, domain=domain
        )
        return CustomResponse.success(message="Domain removed from allowlist")


@api_controller("/workspaces", tags=["Agents"], auth=JWTAuth())
class AgentController:
    """
    AI Agent registration and token lifecycle controllers.
    """

    @route.get("/{workspace_id}/agents/", response={200: DataResponse[List[AgentItemSchema]], 404: ErrorResponse})
    async def list_agents(self, request, workspace_id: uuid.UUID, include_projects: bool = False):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        agents = await AgentSelector.list_agents(
            workspace_id=workspace_id, include_projects=include_projects
        )
        return CustomResponse.success(message="Agents retrieved", data=agents)

    @route.post("/{workspace_id}/agents/", response={201: DataResponse[AgentCreatedResponseDataSchema], 403: ErrorResponse})
    async def create_agent(self, request, workspace_id: uuid.UUID, data: AgentCreateSchema):
        agent_data, raw_token, token_id = await AgentService.create_agent_with_token(
            user=request.auth, workspace_id=workspace_id, payload=data
        )
        return CustomResponse.success(
            message="Agent created",
            data={"agent": agent_data, "token": raw_token, "token_id": token_id},
            status_code=201,
        )

    @route.get("/{workspace_id}/projects/{project_id}/agents/", response={200: DataResponse[List[AgentItemSchema]], 404: ErrorResponse})
    async def list_project_agents(self, request, workspace_id: uuid.UUID, project_id: uuid.UUID):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        agents = await AgentSelector.list_agents(
            workspace_id=workspace_id, project_id=project_id, include_projects=True
        )
        return CustomResponse.success(message="Project agents retrieved", data=agents)

    @route.post("/{workspace_id}/projects/{project_id}/agents/", response={201: DataResponse[AgentCreatedResponseDataSchema], 403: ErrorResponse})
    async def create_project_agent(self, request, workspace_id: uuid.UUID, project_id: uuid.UUID, data: AgentCreateSchema):
        agent_data, raw_token, token_id = await AgentService.create_agent_with_token(
            user=request.auth, workspace_id=workspace_id, payload=data, project_id=project_id
        )
        return CustomResponse.success(
            message="Agent created",
            data={"agent": agent_data, "token": raw_token, "token_id": token_id},
            status_code=201,
        )

    @route.get("/{workspace_id}/agents/revoked-tokens/", response={200: DataResponse[RevokedTokensResponseDataSchema], 403: ErrorResponse})
    async def list_revoked_tokens(self, request, workspace_id: uuid.UUID):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        token_ids = await AgentSelector.list_revoked_token_ids(workspace_id=workspace_id)
        return CustomResponse.success(message="Revoked tokens retrieved", data={"token_ids": token_ids})

    @route.get("/{workspace_id}/agents/{registration_id}/", response={200: DataResponse[AgentItemSchema], 404: ErrorResponse})
    async def get_agent(self, request, workspace_id: uuid.UUID, registration_id: str):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        agent = await AgentSelector.get_agent_by_id(workspace_id=workspace_id, registration_id=registration_id)
        return CustomResponse.success(message="Agent retrieved", data=agent)

    @route.delete("/{workspace_id}/agents/{registration_id}/", response={200: SuccessResponse, 403: ErrorResponse})
    async def delete_agent(self, request, workspace_id: uuid.UUID, registration_id: str):
        await AgentService.delete_agent(
            user=request.auth, workspace_id=workspace_id, registration_id=registration_id
        )
        return CustomResponse.success(message="Agent deleted")

    @route.get("/{workspace_id}/agents/{registration_id}/capabilities/", response={200: DataResponse[Dict[str, Any]], 404: ErrorResponse})
    async def get_capabilities(self, request, workspace_id: uuid.UUID, registration_id: str):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        caps = await AgentSelector.get_agent_capabilities(
            workspace_id=workspace_id, registration_id=registration_id
        )
        return CustomResponse.success(message="Capabilities retrieved successfully", data=caps)

    @route.put("/{workspace_id}/agents/{registration_id}/capabilities/", response={200: DataResponse[Dict[str, Any]], 403: ErrorResponse, 404: ErrorResponse})
    async def set_capabilities(self, request, workspace_id: uuid.UUID, registration_id: str, data: AgentCapabilitiesSchema):
        caps = await AgentService.update_agent_capabilities(
            user=request.auth,
            workspace_id=workspace_id,
            registration_id=registration_id,
            capabilities=data.dict(),
        )
        return CustomResponse.success(message="Capabilities updated successfully", data=caps)


@api_controller("/workspaces", tags=["Agent Tokens"], auth=JWTAuth())
class TokenController:
    """
    Agent authentication token issuance and revocation controllers.
    """

    @route.get("/{workspace_id}/agents/{registration_id}/tokens/", response={200: DataResponse[List[AgentTokenItemSchema]], 404: ErrorResponse})
    async def list_tokens(self, request, workspace_id: uuid.UUID, registration_id: str):
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=workspace_id)
        data = await AgentSelector.list_agent_tokens(
            workspace_id=workspace_id, registration_id=registration_id
        )
        return CustomResponse.success(message="Agent tokens retrieved", data=data)

    @route.post("/{workspace_id}/agents/{registration_id}/tokens/", response={201: DataResponse[AgentTokenCreatedResponseDataSchema], 403: ErrorResponse})
    async def create_token(self, request, workspace_id: uuid.UUID, registration_id: str, data: AgentTokenCreateSchema):
        raw_token, token_id, metadata = await AgentService.create_agent_token(
            user=request.auth, workspace_id=workspace_id, registration_id=registration_id, data=data
        )
        return CustomResponse.success(
            message="Agent token created",
            data={
                "token": raw_token,
                "token_id": token_id,
                "token_metadata": metadata,
            },
            status_code=201,
        )

    @route.delete("/{workspace_id}/agents/{registration_id}/tokens/", response={200: SuccessResponse, 403: ErrorResponse})
    async def bulk_delete_tokens(self, request, workspace_id: uuid.UUID, registration_id: str):
        await AgentService.bulk_delete_agent_tokens(
            user=request.auth, workspace_id=workspace_id, registration_id=registration_id
        )
        return CustomResponse.success(message="All tokens deleted")

    @route.delete("/{workspace_id}/agents/{registration_id}/tokens/{token_id}/", response={200: SuccessResponse, 404: ErrorResponse})
    async def delete_token(self, request, workspace_id: uuid.UUID, registration_id: str, token_id: str):
        await AgentService.delete_agent_token(
            user=request.auth,
            workspace_id=workspace_id,
            registration_id=registration_id,
            token_id=token_id,
        )
        return CustomResponse.success(message="Token deleted")

    @route.post("/{workspace_id}/agents/{registration_id}/tokens/{token_id}/rotate/", response={201: DataResponse[TokenRotateResponseDataSchema], 403: ErrorResponse, 404: ErrorResponse})
    async def rotate_token(self, request, workspace_id: uuid.UUID, registration_id: str, token_id: str, data: TokenRotateSchema):
        raw_token, metadata = await AgentService.rotate_agent_token(
            user=request.auth,
            workspace_id=workspace_id,
            registration_id=registration_id,
            token_id=token_id,
            overlap_hours=data.overlap_hours,
            reason=data.reason,
        )
        return CustomResponse.success(
            message="Agent token rotated",
            data={"token": raw_token, **metadata},
            status_code=201,
        )

    @route.put("/{workspace_id}/agents/{registration_id}/tokens/{token_id}/rotation-policy/", response={200: DataResponse[RotationPolicyResponseDataSchema], 403: ErrorResponse, 404: ErrorResponse})
    async def set_rotation_policy(self, request, workspace_id: uuid.UUID, registration_id: str, token_id: str, data: RotationPolicySchema):
        result = await AgentService.set_token_rotation_policy(
            user=request.auth,
            workspace_id=workspace_id,
            registration_id=registration_id,
            token_id=token_id,
            period_days=data.period_days,
            overlap_hours=data.overlap_hours,
            enabled=data.enabled,
        )
        return CustomResponse.success(message="Rotation policy updated", data=result)


@api_controller("/audit", tags=["Audit Logs"], auth=JWTAuth())
class AuditController:
    """
    Audit logging analysis and export controllers.
    """

    @route.get("/logs/", response={200: DataResponse[List[AuditLogItemSchema]], 400: ErrorResponse})
    async def list_logs(self, request, workspace_id: str = None, limit: int = 100, offset: int = 0):
        if not workspace_id:
            raise BodyValidationError("workspace_id", "workspace_id is required")
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=uuid.UUID(workspace_id))
        params = request.GET.dict()
        data = await AuditSelector.list_audit_logs(workspace_id=workspace_id, params=params, limit=limit, offset=offset)
        return CustomResponse.success(message="Audit logs retrieved", data=data)

    @route.get("/logs/{log_id}/", response={200: DataResponse[Dict[str, Any]], 404: ErrorResponse})
    async def detail(self, request, log_id: str):
        fields = await AuditSelector.get_audit_log_detail(log_id=log_id, user=request.auth)
        return CustomResponse.success(message="Audit log detail retrieved", data=fields)

    @route.get("/logs/{log_id}/replay/", response={200: DataResponse[ForensicDecisionReplaySchema], 404: ErrorResponse})
    async def replay_by_audit(self, request, log_id: str):
        """Forensic decision replay resolved from a Tier-2 audit id.

        The web's log table only knows audit ids; this resolves the Tier-3
        twin via correlation_id (timestamp proximity for pre-linkage rows)
        and returns the same verified replay shape as the forensic endpoint.
        """
        data = await AuditSelector.get_replay_by_audit(log_id=log_id, user=request.auth)
        return CustomResponse.success(message="Audit decision replay retrieved", data=data)

    @route.get("/summary/", response={200: DataResponse[AuditSummaryResponseSchema], 400: ErrorResponse})
    async def summary(self, request, workspace_id: str = None):
        if not workspace_id:
            raise BodyValidationError("workspace_id", "workspace_id is required")
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=uuid.UUID(workspace_id))
        data = await AuditSelector.get_audit_log_summary(
            workspace_id=workspace_id, params=request.GET.dict()
        )
        return CustomResponse.success(message="Audit log summary retrieved", data=data)

    @route.get("/export/", response={200: dict, 400: ErrorResponse})
    async def export(self, request, workspace_id: str = None):
        if not workspace_id:
            raise BodyValidationError("workspace_id", "workspace_id is required")
        await WorkspaceSelector.get_membership(user=request.auth, workspace_id=uuid.UUID(workspace_id))
        fmt = request.GET.get("format", "jsonl").lower()
        if fmt != "jsonl":
            raise BodyValidationError("format", "Unsupported format. Only 'jsonl' is supported.")

        from .models import AuditLogEntry, IdentityLevel

        # Explicit field list, not reflection: deterministic, no N+1 on _meta.
        EXPORT_FIELDS = [
            "id", "schema_version", "timestamp", "recorded_at", "source",
            "environment", "workspace_id", "project_id", "agent_id",
            "agent_token_id", "identity_level", "credential_ref",
            "injection_style", "target_domain", "target_url", "target_path",
            "method", "status_code", "duration_ms", "proxy_duration_ms",
            "redacted", "redaction_reason", "resolution_path",
            "allowlist_snapshot", "caller_role", "session_id",
            "policy_snapshot_id", "error",
        ]
        # Keyset cursor columns; (timestamp, id) is unique so pagination is stable.
        ORDER_FIELDS = ["-timestamp", "-id"]
        PAGE_SIZE = 5000
        MAX_ROWS = 100000

        qs = AuditSelector.apply_filters(
            AuditLogEntry.objects.filter(workspace_id=workspace_id).exclude(identity_level=IdentityLevel.USER),
            request.GET.dict(),
        )
        qs = await AuditSelector.apply_retention_floor(qs, workspace_id=workspace_id)

        def serialize_row(row):
            out = {}
            for f in EXPORT_FIELDS:
                val = row.get(f)
                if hasattr(val, "isoformat"):
                    val = val.isoformat()
                elif not isinstance(val, (str, int, float, bool, type(None))):
                    val = json.dumps(val, default=str)
                out[f] = val
            return out

        def generate_jsonl():
            emitted = 0
            cursor = None  # (timestamp, id) of the last emitted row
            while emitted < MAX_ROWS:
                page_qs = qs.order_by(*ORDER_FIELDS).values(*EXPORT_FIELDS)
                if cursor is not None:
                    ts, cid = cursor
                    page_qs = page_qs.filter(timestamp__lt=ts) | page_qs.filter(
                        timestamp=ts, id__lt=cid
                    )
                page = list(page_qs[:PAGE_SIZE])
                if not page:
                    break
                for row in page:
                    yield json.dumps(serialize_row(row)) + "\n"
                    emitted += 1
                    if emitted >= MAX_ROWS:
                        break
                if len(page) < PAGE_SIZE or emitted >= MAX_ROWS:
                    break
                cursor = (page[-1]["timestamp"], page[-1]["id"])

        response = StreamingHttpResponse(generate_jsonl(), content_type="application/x-ndjson")
        response["Content-Disposition"] = f'attachment; filename="audit_log_export_{workspace_id}.jsonl"'
        return response


@api_controller("/internal", tags=["Internal"])
class ResolverController:
    """
    Internal endpoints for the resolver proxy service.
    Authenticated via RESOLVER_SERVICE_KEY or user session auth.
    """

    @route.post("/agents/verify/", response={200: AgentVerifyResponseSchema, 401: ErrorResponse}, auth=None)
    async def verify_agent(self, request):
        try:
            body = json.loads(request.body) if request.body else {}
        except Exception:
            body = {}

        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        bearer_token = auth_header[7:] if auth_header.startswith("Bearer ") else None

        token_val = body.get("token") or bearer_token or ""
        token_id = body.get("token_id")

        payload = InternalAgentVerifySchema(
            token=token_val,
            token_id=token_id,
        )
        auth_caller = getattr(request, "auth", None)
        result = await AgentService.verify_agent_token(auth_caller=auth_caller, data=payload)
        return result

    @route.post("/agents/mint-successor/", response={201: DataResponse[MintSuccessorResponseDataSchema], 200: DataResponse[MintSuccessorResponseDataSchema], 401: ErrorResponse, 404: ErrorResponse}, auth=None)
    async def mint_successor(self, request):
        """Token-bound successor mint for pull-renewal (Axis A).

        Presenting a valid token authorizes minting its own successor; the
        presented secret is required, a bare token id is never sufficient.
        The raw successor is returned exactly once (absent on idempotent
        replay); the caller must persist before use."""
        try:
            body = json.loads(request.body) if request.body else {}
        except Exception:
            body = {}

        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        bearer_token = auth_header[7:] if auth_header.startswith("Bearer ") else None

        payload = MintSuccessorSchema(
            token=body.get("token") or bearer_token or "",
            token_id=body.get("token_id"),
            rotation_id=body.get("rotation_id"),
            reason=body.get("reason") or "routine",
            overlap_hours=body.get("overlap_hours"),
        )
        raw_token, result = await AgentService.mint_successor_for_token(
            raw_token=payload.token,
            rotation_id=payload.rotation_id,
            reason=payload.reason,
            overlap_hours=payload.overlap_hours,
        )
        return CustomResponse.success(
            message="Token successor minted",
            data={"token": raw_token, **result},
            status_code=200 if result["replayed"] else 201,
        )

    @route.get("/rotation/due/", response={200: DataResponse[List[DueRotationItemSchema]], 401: ErrorResponse}, auth=ResolverSignatureAuth())
    async def rotation_due(self, request, workspace_id: uuid.UUID = Query(...)):
        """Rotation-armed families past cadence (metadata only). Consumed by
        the resolver's Pro-gated sweep; arming is desired-state, the resolver
        executes only for Pro workspaces against its own Polar store (HR-M3)."""
        data = await AgentSelector.get_due_token_rotations(workspace_id=workspace_id)
        return CustomResponse.success(message="Due token rotations retrieved", data=data)

    @route.post("/rotation/family-revoke/", response={200: DataResponse[FamilyRevokeResponseDataSchema], 401: ErrorResponse}, auth=ResolverSignatureAuth())
    async def rotation_family_revoke(self, request, data: FamilyRevokeSchema):
        """Resolver-driven family revoke on corroborated reuse (HR-H6):
        zero overlap, every live member poisoned."""
        result = await AgentService.revoke_token_family(
            workspace_id=uuid.UUID(data.workspace_id),
            family_key=data.family_key,
            reason=data.reason,
        )
        return CustomResponse.success(message="Token family revoked", data=result)

    @route.get("/rotation/value-due/", response={200: DataResponse[List[DueValueRotationItemSchema]], 401: ErrorResponse}, auth=ResolverSignatureAuth())
    async def rotation_value_due(self, request, workspace_id: uuid.UUID = Query(...)):
        """Value-rotation cadences past due (key names only, never ciphertext).
        Consumed by the resolver's Pro-gated reminder sweep (HR-M3)."""
        from apps.secrets_app.selectors import SecretSelector
        data = await SecretSelector.get_due_value_rotations(workspace_id=workspace_id)
        return CustomResponse.success(message="Due value rotations retrieved", data=data)

    @route.get("/rotation/workspaces/", response={200: DataResponse[List[Dict[str, Any]]], 401: ErrorResponse}, auth=ResolverSignatureAuth())
    async def rotation_workspaces(self, request):
        """Workspaces with a due rotation, so the resolver sweep does not
        depend on a workload token having touched it since startup."""
        from asgiref.sync import sync_to_async
        from django.utils import timezone

        from apps.secrets_app.models import Secret

        from .models import AgentToken, Workspace

        def load_due_workspaces():
            # Every queryset here is synchronous. Evaluating any of them in
            # this async view raises SynchronousOnlyOperation under a real
            # ASGI request, which made the resolver sweep see a 500 even
            # though the unit tests passed through a sync test client.
            now = timezone.now()
            value_ids = list(
                Secret.objects.filter(
                    rotation_period__isnull=False, next_rotation_at__lte=now
                )
                .exclude(rotation_type="none")
                .values_list("project__workspace_id", flat=True)
                .distinct()
            )
            token_ids = list(
                AgentToken.objects.filter(
                    rotation_period__isnull=False,
                    next_rotation_at__lte=now,
                    rotation_state="active",
                    revoked_at__isnull=True,
                )
                .values_list("workspace_id", flat=True)
                .distinct()
            )
            ids = {str(i) for i in value_ids} | {str(i) for i in token_ids}
            return list(
                Workspace.objects.filter(id__in=ids).values("id", "billing_id")
            )

        rows = await sync_to_async(load_due_workspaces, thread_sensitive=True)()
        data = [{"workspace_id": str(r["id"]), "billing_id": r["billing_id"] or ""} for r in rows]
        return CustomResponse.success(message="Rotation workspaces retrieved", data=data)

    @route.post("/rotation/value-execute/", response={200: DataResponse[SecretPromoteResponseDataSchema], 400: ErrorResponse, 401: ErrorResponse, 404: ErrorResponse, 409: ErrorResponse, 422: ErrorResponse}, auth=ResolverSignatureAuth())
    async def rotation_value_execute(self, request, data: ValueExecuteSchema):
        """B2 autonomous execute (resolver-signed): stage a resolver-encrypted
        value and promote it in one atomic transaction. The resolver is a
        DEK-holder, so ciphertext-only handling preserves zero-knowledge."""
        from apps.secrets_app.rotation import SecretRotationService
        result, _ = await SecretRotationService.execute_autonomous_rotation(
            workspace_id=uuid.UUID(data.workspace_id),
            project_id=uuid.UUID(data.project_id),
            key=data.key,
            environment=data.environment,
            ciphertext=data.ciphertext,
            rotation_id=data.rotation_id,
            reason=data.reason,
        )
        return CustomResponse.success(message="Autonomous rotation executed", data=result)

    @route.get("/rotation/workspace-keys/", response={200: DataResponse[ResolverDelegationResponseDataSchema], 401: ErrorResponse}, auth=ResolverSignatureAuth())
    async def rotation_workspace_keys(self, request, workspace_id: uuid.UUID = Query(...)):
        """Active CEDK delegation for B2 DEK sync (sealed blob only). The
        resolver unseals with its own CEDK_priv; no presenting token exists
        on the unattended path."""
        data = await CloudDelegationSelector.get_resolver_delegation(workspace_id=workspace_id)
        return CustomResponse.success(message="Resolver delegation retrieved", data=data)

    @route.post("/billing/authorize/", response={200: InternalBillingAuthorizeResponse, 401: ErrorResponse}, auth=None)
    async def authorize_billing(self, request):
        """Token-bound billing authorization for the cloud resolver.

        The caller presents a credential that the server can verify — a user JWT
        (website session) or an agent token. The server returns whether that
        identity is an owner/admin of a workspace whose effective_billing_id
        matches the requested billing_id. This lets the resolver authorize billing
        operations with zero shared secret: it never trusts a bare billing_id on
        its own, it asks the control plane to bind the id to a verified identity.
        """
        try:
            body = json.loads(request.body) if request.body else {}
        except Exception:
            body = {}
        payload = InternalBillingAuthorizeRequest(**body)

        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        bearer_token = auth_header[7:] if auth_header.startswith("Bearer ") else None
        if not bearer_token:
            return 401, {"status": "error", "message": "Unauthorized: Bearer credential required"}

        user = await sync_to_async(InternalOrUserAuth().authenticate)(request, bearer_token)

        # Workload token path: authorize only the token's own workspace billing id.
        if not isinstance(user, User):
            import hashlib
            from .models import AgentToken
            from django.db.models import Q
            token_hash = hashlib.sha256(bearer_token.encode()).hexdigest()
            agent_token_auth = await AgentToken.objects.select_related(
                "registration", "registration__workspace", "registration__workspace__owner"
            ).filter(
                Q(token_hash=token_hash) | Q(id=bearer_token),
                revoked_at__isnull=True,
            ).afirst()
            if not agent_token_auth:
                return 401, {"status": "error", "message": "Unauthorized: invalid credential"}
            ws = agent_token_auth.workspace
            if str(ws.effective_billing_id) == payload.billing_id:
                return 200, {
                    "authorized": True,
                    "workspace_id": str(ws.id),
                    "role": "agent",
                }
            return 200, {"authorized": False}

        # User (JWT/session) path: owner/admin may manage a workspace's OWN
        # reserved/detached ws_bill_* id (upgrade path, before the tier flips). The
        # pooled effective id (which falls back to the OWNER's personal account for
        # free workspaces) is manageable only by that workspace's OWNER — an admin
        # must not reach the owner's personal billing via a shared free workspace.
        from .models import Membership, MembershipRole, MembershipStatus
        memberships = Membership.objects.filter(
            user=user,
            status=MembershipStatus.ACTIVE,
            role__in=[MembershipRole.OWNER, MembershipRole.ADMIN],
        ).select_related("workspace", "workspace__owner")
        async for m in memberships:
            own_billing_id = str(m.workspace.billing_id or "")
            effective_billing_id = str(m.workspace.effective_billing_id)
            if own_billing_id == payload.billing_id:
                # A workspace's own dedicated id is manageable by owner OR admin.
                return 200, {
                    "authorized": True,
                    "workspace_id": str(m.workspace_id),
                    "role": m.role,
                }
            if effective_billing_id == payload.billing_id and m.role == MembershipRole.OWNER:
                # The pooled id is the owner's personal account; only the owner.
                return 200, {
                    "authorized": True,
                    "workspace_id": str(m.workspace_id),
                    "role": m.role,
                }
        return 200, {"authorized": False}

    @route.post("/audit/logs/", response={201: dict, 401: dict, 429: dict}, auth=None)
    async def create_audit_logs(self, request):
        ip = request.META.get("HTTP_X_FORWARDED_FOR", request.META.get("REMOTE_ADDR", "unknown")).split(",")[0].strip()

        # 1. Extract and check authentication
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        token = auth_header[7:] if auth_header.startswith("Bearer ") else None

        user = None
        agent_token_auth = None

        if hasattr(request, "user") and request.user and request.user.is_authenticated:
            user = request.user
        elif token:
            user = await sync_to_async(InternalOrUserAuth().authenticate)(request, token)
            if not user:
                # Workload Token Delegation: check if Bearer token is an active AgentToken
                import hashlib
                from .models import AgentToken
                from django.db.models import Q
                token_hash = hashlib.sha256(token.encode()).hexdigest()
                agent_token_auth = await AgentToken.objects.select_related("workspace").filter(
                    Q(token_hash=token_hash) | Q(id=token),
                    revoked_at__isnull=True
                ).afirst()

        if not user and not agent_token_auth:
            if await _resolver_signature_valid(request):
                request.auth = None  # resolver channel: scope unrestricted (service-key parity)
            else:
                unauth_key = f"rl_unauth_audit_{ip}"
                unauth_count = cache.get(unauth_key, 0)
                cache.set(unauth_key, unauth_count + 1, timeout=86400)
                return 401, {"detail": "Unauthorized: valid service key or agent token required"}

        request.auth = user or agent_token_auth

        # 2. Rate limit for authenticated requests (up to 50,000 logs/day per IP)
        key = f"rl_audit_{ip}"
        count = cache.get(key, 0)
        if count >= 50000:
            return 429, {"detail": "Rate limit exceeded"}
        cache.set(key, count + 1, timeout=86400)

        body = json.loads(request.body)
        entries = body if isinstance(body, list) else [body]

        # Bind every entry to a workspace the caller may write. Agent-token
        # callers are scoped to their own workspace; user-JWT/session callers to
        # their active memberships; only an operator-configured RESOLVER_SERVICE_KEY
        # is unrestricted. Foreign entries are refused loudly, never persisted.
        scope = await _ingest_workspace_scope(user=user, agent_token_auth=agent_token_auth)
        if scope is not None:
            before = len(entries)
            entries = [e for e in entries if str(e.get("workspace_id")) in scope]
            dropped = before - len(entries)
            if dropped:
                logger.warning(
                    f"AUDIT_INGEST_SCOPE: dropped {dropped}/{before} audit entries from caller "
                    f"outside its workspace scope (workspaces: {sorted(scope)})"
                )

        created_count, ids = await AgentService.ingest_audit_logs(entries=entries)
        return 201, {"created_count": created_count, "ids": ids}

    @route.post("/forensic/logs/", response={201: dict, 401: dict, 429: dict}, auth=None)
    async def create_forensic_logs(self, request):
        ip = request.META.get("HTTP_X_FORWARDED_FOR", request.META.get("REMOTE_ADDR", "unknown")).split(",")[0].strip()

        # 1. Extract and check authentication
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        token = auth_header[7:] if auth_header.startswith("Bearer ") else None

        user = None
        agent_token_auth = None

        if hasattr(request, "user") and request.user and request.user.is_authenticated:
            user = request.user
        elif token:
            user = await sync_to_async(InternalOrUserAuth().authenticate)(request, token)
            if not user:
                import hashlib
                from .models import AgentToken
                from django.db.models import Q
                token_hash = hashlib.sha256(token.encode()).hexdigest()
                agent_token_auth = await AgentToken.objects.select_related("workspace").filter(
                    Q(token_hash=token_hash) | Q(id=token),
                    revoked_at__isnull=True
                ).afirst()

        if not user and not agent_token_auth:
            if await _resolver_signature_valid(request):
                request.auth = None  # resolver channel: scope unrestricted (service-key parity)
            else:
                unauth_key = f"rl_unauth_forensic_{ip}"
                unauth_count = cache.get(unauth_key, 0)
                cache.set(unauth_key, unauth_count + 1, timeout=86400)
                return 401, {"detail": "Unauthorized: valid service key or agent token required"}

        request.auth = user or agent_token_auth

        # 2. Rate limit for authenticated requests (up to 50,000 logs/day per IP)
        key = f"rl_forensic_{ip}"
        count = cache.get(key, 0)
        if count >= 50000:
            return 429, {"detail": "Rate limit exceeded"}
        cache.set(key, count + 1, timeout=86400)

        body = json.loads(request.body)
        entries = body if isinstance(body, list) else [body]

        # Bind every entry to a workspace the caller may write (see audit ingest).
        scope = await _ingest_workspace_scope(user=user, agent_token_auth=agent_token_auth)
        if scope is not None:
            before = len(entries)
            entries = [e for e in entries if str(e.get("workspace_id")) in scope]
            dropped = before - len(entries)
            if dropped:
                logger.warning(
                    f"FORENSIC_INGEST_SCOPE: dropped {dropped}/{before} forensic entries from caller "
                    f"outside its workspace scope (workspaces: {sorted(scope)})"
                )

        created_count, ids = await ForensicLogService.ingest_forensic_logs(entries=entries)
        return 201, {"created_count": created_count, "ids": ids}

    @route.get("/workspaces/{workspace_id}/sync/", response={200: dict, 401: ErrorResponse, 404: ErrorResponse}, auth=None)
    async def sync_workspace(self, request, workspace_id: uuid.UUID):
        """Control-plane → resolver workspace state sync (spec 14).

        Token-bound, zero shared secret: the resolver presents an active agent
        token (Bearer agt_...) belonging to the workspace it wants to sync. The
        payload carries the active CEDK delegation (so the resolver knows which
        private key unseals the DEK), the allowlist, and every secret as its
        Fernet-unwrapped DEK-ciphertext. The server never sees plaintext — the
        value stays AES-GCM-encrypted under the workspace DEK for the resolver to
        decrypt. `version` lets the resolver short-circuit an unchanged poll.
        """
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        token = auth_header[7:] if auth_header.startswith("Bearer ") else None

        # A user JWT / service key may also sync (operator tooling).
        user = await sync_to_async(InternalOrUserAuth().authenticate)(request, token) if token else None

        from .models import Membership, MembershipStatus
        authorized = False
        if isinstance(user, User):
            authorized = await Membership.objects.filter(
                user=user, workspace_id=workspace_id, status=MembershipStatus.ACTIVE
            ).aexists()
        elif token:
            import hashlib
            from .models import AgentToken
            from django.db.models import Q
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            agent_token_auth = await AgentToken.objects.filter(
                Q(token_hash=token_hash) | Q(id=token),
                workspace_id=workspace_id,
                revoked_at__isnull=True,
            ).afirst()
            authorized = agent_token_auth is not None

        if not authorized:
            return 401, {"status": "error", "message": "Unauthorized: valid workspace credential required"}

        requested_version = request.GET.get("version")
        payload = await CloudSyncSelector.build_sync_payload(workspace_id=workspace_id)

        # Cheap short-circuit: if the caller already has this version, tell it.
        if requested_version and payload.get("version") == requested_version:
            return 200, {"workspace_id": str(workspace_id), "version": payload["version"], "unchanged": True}

        return 200, payload


@api_controller("/workloads", tags=["Workloads"])
class WorkloadController:
    """
    Headless container and production workload secret injection endpoint.
    """

    @route.post("/env/", response={200: DataResponse[dict], 401: ErrorResponse}, auth=None)
    async def get_workload_env(self, request):
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        token = auth_header[7:] if auth_header.startswith("Bearer ") else None
        if not token:
            return 401, {"detail": "Missing Authorization: Bearer <agent_token>"}

        body = json.loads(request.body) if request.body else {}
        env_override = body.get("env")

        data = await WorkloadService.deliver_env_secrets(raw_token=token, env_override=env_override)
        return CustomResponse.success(message="Environment secrets resolved successfully", data=data)


@api_controller("/workspaces/{workspace_id}/delegation", tags=["Delegation"], auth=JWTAuth())
class DelegationController:
    """
    Cloud Environment Delegation Key (CEDK) management controllers.
    """

    @route.get("/", response={200: DataResponse[dict], 404: ErrorResponse})
    async def get_delegation(self, request, workspace_id: uuid.UUID):
        data = await CloudDelegationSelector.get_delegation_info(user=request.auth, workspace_id=workspace_id)
        return CustomResponse.success(message="Delegation info retrieved", data=data)

    @route.post("/", response={200: DataResponse[dict], 403: ErrorResponse})
    async def save_delegation(self, request, workspace_id: uuid.UUID):
        body = json.loads(request.body)
        data = await CloudDelegationService.save_delegation(
            user=request.auth,
            workspace_id=workspace_id,
            resolver_name=body.get("resolver_name", "default"),
            public_key=body["public_key"],
            sealed_workspace_key=body["sealed_workspace_key"],
        )
        return CustomResponse.success(message="Delegation saved successfully", data=data)

    @route.delete("/", response={200: SuccessResponse, 403: ErrorResponse})
    async def revoke_delegation(self, request, workspace_id: uuid.UUID):
        await CloudDelegationService.revoke_delegation(user=request.auth, workspace_id=workspace_id)
        return CustomResponse.success(message="Delegation revoked successfully")


@api_controller("/forensic", tags=["Forensic"], auth=JWTAuth())
class ForensicController:
    """
    Forensic log querying and cryptographic session replay controllers (Tier 3).
    """

    @route.get("/logs/{log_id}/replay/", response={200: DataResponse[ForensicDecisionReplaySchema], 403: ErrorResponse, 404: ErrorResponse})
    async def replay_log(self, request, log_id: str):
        data = await ForensicLogSelector.get_replay(log_id=log_id, user=request.auth)
        return CustomResponse.success(message="Forensic decision replay retrieved successfully", data=data)


@api_controller("/invites", tags=["Invites"], auth=JWTAuth())
class InviteController:
    """Acceptance side of a workspace invitation.

    The invite email links here. Nothing is granted until the invited address
    accepts; an unaccepted invitation never appears in anyone's workspace list.
    """

    @route.get("/awaiting-key/", response={200: DataResponse[List[AwaitingKeyInviteSchema]]})
    async def list_awaiting_key(self, request):
        """Accepted invitations whose workspace key this caller must seal."""
        data = await invites.awaiting_key_for(user=request.auth)
        return CustomResponse.success(message="Invitations awaiting a key", data=data)

    @route.get("/pending/", response={200: DataResponse[List[PendingInviteSchema]]})
    async def list_pending(self, request):
        data = await invites.pending_for(user=request.auth)
        return CustomResponse.success(message="Pending invitations retrieved", data=data)

    @route.post("/accept/", response={200: DataResponse[InviteAcceptResultSchema], 400: ErrorResponse, 401: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 429: ErrorResponse})
    async def accept_invite(self, request, data: InviteAcceptSchema):
        workspace_id = uuid.UUID(data.workspace_id) if data.workspace_id else None
        result = await invites.accept(
            user=request.auth,
            token=data.token,
            code=data.code,
            workspace_id=workspace_id,
        )
        return CustomResponse.success(message="Invitation accepted", data=result)

    @route.get("/preview/", auth=None, response={200: DataResponse[InvitePreviewSchema], 404: ErrorResponse})
    async def preview_invite(self, request, token: str):
        data = await invites.preview(token=token)
        return CustomResponse.success(message="Invitation retrieved", data=data)

