import uuid
from typing import Any, Dict

from ninja_extra import api_controller, route

from apps.accounts.auth import JWTAuth
from apps.common.response import CustomResponse
from apps.common.schemas import DataResponse, ErrorResponse

from .billing_source import plan_is_pro
from .selectors import WorkspaceSelector


@api_controller("/workspaces", tags=["Workspaces"], auth=JWTAuth())
class WorkspaceBillingQuotaController:
    @route.get(
        "/{workspace_id}/billing/quota/",
        response={200: DataResponse[Dict[str, Any]], 404: ErrorResponse},
    )
    async def get_billing_quota(self, request, workspace_id: uuid.UUID):
        """Report the workspace's quota and usage to any active member.

        Read-only and aggregate-only: the resolver's billing store stays the
        source of truth, and mutations still go through the resolver with the
        member's own credential.
        """
        membership = await WorkspaceSelector.get_membership(
            user=request.auth, workspace_id=workspace_id
        )
        workspace = membership.workspace
        payload = await WorkspaceSelector.resolve_quota_subscription(
            workspace=workspace
        )

        if payload:
            tier = "pro" if plan_is_pro(payload) else "free"
            subscription = {
                "plan": str(payload.get("plan") or "free"),
                "status": str(payload.get("status") or ""),
                "monthly_quota": int(payload.get("monthly_quota") or 0),
                "monthly_used": int(payload.get("monthly_used") or 0),
                "overage_used": int(payload.get("overage_used") or 0),
                "overage_cap": int(payload.get("overage_cap") or 0),
                "percentage_used": float(payload.get("percentage_used") or 0.0),
                "current_period_start": payload.get("current_period_start"),
                "current_period_end": payload.get("current_period_end"),
            }
        else:
            tier = getattr(workspace, "tier", "free")
            subscription = None

        return CustomResponse.success(
            message="Billing quota retrieved successfully",
            data={"tier": tier, "subscription": subscription},
        )
