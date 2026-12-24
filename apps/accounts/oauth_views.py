"""
Plain-Django views for OAuth 2.1 Authorization Code + PKCE (agent login).

Mounted at SITE ROOT (not under /api/): the MCP bridge trims `/api` from
the control-plane base before discovery, so these live at
`/.well-known/oauth-authorization-server`, `/oauth/authorize`, `/oauth/token`.

The browser journey lives entirely on the dashboard host
(cloud.agentsecrets.tech): /oauth/authorize validates the request and hands
off a browser-bound transaction; the website renders its own sign-in (OPAQUE,
social, recovery key) and consent screens in the site's design system, then
POSTs the user's short-lived JWT to /oauth/handoff with an explicit approve or
deny action. This host only issues the PKCE authorization code or error and
redirects to the validated loopback callback. Tokens never travel in URLs.
"""

from __future__ import annotations

import json
import logging
import secrets
import uuid
from datetime import timedelta
from urllib.parse import urlencode, urlsplit

from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.exceptions import AuthenticationFailed, InvalidToken, TokenError

from apps.common.exceptions import AuthenticationError
from . import oauth as oauth_svc
from .models import OAuthBrowserHandoff, User

logger = logging.getLogger("apps.accounts")

CLIENT_DISPLAY_NAMES = {
    "agentsecrets-mcp": "AgentSecrets MCP Bridge",
}

HANDOFF_COOKIE = "__Host-as-oauth-browser"
HANDOFF_TTL = 600


def _issuer_base(request: HttpRequest) -> str:
    override = (getattr(settings, "OAUTH_ISSUER_BASE_URL", "") or "").strip().rstrip("/")
    if override:
        return override
    return request.build_absolute_uri("/").rstrip("/")


def _read_params(request: HttpRequest) -> dict[str, str]:
    src = request.POST if request.method == "POST" else request.GET
    return {
        "response_type": (src.get("response_type") or "").strip(),
        "client_id": (src.get("client_id") or "").strip(),
        "redirect_uri": (src.get("redirect_uri") or "").strip(),
        "scope": (src.get("scope") or "").strip(),
        "state": (src.get("state") or "").strip(),
        "code_challenge": (src.get("code_challenge") or "").strip(),
        "code_challenge_method": (src.get("code_challenge_method") or "S256").strip(),
    }


def _validate_authorize_params(params: dict[str, str]) -> str | None:
    """Return an error message, or None when the request is well-formed."""
    if params["response_type"] != "code":
        return "Unsupported response_type (only 'code' is supported)."
    if params["client_id"] not in oauth_svc.OAUTH_PUBLIC_CLIENTS:
        return "Unknown client_id."
    if not oauth_svc.is_loopback_callback(params["redirect_uri"]):
        return (
            "Invalid redirect_uri. Only loopback callbacks "
            "(http://127.0.0.1[:port]/callback or http://localhost[:port]/callback) "
            "are accepted for this client."
        )
    if not params["code_challenge"]:
        return "Missing code_challenge (PKCE S256 is required)."
    if params["code_challenge_method"] != "S256":
        return "Only code_challenge_method=S256 is supported."
    if len(params["code_challenge"]) > 128:
        return "Malformed code_challenge."
    return None


def _redirect_with(params: dict[str, str], extra: dict[str, str]):
    sep = "&" if "?" in params["redirect_uri"] else "?"
    query = dict(extra)
    if params["state"]:
        query["state"] = params["state"]
    response = redirect(params["redirect_uri"] + sep + urlencode(query))
    response.status_code = 303
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "no-referrer"
    return response


def _website_authorize_url(browser: str, params: dict[str, str]) -> str:
    pending = OAuthBrowserHandoff.objects.create(
        browser_hash=oauth_svc.hash_code(browser),
        params=params,
        expires_at=timezone.now() + timedelta(seconds=HANDOFF_TTL),
    )
    client = CLIENT_DISPLAY_NAMES.get(params["client_id"], params["client_id"])
    return settings.OAUTH_WEB_LOGIN_URL + "?" + urlencode({"oauth": str(pending.pk), "client": client})


@require_GET
@never_cache
def oauth_authorize(request: HttpRequest) -> HttpResponse:
    params = _read_params(request)
    problem = _validate_authorize_params(params)
    if problem:
        # redirect_uri itself is untrusted here: never redirect to it.
        return JsonResponse({"error": "invalid_request", "error_description": problem}, status=400)
    browser = request.COOKIES.get(HANDOFF_COOKIE) or secrets.token_urlsafe(32)
    response = redirect(_website_authorize_url(browser, params))
    response.set_cookie(
        HANDOFF_COOKIE, browser, max_age=HANDOFF_TTL,
        secure=True, httponly=True, samesite="None", path="/",
    )
    response["Referrer-Policy"] = "no-referrer"
    return response


@csrf_exempt
@require_POST
@never_cache
@sensitive_post_parameters("assertion")
@sensitive_variables("token", "browser")
def oauth_handoff(request: HttpRequest) -> HttpResponse:
    origin = urlsplit(settings.OAUTH_WEB_LOGIN_URL)
    if request.headers.get("Origin") != f"{origin.scheme}://{origin.netloc}":
        return JsonResponse({"error": "invalid_origin"}, status=403)
    try:
        handoff_id = uuid.UUID(request.POST.get("handoff", ""))
    except ValueError:
        return JsonResponse({"error": "invalid_handoff"}, status=400)
    action = (request.POST.get("action") or "continue").strip()
    if action not in {"approve", "deny", "continue"}:
        return JsonResponse({"error": "invalid_action"}, status=400)
    browser = request.COOKIES.get(HANDOFF_COOKIE, "")
    pending = OAuthBrowserHandoff.objects.filter(
        pk=handoff_id, browser_hash=oauth_svc.hash_code(browser),
        used_at__isnull=True, expires_at__gt=timezone.now(),
    ).first()
    if not browser or pending is None:
        return JsonResponse(
            {"error": "invalid_handoff", "error_description": "Login expired or belongs to another browser. Start again from your agent."},
            status=400,
        )
    auth = JWTAuthentication()
    try:
        token = auth.get_validated_token(request.POST.get("assertion", ""))
        if token.get("recovery"):
            return JsonResponse(
                {"error": "forbidden", "error_description": "Finish account recovery and sign in again before authorizing an agent."},
                status=403,
            )
        user = auth.get_user(token)
    except (InvalidToken, TokenError, AuthenticationFailed):
        return JsonResponse({"error": "invalid_assertion"}, status=401)
    if not isinstance(user, User) or not user.is_active:
        return JsonResponse({"error": "inactive_user"}, status=401)
    params = pending.params
    problem = _validate_authorize_params(params)
    if problem:
        return JsonResponse({"error": "invalid_request", "error_description": problem}, status=400)
    claimed = OAuthBrowserHandoff.objects.filter(
        pk=pending.pk, used_at__isnull=True, expires_at__gt=timezone.now(),
    ).update(used_at=timezone.now())
    if claimed != 1:
        return JsonResponse({"error": "handoff_already_used"}, status=400)

    if action == "deny":
        return _redirect_with(params, {"error": "access_denied"})
    if action == "approve":
        code = oauth_svc.issue_code(
            user=user,
            client_id=params["client_id"],
            redirect_uri=params["redirect_uri"],
            scope=oauth_svc.normalize_scope(params["scope"]),
            code_challenge=params["code_challenge"],
            code_challenge_method=params["code_challenge_method"],
        )
        return _redirect_with(params, {"code": code})
    # Legacy /login?oauth= handoff: continue to the website's own consent screen.
    response = redirect(_website_authorize_url(browser, params), permanent=False)
    response.status_code = 303
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "no-referrer"
    return response


@require_GET
def oauth_discovery(request: HttpRequest) -> JsonResponse:
    return JsonResponse(oauth_svc.build_discovery(base_url=_issuer_base(request)))


@csrf_exempt
@require_POST
def oauth_token(request: HttpRequest) -> JsonResponse:
    try:
        payload = json.loads(request.body.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        content_type = request.content_type or ""
        if content_type.startswith("application/x-www-form-urlencoded"):
            payload = dict(request.POST)
        else:
            return JsonResponse({"error": "invalid_request"}, status=400)

    grant_type = (payload.get("grant_type") or "").strip()
    client_id = (payload.get("client_id") or "").strip()

    if grant_type == "authorization_code":
        if client_id not in oauth_svc.OAUTH_PUBLIC_CLIENTS:
            return _token_error("invalid_client")
        try:
            user, scope = oauth_svc.redeem_code(
                raw_code=(payload.get("code") or "").strip(),
                client_id=client_id,
                redirect_uri=(payload.get("redirect_uri") or "").strip(),
                code_verifier=(payload.get("code_verifier") or "").strip(),
            )
            bundle = oauth_svc.mint_token_bundle(user=user)
        except AuthenticationError:
            return _token_error("invalid_grant")
        bundle["scope"] = scope
        return _token_json(bundle)

    if grant_type == "refresh_token":
        try:
            bundle = oauth_svc.rotate_refresh(
                refresh_token_str=(payload.get("refresh_token") or "").strip()
            )
        except AuthenticationError:
            return _token_error("invalid_grant")
        return _token_json(bundle)

    return _token_error("unsupported_grant_type")


def _token_error(code: str, status: int = 401) -> JsonResponse:
    resp = JsonResponse({"error": code}, status=status)
    resp["Cache-Control"] = "no-store, no-cache, must-revalidate"
    return resp


def _token_json(bundle: dict) -> JsonResponse:
    resp = JsonResponse(bundle)
    resp["Cache-Control"] = "no-store, no-cache, must-revalidate"
    return resp
