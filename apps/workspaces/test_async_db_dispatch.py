import ast
import asyncio
import threading
from pathlib import Path
from unittest.mock import patch

from asgiref.sync import ThreadSensitiveContext, sync_to_async
from django.test import SimpleTestCase

from apps.workspaces import billing_source

REPO_ROOT = Path(__file__).resolve().parents[2]

PURE_HTTP_NON_THREAD_SENSITIVE = {
    ("apps/accounts/email_challenges.py", "brevo_send"),
    ("apps/workspaces/invites.py", "brevo_send"),
    ("apps/workspaces/billing_source.py", "_fetch_subscription"),
    ("apps/workspaces/services.py", "_do"),
}


def _target_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ast.unparse(node)


def _is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _non_thread_sensitive_calls():
    sites = set()
    for path in (REPO_ROOT / "apps").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        relative = path.relative_to(REPO_ROOT).as_posix()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "sync_to_async":
                if any(kw.arg == "thread_sensitive" and _is_false(kw.value) for kw in node.keywords):
                    target = node.args[0] if node.args else None
                    if target is not None:
                        sites.add((relative, _target_name(target)))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name) and dec.func.id == "sync_to_async":
                        if any(kw.arg == "thread_sensitive" and _is_false(kw.value) for kw in dec.keywords):
                            sites.add((relative, node.name))
    return sites


class AsyncDatabaseDispatchTests(SimpleTestCase):
    def test_bearer_for_user_runs_on_thread_sensitive_executor(self):
        async def scenario():
            async with ThreadSensitiveContext():
                expected = await sync_to_async(threading.get_ident)()
                observed = []

                def fake_mint(user):
                    observed.append(threading.get_ident())
                    return "token"

                with patch.object(billing_source, "_mint_bearer", fake_mint):
                    token = await billing_source.bearer_for_user(object())
                self.assertEqual(token, "token")
                return expected, observed

        expected, observed = asyncio.run(scenario())
        self.assertEqual(observed, [expected])

    def test_only_pure_http_runs_off_thread_sensitive_executor(self):
        sites = _non_thread_sensitive_calls()
        unexpected = sites - PURE_HTTP_NON_THREAD_SENSITIVE
        self.assertEqual(
            unexpected,
            set(),
            "ORM work on thread_sensitive=False workers outlives CONN_MAX_AGE because "
            "close_old_connections only runs on the thread-sensitive executor; "
            "keep DB work thread-sensitive and list only reviewed pure-HTTP calls here",
        )
        self.assertEqual(sites, PURE_HTTP_NON_THREAD_SENSITIVE)
