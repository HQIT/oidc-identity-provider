"""Identity-owned login and logout view. Uses the inherited Vue login design."""

import json
import os
import secrets
from pathlib import Path
from fastapi.responses import HTMLResponse
from ..configuration import SECURE, CSRF_COOKIE
from ..infrastructure.cryptography import digest

UI_ROOT = Path(os.environ.get("IDP_UI_DIR", str(Path(__file__).resolve().parents[3] / "ui/dist")))


def login_cookie(fields, csrf):
    # Bind each form to its own authorization request, even within one client.
    keys = ("client_id", "redirect_uri", "state", "nonce", "code_challenge", "scope", "prompt")
    key = json.dumps([csrf, *(fields.get(k, "") for k in keys)])
    return CSRF_COOKIE + "_" + digest(key)[:32]


def page(fields, mode="login", error="", status=200, details=None):
    csrf = secrets.token_urlsafe(32)
    context = json.dumps(
        {
            "fields": dict(fields),
            "csrf": csrf,
            "mode": mode,
            "error": error,
            "details": details or {},
            "cancelUrl": fields.get("post_logout_redirect_uri", "") if mode == "logout" else "",
        },
        ensure_ascii=True,
    ).replace("<", "\\u003c")
    template = (UI_ROOT / "index.html").read_text()
    response = HTMLResponse(
        template.replace(
            "<!--IDENTITY_CONTEXT-->",
            '<script type="application/json" id="identity-context">' + context + "</script>",
        ),
        status_code=status,
    )
    response.headers["Cache-Control"] = "no-store"
    cookie = login_cookie(fields, csrf) if mode == "login" else CSRF_COOKIE
    response.set_cookie(
        cookie, csrf, path="/login" if mode == "login" else "/", httponly=True, secure=SECURE, samesite="lax", max_age=300
    )
    return response
