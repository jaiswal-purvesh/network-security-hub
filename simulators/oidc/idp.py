"""Development identity provider. NOT FOR PRODUCTION: anyone can sign in as anyone.

It speaks real OpenID Connect (discovery, authorization code, PKCE, signed RS256 tokens), so the
Hub runs the same sign-in code locally as it does with Entra ID. The Hub refuses to start in
production mode with this provider.
"""

import base64
import hashlib
import html
import json
import os
import secrets
import time
from typing import Annotated
from urllib.parse import urlencode

from fastapi import FastAPI, Form, HTTPException, Query
from fastapi.responses import HTMLResponse, RedirectResponse
from joserfc import jwt
from joserfc.jwk import RSAKey

ISSUER = os.environ.get("IDP_ISSUER", "http://localhost:19000")  # what the browser uses
INTERNAL = os.environ.get("IDP_INTERNAL_URL", ISSUER)  # what the API container uses
CLIENT_ID = os.environ.get("IDP_CLIENT_ID", "nsh-dev")
CLIENT_SECRET = os.environ.get("IDP_CLIENT_SECRET", "nsh-dev-secret")
REDIRECT_URI = os.environ.get("IDP_REDIRECT_URI", "http://localhost:18080/api/v1/auth/callback")

USERS = {
    "platform-admin": ("Asha Platform", ["dev-group-platform-admin"]),
    "platform-admin-2": ("Vikram Platform", ["dev-group-platform-admin"]),
    "firewall-engineer": ("Farid Engineer", ["dev-group-firewall-engineer"]),
    "change-approver": ("Chitra Approver", ["dev-group-change-approver"]),
    "security-analyst": ("Sanjay Analyst", ["dev-group-security-analyst"]),
    "auditor": ("Anita Auditor", ["dev-group-auditor"]),
    # Member of a second group, for access by device group.
    "branch-engineer": ("Bruno Branch", ["dev-group-firewall-engineer", "dev-group-branch-team"]),
    # One person for each approval stage of a change, and an application owner.
    "security-approver": ("Ishita Security", ["dev-group-change-approver", "dev-group-security-team"]),
    "network-approver": ("Nikhil Network", ["dev-group-change-approver", "dev-group-network-team"]),
    "change-manager": ("Meera Change", ["dev-group-change-approver", "dev-group-change-team"]),
    "firewall-engineer-2": ("Esha Engineer", ["dev-group-firewall-engineer"]),
    "app-owner": ("Omkar Owner", ["dev-group-viewer"]),
    "viewer": ("Vera Viewer", ["dev-group-viewer"]),
    "no-role": ("Nadia No-Role", []),
}

KEY = RSAKey.generate_key(2048, {"kid": secrets.token_hex(8), "use": "sig", "alg": "RS256"}, private=True)
CODES: dict[str, dict[str, object]] = {}

app = FastAPI(title="Development identity provider", docs_url=None, redoc_url=None)


@app.get("/.well-known/openid-configuration")
def discovery() -> dict[str, object]:
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/authorize",
        "end_session_endpoint": f"{ISSUER}/logout",
        "token_endpoint": f"{INTERNAL}/token",
        "jwks_uri": f"{INTERNAL}/jwks",
        "response_types_supported": ["code"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }


@app.get("/jwks")
def jwks() -> dict[str, object]:
    return {"keys": [KEY.as_dict(private=False)]}


@app.get("/authorize", response_class=HTMLResponse)
def authorize(
    client_id: str,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_challenge: str,
    code_challenge_method: Annotated[str, Query(pattern="^S256$")],
    claims: str = "",
    login_hint: str = "",
) -> str:
    if client_id != CLIENT_ID or redirect_uri != REDIRECT_URI:
        raise HTTPException(400, f"Unknown client or redirect address. Expected {REDIRECT_URI}")
    # A request for an authentication context is what Entra answers with a fresh multi-factor check.
    acrs = json.loads(claims)["id_token"]["acrs"]["value"] if claims else ""
    hidden = "".join(
        f'<input type="hidden" name="{k}" value="{html.escape(v, quote=True)}">'
        for k, v in {"state": state, "nonce": nonce, "code_challenge": code_challenge, "acrs": acrs}.items()
    )
    buttons = "".join(
        f'<button name="user" value="{u}"><b>{html.escape(name)}</b><span>{u}</span></button>'
        for u, (name, _) in sorted(USERS.items(), key=lambda x: f"{x[0]}@dev.example" != login_hint)
    )
    heading = "Confirm who you are" if acrs else "Choose a test user"
    what = "Clicking your own name stands for a new sign-in with the second factor." if acrs else ""
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>Development sign-in</title>
<meta name="viewport" content="width=device-width"><style>
body{{font:15px/1.5 system-ui,sans-serif;max-width:26rem;margin:8vh auto;padding:0 1rem;color:#1b2a30}}
p.warn{{background:#fdf1d7;border:1px solid #e3c47a;padding:.6rem .8rem;border-radius:6px}}
button{{display:flex;justify-content:space-between;gap:1rem;width:100%;padding:.65rem .8rem;margin:.4rem 0;
border:1px solid #c9d3d6;border-radius:6px;background:#fff;font:inherit;cursor:pointer}}
button:hover{{border-color:#0d5c69}} span{{color:#5b6c72}}</style>
<h1 style="font-size:1.35rem">{heading}</h1>
<p class="warn">Development identity provider. It asks for no password and must never be used with real data. {what}</p>
<form method="post" action="/authorize">{hidden}{buttons}</form></html>"""


@app.post("/authorize")
def choose(
    user: Annotated[str, Form()],
    state: Annotated[str, Form()],
    nonce: Annotated[str, Form()],
    code_challenge: Annotated[str, Form()],
    acrs: Annotated[str, Form()] = "",
) -> RedirectResponse:
    if user not in USERS:
        raise HTTPException(400, "Unknown user")
    code = secrets.token_urlsafe(24)
    CODES[code] = {
        "user": user, "nonce": nonce, "challenge": code_challenge, "acrs": acrs, "expires": time.time() + 120,
    }  # fmt: skip
    return RedirectResponse(f"{REDIRECT_URI}?{urlencode({'code': code, 'state': state})}", status_code=303)


@app.post("/token")
def token(
    code: Annotated[str, Form()],
    client_id: Annotated[str, Form()],
    client_secret: Annotated[str, Form()],
    redirect_uri: Annotated[str, Form()],
    code_verifier: Annotated[str, Form()],
    grant_type: Annotated[str, Form()],
) -> dict[str, object]:
    grant = CODES.pop(code, None)  # single use
    challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).rstrip(b"=").decode()
    if (
        grant is None
        or float(str(grant["expires"])) < time.time()
        or grant["challenge"] != challenge
        or grant_type != "authorization_code"
        or client_id != CLIENT_ID
        or client_secret != CLIENT_SECRET
        or redirect_uri != REDIRECT_URI
    ):
        raise HTTPException(400, "invalid_grant")
    user = str(grant["user"])
    name, groups = USERS[user]
    proof: dict[str, object] = {"acrs": [grant["acrs"]], "auth_time": int(time.time())} if grant["acrs"] else {}
    signed = sign(user, name, groups, str(grant["nonce"]), **proof)
    return {"token_type": "Bearer", "expires_in": 300, "id_token": signed}


def sign(user: str, name: str, groups: list[str], nonce: str, **overrides: object) -> str:
    now = int(time.time())
    claims: dict[str, object] = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "nonce": nonce,
        "sub": user,
        "oid": user,
        "tid": "dev",
        "name": name,
        "preferred_username": f"{user}@dev.example",
        "groups": groups,
    } | overrides
    return jwt.encode({"alg": "RS256", "kid": KEY.kid}, claims, KEY)


@app.get("/logout")
def logout(post_logout_redirect_uri: str) -> RedirectResponse:
    allowed = REDIRECT_URI.removesuffix("/api/v1/auth/callback")
    if not post_logout_redirect_uri.startswith(f"{allowed}/"):
        raise HTTPException(400, "Unknown address")
    return RedirectResponse(post_logout_redirect_uri, status_code=303)
