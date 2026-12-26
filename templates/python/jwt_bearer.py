"""Salesforce OAuth 2.0 JWT Bearer Flow starter (Python).

Requires PyJWT + cryptography for RS256 signing:
    pip install "PyJWT[crypto]"

Alternatively, if you want zero third-party Python packages, you can sign the RS256
assertion by shelling out to `openssl dgst -sha256 -sign jwt-signing-pkcs8.key`.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from pathlib import Path

try:
    import jwt  # type: ignore[import-not-found]
except ImportError as exc:
    raise SystemExit(
        'PyJWT with cryptography is required: install via `pip install "PyJWT[crypto]"` '
        "(or sign via openssl dgst -sha256 -sign)."
    ) from exc


def request_jwt_bearer_token(
    login_url: str,
    client_id: str,
    username: str,
    private_key_pem: str,
    expires_in_seconds: int = 180,
) -> dict:
    base_url = login_url.rstrip("/")
    now = int(time.time())
    assertion = jwt.encode(
        {
            "iss": client_id,
            "sub": username,
            "aud": base_url,
            "exp": now + min(expires_in_seconds, 180),
        },
        private_key_pem,
        algorithm="RS256",
    )

    payload = urllib.parse.urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{base_url}/services/oauth2/token",
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    private_key = os.environ.get("SF_PRIVATE_KEY")
    if private_key:
        private_key = private_key.replace("\\n", "\n")
    else:
        private_key = Path(os.environ["SF_PRIVATE_KEY_PATH"]).read_text(encoding="utf-8")

    token = request_jwt_bearer_token(
        login_url=os.environ.get("SF_LOGIN_URL", "https://login.salesforce.com"),
        client_id=os.environ["SF_CLIENT_ID"],
        username=os.environ["SF_USERNAME"],
        private_key_pem=private_key,
    )
    print(f"Authenticated: instance_url={token['instance_url']} token_type={token.get('token_type')}")

    # Optional: pass directly into simple_salesforce (bypasses retired SOAP login()):
    # from simple_salesforce import Salesforce
    # sf = Salesforce(instance_url=token["instance_url"], session_id=token["access_token"], sf_version="65.0")
