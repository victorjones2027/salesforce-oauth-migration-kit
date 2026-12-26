"""Salesforce OAuth 2.0 Client Credentials Flow starter (Python stdlib only).

Drop-in replacement for legacy simple_salesforce(username, password, security_token)
or grant_type=password scripts. Requires your org's My Domain URL.
"""

from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request


def request_client_credentials_token(
    my_domain_url: str,
    client_id: str,
    client_secret: str,
) -> dict:
    base_url = my_domain_url.rstrip("/")
    if base_url.endswith(("login.salesforce.com", "test.salesforce.com")):
        raise ValueError(
            "Client Credentials Flow requires your My Domain URL "
            "(https://<domain>.my.salesforce.com), not login/test.salesforce.com."
        )

    endpoint = f"{base_url}/services/oauth2/token"
    payload = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    token = request_client_credentials_token(
        my_domain_url=os.environ["SF_MY_DOMAIN_URL"],
        client_id=os.environ["SF_CLIENT_ID"],
        client_secret=os.environ["SF_CLIENT_SECRET"],
    )
    print(f"Authenticated: instance_url={token['instance_url']} token_type={token.get('token_type')}")

    # Optional: pass directly into simple_salesforce (bypasses retired SOAP login()):
    # from simple_salesforce import Salesforce
    # sf = Salesforce(instance_url=token["instance_url"], session_id=token["access_token"], sf_version="65.0")
