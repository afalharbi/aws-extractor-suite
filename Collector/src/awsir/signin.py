"""Browser authorization with a process-local credential lifetime."""

import time
import webbrowser
import re
import boto3
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError
from .auth import AuthError, pages


def signin(start_url, region, account, role):
    if not re.fullmatch(
        r"https://[a-zA-Z0-9-]+\.awsapps\.com/start/?", start_url
    ) or not re.fullmatch(r"\d{12}", account):
        raise ValueError("Invalid IAM Identity Center portal or account")
    session = boto3.Session(region_name=region)
    if region not in session.get_available_regions("sso-oidc"):
        raise ValueError("Unknown SSO region")
    cfg = Config(signature_version=UNSIGNED, ignore_configured_endpoint_urls=True)
    oidc = session.client("sso-oidc", config=cfg)
    registered = oidc.register_client(
        clientName="AWSIR", clientType="public", scopes=["sso:account:access"]
    )
    client = {k: registered[k] for k in ("clientId", "clientSecret")}
    flow = oidc.start_device_authorization(**client, startUrl=start_url)
    if not flow["verificationUriComplete"].startswith(
        "https://"
    ) or not webbrowser.open(flow["verificationUriComplete"]):
        raise AuthError()
    wait = flow.get("interval", 5)
    limit = time.monotonic() + flow["expiresIn"]
    while time.monotonic() < limit:
        time.sleep(wait)
        try:
            token = oidc.create_token(
                **client,
                grantType="urn:ietf:params:oauth:grant-type:device_code",
                deviceCode=flow["deviceCode"],
            )["accessToken"]
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "SlowDownException":
                wait += 5
            elif code != "AuthorizationPendingException":
                raise AuthError() from exc
    else:
        raise AuthError()
    sso = session.client("sso", config=cfg)
    if account not in {
        a["accountId"]
        for a in pages(sso.list_accounts, "accountList", "nextToken", accessToken=token)
    }:
        raise AuthError()
    if role not in {
        r["roleName"]
        for r in pages(
            sso.list_account_roles,
            "roleList",
            "nextToken",
            accountId=account,
            accessToken=token,
        )
    }:
        raise AuthError()
    c = sso.get_role_credentials(accountId=account, roleName=role, accessToken=token)[
        "roleCredentials"
    ]
    return dict(
        aws_access_key_id=c["accessKeyId"],
        aws_secret_access_key=c["secretAccessKey"],
        aws_session_token=c["sessionToken"],
    )
