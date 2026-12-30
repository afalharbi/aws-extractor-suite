import random
import time
from functools import cache

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, ConnectionError, ReadTimeoutError


class AuthError(Exception):
    pass


class AWS:
    def __init__(self, profile, region, role, timeout, retries, credentials=None):
        self.session = boto3.Session(
            profile_name=profile, region_name=region, **(credentials or {})
        )
        self.region = self.session.region_name
        self.retries = retries
        self.next = {}
        self.requests = []
        self.cfg = Config(
            connect_timeout=timeout,
            read_timeout=timeout,
            retries={"total_max_attempts": 1},
            ignore_configured_endpoint_urls=True,
        )
        if any(
            p.get("credential_process")
            for p in self.session._session.full_config["profiles"].values()
        ):
            raise AuthError("Use isolated configuration without credential_process")
        if not self.region:
            raise ValueError("Specify a Region or configure a default")
        if self.session.get_credentials() is None:
            raise AuthError()
        self.operator = self.identity()
        if role:
            c = self.client("sts", self.region).assume_role(
                RoleArn=role, RoleSessionName="AWSIR"
            )["Credentials"]
            self.session = boto3.Session(
                c["AccessKeyId"],
                c["SecretAccessKey"],
                c["SessionToken"],
                region_name=self.region,
            )
            self.client.cache_clear()
        self.who = self.identity() if role else self.operator

    def identity(self):
        r = self.client("sts", self.region).get_caller_identity()
        return {k: r[k] for k in ("Account", "Arn", "UserId")}

    @cache
    def client(self, service, region):
        if region not in self.session.get_available_regions(
            service, partition_name=self.session.get_partition_for_region(self.region)
        ):
            raise ValueError("Unrecognized service Region")
        return self.session.client(service, region_name=region, config=self.cfg)

    def call(self, service, region, op, **kw):
        key = service, region
        for i in range(self.retries + 1):
            time.sleep(max(0, self.next.get(key, 0) - time.monotonic()))
            self.next[key] = time.monotonic() + (
                0.51 if service == "cloudtrail" else 0.21
            )
            request = dict(
                service=service,
                region=region,
                operation=op,
                attempt=i + 1,
                utc=time.time(),
            )
            self.requests.append(request)
            try:
                result = getattr(self.client(*key), op)(**kw)
                request["request_id"] = result.get("ResponseMetadata", {}).get(
                    "RequestId"
                )
                return result
            except ClientError as e:
                code = e.response["Error"]["Code"]
                if code in (
                    "ExpiredToken",
                    "ExpiredTokenException",
                    "InvalidClientTokenId",
                    "RequestExpired",
                ):
                    raise AuthError(code)
                if i == self.retries or not (
                    code.startswith("Throttl")
                    or code
                    in ("SlowDown", "TooManyRequestsException", "RequestLimitExceeded")
                    or e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
                    >= 500
                ):
                    raise
            except (ConnectionError, ReadTimeoutError):
                if i == self.retries:
                    raise
            time.sleep(random.uniform(0, min(30, 2**i)))


def stable(who):
    if ":assumed-role/" in who["Arn"]:
        return (who["Arn"].rsplit("/", 1)[0], who["UserId"].split(":")[0])
    return who


def pages(call, field, token="NextToken", input_token=None, **kw):
    seen = set()
    while True:
        page = call(**kw)
        yield from page.get(field, [])
        value = page.get(token)
        if not value:
            if page.get("IsTruncated"):
                raise ValueError("Missing continuation")
            return
        if value in seen:
            raise ValueError("Cyclic pagination")
        seen.add(value)
        kw[input_token or token] = value
