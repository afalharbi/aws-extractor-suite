"""Resolve configured CloudWatch destinations without querying workloads."""

from functools import partial
from .auth import pages
from botocore.exceptions import ClientError, BotoCoreError


def groups(aws, r, source, scope, meta):
    account = aws.who["Account"]
    selected = set(scope.log_group_name) | {
        x.split(":log-group:")[1].removesuffix(":*")
        for x in scope.log_group_arn
        if x.split(":")[3:5] == [r, account]
    }
    found = set()

    def resolve(group, **info):
        if group and group.startswith("arn:"):
            if (
                group.split(":")[2:5] != ["logs", r, account]
                or ":log-group:" not in group
            ):
                group = None
            else:
                group = group.split(":log-group:")[1].removesuffix(":*")
        if group and selected and group not in selected:
            return
        found.add(group or "UNRESOLVED")
        meta.append(dict(service=source, region=r, group=group, **info))

    def many(service, op, field, token="NextToken", **kw):
        return pages(partial(aws.call, service, r, op), field, token, **kw)

    try:
        if source == "vpc":
            for x in many("ec2", "describe_flow_logs", "FlowLogs"):
                resolve(
                    x.get("LogGroupName")
                    if x.get("LogDestinationType") == "cloud-watch-logs"
                    else None,
                    resource=x.get("ResourceId"),
                    status=x.get("FlowLogStatus"),
                    delivery=x.get("DeliverLogsStatus"),
                    destination=x.get("LogDestinationType"),
                )
        elif source == "resolver":
            for x in many(
                "route53resolver",
                "list_resolver_query_log_configs",
                "ResolverQueryLogConfigs",
            ):
                resolve(
                    x.get("DestinationArn"),
                    config=x["Id"],
                    associations=x.get("AssociationCount"),
                    status=x.get("Status"),
                )
        elif source == "eks":
            for name in many("eks", "list_clusters", "clusters", "nextToken"):
                group = f"/aws/eks/{name}/cluster"
                if selected and group not in selected:
                    continue
                cluster = aws.call("eks", r, "describe_cluster", name=name)["cluster"]
                categories = [
                    kind
                    for setting in cluster.get("logging", {}).get("clusterLogging", [])
                    if setting.get("enabled")
                    for kind in setting.get("types", [])
                ]
                resolve(group, enabled=categories)
        elif source == "rds":
            for db in many("rds", "describe_db_instances", "DBInstances", "Marker"):
                for kind in db.get("EnabledCloudwatchLogsExports", []):
                    resolve(
                        "/aws/rds/instance/" + db["DBInstanceIdentifier"] + "/" + kind
                    )
    except (ClientError, BotoCoreError, ValueError) as e:
        meta.append(
            dict(
                region=r,
                service=source,
                error=e.response["Error"]["Code"]
                if isinstance(e, ClientError)
                else type(e).__name__,
            )
        )
        found.add("UNRESOLVED")
    return sorted(found | selected)
